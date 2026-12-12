use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ptr::null_mut;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ACCESS_MODE, DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
    GetSecurityInfo, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, SE_OBJECT_TYPE,
    SET_ACCESS, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::GetSecurityDescriptorLength;
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAce, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, DeleteAce, EqualSid, GetAce, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, INHERIT_ONLY_ACE, INHERITED_ACE, InitializeAcl,
    InitializeSecurityDescriptor, NO_INHERITANCE, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED, SECURITY_DESCRIPTOR,
    SetKernelObjectSecurity, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    SetSecurityDescriptorOwner,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, ExtendedFileIdType, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_128, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0,
    FILE_ID_EXTD_DIR_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo,
    GetFileAttributesW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, OpenFileById, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use crate::error::{ErrorStage, ResourceDiagnostic, SandboxError};
use crate::policy::{PolicySnapshot, normalize_windows_path};
use crate::read_isolation::{ReadMaterialization, ReadMaterializerConfig, materialize_deny_read};

use super::handles::{OwnedHandle, OwnedSid};
use super::{wide, win32_error};

/// The access granted to a workspace capability on a writable directory.
/// Includes execute: without `FILE_TRAVERSE` the sandbox could not `cd` into
/// its own temp directory (Git Bash `cd /tmp`, cmd `cd /d %TEMP%`) or run a
/// tool or script it extracted there; the workspace grant includes it too.
pub const WORKSPACE_WRITE_PERMISSIONS: u32 = FILE_GENERIC_READ
    | FILE_GENERIC_EXECUTE
    | FILE_GENERIC_WRITE
    | FILE_APPEND_DATA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE;

/// What a workspace capability may do to the workspace root itself: read, write
/// and add entries, but not delete the root or delete entries through it.
pub const WORKSPACE_ROOT_PERMISSIONS: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE;
/// What a workspace capability inherits on everything below the root. An entry
/// is deleted through its own DELETE right; FILE_DELETE_CHILD is withheld (see
/// [`ensure_persistent_workspace_grant`]).
pub const WORKSPACE_CHILD_PERMISSIONS: u32 = WORKSPACE_ROOT_PERMISSIONS | DELETE;

/// Read-only access inherited by an AppContainer-compatible identity.
pub const READ_ROOT_PERMISSIONS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
/// Write/delete operations denied to the sandbox account for denyWrite paths.
///
/// Not `FILE_GENERIC_WRITE`: it also carries `SYNCHRONIZE` and `READ_CONTROL`.
/// Nearly every open requests `SYNCHRONIZE` for synchronous I/O, so denying it
/// kept the sandbox from even reading a denyWrite file.
pub const DENY_WRITE_PERMISSIONS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclSnapshot {
    pub path: String,
    descriptor: Vec<u8>,
    #[serde(default)]
    identity: Option<AclObjectIdentity>,
    #[serde(default)]
    expected_descriptor: Option<Vec<u8>>,
    /// Canonical DACL fingerprint used for drift detection.  The raw
    /// descriptor remains the restore payload; the fingerprint deliberately
    /// excludes self-relative descriptor offsets and ACE ordering.
    #[serde(default)]
    semantic_fingerprint: Option<String>,
    #[serde(default)]
    expected_semantic_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AclObjectIdentity {
    volume_serial_number: u32,
    file_index: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct SharedAclGrant {
    pub(crate) path: String,
    pub(crate) key: String,
}

#[derive(Debug)]
struct SharedAclEntry {
    snapshot: AclSnapshot,
    expected: AclSnapshot,
    grants: BTreeMap<String, u32>,
}

static SHARED_ACL_LEDGER: OnceLock<Mutex<BTreeMap<String, SharedAclEntry>>> = OnceLock::new();

fn shared_acl_ledger() -> &'static Mutex<BTreeMap<String, SharedAclEntry>> {
    SHARED_ACL_LEDGER.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Ledger keys of account-scoped deny ACEs carry this prefix. Deny entries sit
/// on user files that the user keeps editing (an editor that saves through a
/// temporary file replaces the object), so they differ from broker-owned
/// grants in two ways: the health check does not watch them for drift, and
/// the last release restores the baseline only when the object and its DACL
/// are still exactly what the broker left. Otherwise the DACL is left alone:
/// the worst leftover is a deny for the sandbox account itself, while a
/// restore could overwrite the user's own change.
const DENY_GRANT_PREFIX: &str = "deny:";

pub(crate) fn is_deny_grant_key(key: &str) -> bool {
    key.starts_with(DENY_GRANT_PREFIX)
}

fn deny_grant_key(owner: Uuid, account_sid: &str, permissions: u32) -> String {
    format!("{DENY_GRANT_PREFIX}{owner}:{account_sid}:{permissions:08x}")
}

/// Whether `key` is a denyWrite grant (as opposed to a denyRead one).
pub(crate) fn is_deny_write_grant_key(key: &str) -> bool {
    is_deny_grant_key(key) && key.ends_with(&format!(":{DENY_WRITE_PERMISSIONS:08x}"))
}

/// The account-scoped deny ACEs a session places on its policy's deny paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DenyKind {
    Read,
    Write,
}

/// Places one deny ACE per path through the shared ledger. Sessions with the
/// same policy deny the same paths; the ledger counts them so that a session
/// releasing early cannot strip the deny another live session relies on.
pub(crate) fn acquire_shared_deny(
    paths: &[String],
    owner: Uuid,
    account_sid: &str,
    kind: DenyKind,
) -> Result<Vec<SharedAclGrant>, SandboxError> {
    let (permissions, label) = match kind {
        DenyKind::Read => (FILE_GENERIC_READ, "deny-read"),
        DenyKind::Write => (DENY_WRITE_PERMISSIONS, "deny-write"),
    };
    let mut grants = Vec::with_capacity(paths.len());
    for path in paths {
        let key = deny_grant_key(owner, account_sid, permissions);
        match acquire_shared_acl_with_key(path, key, || {
            apply_deny(path, account_sid, permissions, label)
        }) {
            Ok(grant) => grants.push(grant),
            Err(error) => {
                let _ = release_shared_writable_root(&grants);
                return Err(error);
            }
        }
    }
    Ok(grants)
}

pub(crate) fn acquire_shared_acl(
    path: &str,
    owner: Uuid,
    sid: &str,
    permissions: u32,
    apply: impl FnOnce() -> Result<(), SandboxError>,
) -> Result<SharedAclGrant, SandboxError> {
    acquire_shared_acl_with_key(path, format!("{owner}:{sid}:{permissions:08x}"), apply)
}

fn acquire_shared_acl_with_key(
    path: &str,
    key: String,
    apply: impl FnOnce() -> Result<(), SandboxError>,
) -> Result<SharedAclGrant, SandboxError> {
    let path = normalize_windows_path(path)?;
    let mut ledger = shared_acl_ledger()
        .lock()
        .map_err(|_| SandboxError::new(ErrorStage::Acl, "SharedAclLedger", "ledger poisoned"))?;
    if is_deny_grant_key(&key) {
        if let Some(entry) = ledger.get_mut(&path) {
            if entry.expected.verify_current_descriptor().is_ok() {
                // Another live session already placed this deny, unchanged.
                *entry.grants.entry(key.clone()).or_default() += 1;
                return Ok(SharedAclGrant { path, key });
            }
            if entry.snapshot.verify_current_identity().is_err() {
                // The file was replaced since the first deny; the new object
                // needs its own baseline before the deny is applied again.
                entry.snapshot = AclSnapshot::capture(&path)?;
            }
        }
    }
    if !ledger.contains_key(&path) {
        let snapshot = AclSnapshot::capture(&path)?;
        ledger.insert(
            path.clone(),
            SharedAclEntry {
                snapshot: snapshot.clone(),
                expected: snapshot,
                grants: BTreeMap::new(),
            },
        );
    }
    if let Err(error) = apply() {
        let baseline = ledger
            .get(&path)
            .filter(|entry| entry.grants.is_empty())
            .map(|entry| entry.snapshot.clone());
        if let Some(baseline) = baseline {
            let _ = baseline.restore();
            ledger.remove(&path);
        }
        return Err(error);
    }
    let prior_expected = ledger.get(&path).map(|entry| entry.expected.clone());
    let expected = match AclSnapshot::capture(&path) {
        Ok(expected) => expected,
        Err(error) => {
            if let Some(prior_expected) = prior_expected {
                let _ = prior_expected.restore();
            }
            let baseline = ledger
                .get(&path)
                .filter(|entry| entry.grants.is_empty())
                .map(|entry| entry.snapshot.clone());
            if let Some(baseline) = baseline {
                let _ = baseline.restore();
                ledger.remove(&path);
            }
            return Err(error);
        }
    };
    let entry = ledger
        .get_mut(&path)
        .expect("shared ACL entry exists after baseline capture");
    entry.expected = expected;
    *entry.grants.entry(key.clone()).or_default() += 1;
    Ok(SharedAclGrant { path, key })
}

pub(crate) fn release_shared_acl(grant: &SharedAclGrant) -> Result<(), SandboxError> {
    let mut ledger = shared_acl_ledger()
        .lock()
        .map_err(|_| SandboxError::new(ErrorStage::Acl, "SharedAclLedger", "ledger poisoned"))?;
    let Some(entry) = ledger.get_mut(&grant.path) else {
        return Ok(());
    };
    let Some(count) = entry.grants.get_mut(&grant.key) else {
        return Ok(());
    };
    if *count > 1 {
        *count -= 1;
        return Ok(());
    }
    if entry.grants.len() == 1 && is_deny_grant_key(&grant.key) {
        let unchanged = std::fs::symlink_metadata(&grant.path).is_ok()
            && entry.expected.verify_current_descriptor().is_ok();
        let result = if unchanged {
            entry.snapshot.restore()
        } else {
            Ok(())
        };
        ledger.remove(&grant.path);
        return result;
    }
    if entry.grants.len() == 1 {
        let current = AclSnapshot::capture(&grant.path)?;
        if !same_expected_descriptor(&current, &entry.expected) {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "SharedAclLedger",
                format!(
                    "shared ACL drifted while the grant was active: {}",
                    grant.path
                ),
            )
            .with_resource(resource_diagnostic(
                "shared_acl",
                &grant.path,
                &entry.expected,
                &current,
            )));
        }
        entry.snapshot.restore()?;
        ledger.remove(&grant.path);
    } else {
        entry.grants.remove(&grant.key);
    }
    Ok(())
}

/// Checks that every deny ACE in `grants` is still on the object it was
/// written to. An editor that saves through a temporary file replaces a denied
/// file with a new object that lacks the deny. A new session applies the deny
/// again; a session reused for another workload must find out first.
///
/// The expected descriptors are copied under the ledger lock and checked
/// after it is released, so the file I/O never blocks other sessions.
pub(crate) fn verify_shared_denies(grants: &[SharedAclGrant]) -> Result<(), SandboxError> {
    let expected = {
        let ledger = shared_acl_ledger().lock().map_err(|_| {
            SandboxError::new(ErrorStage::Acl, "SharedAclLedger", "ledger poisoned")
        })?;
        grants
            .iter()
            .filter(|grant| is_deny_grant_key(&grant.key))
            .map(|grant| {
                ledger
                    .get(&grant.path)
                    .map(|entry| entry.expected.clone())
                    .ok_or_else(|| changed_deny(&grant.path))
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    for snapshot in &expected {
        snapshot
            .verify_current_descriptor()
            .map_err(|_| changed_deny(&snapshot.path))?;
    }
    Ok(())
}

fn changed_deny(path: &str) -> SandboxError {
    SandboxError::new(
        ErrorStage::PolicyResolve,
        "verify_shared_denies",
        format!("a denied path changed since the session started; recreate the session: {path}"),
    )
}

/// A broker-owned session temp root does not need a per-session mutation on
/// its parent directory. The temp base is protected by service provisioning;
/// keeping only the leaf grant in the session ledger avoids coupling every
/// workload cleanup to the shared temp parent.
///
/// A write-restricted token passes two access checks, one with its ordinary
/// SIDs and one with its restricting SIDs. The per-session temp group is
/// created after the sandbox account logged on, so its SID is only a
/// restricting SID: it passes the second check. The first check is passed
/// with `ordinary_sid`, which must be in every sandbox token's ordinary SIDs
/// but in none's restricting SIDs (the broker passes the account's logon
/// SID). Never the account SID: it is also a restricting SID, so it would
/// pass the second check for every session and let one session write
/// another's temp. Reads use only ordinary SIDs, so sessions of the same
/// account can read each other's temp; the broker declares that sessions
/// sharing an account are not mutually isolated.
pub(crate) fn acquire_shared_temp_root(
    root: &str,
    owner: Uuid,
    temp_sid: &str,
    ordinary_sid: &str,
) -> Result<Vec<SharedAclGrant>, SandboxError> {
    let root = normalize_windows_path(root)?;
    let grant = acquire_shared_acl(&root, owner, temp_sid, WORKSPACE_WRITE_PERMISSIONS, || {
        apply_writable_root_component(&root, &[temp_sid, ordinary_sid])
    })?;
    Ok(vec![grant])
}

pub(crate) fn release_shared_writable_root(grants: &[SharedAclGrant]) -> Result<(), SandboxError> {
    let mut first_error = None;
    for grant in grants.iter().rev() {
        if let Err(error) = release_shared_acl(grant) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn apply_writable_root_component(path: &str, sids: &[&str]) -> Result<(), SandboxError> {
    let path = normalize_windows_path(path)?;
    validate_path_components(&path)?;
    let attributes = unsafe { GetFileAttributesW(wide(&path).as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(win32_error(ErrorStage::Acl, "GetFileAttributesW"));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "apply_writable_root",
            "writable root is not a directory",
        ));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "apply_writable_root",
            "refusing to apply ACL to a reparse-point object",
        ));
    }
    let sids = sids
        .iter()
        .map(|sid| parse_sid(sid))
        .collect::<Result<Vec<_>, _>>()?;
    let entries = sids
        .iter()
        .map(|sid| grant_entry(sid.as_ptr(), WORKSPACE_WRITE_PERMISSIONS))
        .collect::<Vec<_>>();
    update_dacl(&path, &entries).and_then(|_| verify_dacl_present(&path))
}

pub(crate) fn shared_acl_snapshot(path: &str) -> Option<AclSnapshot> {
    let path = normalize_windows_path(path).ok()?;
    shared_acl_ledger()
        .lock()
        .ok()
        .and_then(|ledger| ledger.get(&path).map(|entry| entry.snapshot.clone()))
}

pub(crate) fn shared_acl_expected(path: &str) -> Option<AclSnapshot> {
    let path = normalize_windows_path(path).ok()?;
    shared_acl_ledger()
        .lock()
        .ok()
        .and_then(|ledger| ledger.get(&path).map(|entry| entry.expected.clone()))
}

pub(crate) fn verify_shared_acl_drift() -> Result<(), SandboxError> {
    let ledger = shared_acl_ledger()
        .lock()
        .map_err(|_| SandboxError::new(ErrorStage::Acl, "SharedAclLedger", "ledger poisoned"))?;
    for entry in ledger.values() {
        if entry.grants.keys().all(|key| is_deny_grant_key(key)) {
            continue;
        }
        entry.expected.verify_current_descriptor()?;
    }
    Ok(())
}

pub(crate) fn rehydrate_shared_acl(
    path: &str,
    snapshot: &AclSnapshot,
    expected: &AclSnapshot,
    key: &str,
) -> Result<(), SandboxError> {
    let path = normalize_windows_path(path)?;
    if !snapshot.has_object_identity() || key.is_empty() || key.contains('\0') {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SharedAclLedger",
            "cannot rehydrate an unbound shared ACL grant",
        ));
    }
    if normalize_windows_path(&snapshot.path)? != path
        || normalize_windows_path(&expected.path)? != path
    {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SharedAclLedger",
            "shared ACL snapshot path does not match its grant path",
        ));
    }
    snapshot.verify_current_identity()?;
    expected.verify_current_descriptor()?;
    let mut ledger = shared_acl_ledger()
        .lock()
        .map_err(|_| SandboxError::new(ErrorStage::Acl, "SharedAclLedger", "ledger poisoned"))?;
    if let Some(entry) = ledger.get_mut(&path) {
        if entry.snapshot != *snapshot || entry.expected != *expected {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "SharedAclLedger",
                "shared ACL baseline differs during rehydration",
            ));
        }
        *entry.grants.entry(key.to_owned()).or_default() += 1;
    } else {
        let mut grants = BTreeMap::new();
        grants.insert(key.to_owned(), 1);
        ledger.insert(
            path,
            SharedAclEntry {
                snapshot: snapshot.clone(),
                expected: expected.clone(),
                grants,
            },
        );
    }
    Ok(())
}

impl AclSnapshot {
    pub(crate) fn has_object_identity(&self) -> bool {
        self.identity.is_some()
    }

    pub(crate) fn verify_current_identity(&self) -> Result<(), SandboxError> {
        validate_path_components(&self.path)?;
        let Some(expected) = &self.identity else {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "AclSnapshot::verify_current_identity",
                "ACL snapshot lacks object identity",
            ));
        };
        let current = capture_acl_identity(&self.path)?;
        if &current != expected {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "AclSnapshot::verify_current_identity",
                "ACL target object identity changed",
            ));
        }
        Ok(())
    }

    pub fn capture(path: &str) -> Result<Self, SandboxError> {
        let path = normalize_windows_path(path)?;
        validate_path_components(&path)?;
        Self::capture_bound(&BoundObject::open(&path, READ_CONTROL, false)?)
    }

    /// The snapshot of the object `object` holds. The identity and the DACL
    /// come from the same handle, so they describe the same object even when
    /// its path is changed meanwhile.
    fn capture_bound(object: &BoundObject) -> Result<Self, SandboxError> {
        object.refuse_hard_links()?;
        let current = object.security(DACL_SECURITY_INFORMATION)?;
        Ok(Self {
            path: object.path.clone(),
            descriptor: current.bytes(),
            identity: Some(object.identity.clone()),
            expected_descriptor: None,
            semantic_fingerprint: Some(semantic_acl_fingerprint(current.descriptor)?),
            expected_semantic_fingerprint: None,
        })
    }

    pub(crate) fn record_expected_current(&mut self) -> Result<(), SandboxError> {
        self.verify_current_identity()?;
        let current = Self::capture(&self.path)?;
        self.expected_descriptor = Some(current.descriptor);
        self.expected_semantic_fingerprint = current.semantic_fingerprint;
        Ok(())
    }

    pub(crate) fn verify_current_descriptor(&self) -> Result<(), SandboxError> {
        self.verify_current_identity()?;
        let current = Self::capture(&self.path)?;
        let matches = if let Some(expected) = &self.expected_semantic_fingerprint {
            current.semantic_fingerprint.as_ref() == Some(expected)
        } else {
            current.descriptor == self.descriptor
        };
        if !matches {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "AclSnapshot::verify_current_descriptor",
                "ACL target DACL differs from the persisted expected descriptor",
            )
            .with_resource(resource_diagnostic(
                "acl_snapshot",
                &self.path,
                self,
                &current,
            )));
        }
        Ok(())
    }

    /// Restores the snapshot unless its object no longer exists, in which case
    /// there is no DACL left to restore. Returns whether a restore happened.
    /// Recovery uses this so a session temp directory that was already
    /// deleted does not keep its lease from ever being reconciled.
    pub(crate) fn restore_if_present(&self) -> Result<bool, SandboxError> {
        match std::fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            _ => self.restore().map(|()| true),
        }
    }

    pub fn restore(&self) -> Result<(), SandboxError> {
        validate_path_components(&self.path)?;
        let Some(identity) = &self.identity else {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "AclSnapshot::restore",
                "ACL snapshot lacks object identity",
            ));
        };
        let object = BoundObject::open(&self.path, READ_CONTROL, false)?;
        object.expect_identity(identity)?;
        // Nothing to restore when the DACL is already the baseline, for
        // example a snapshot journaled before a mutation that never happened.
        // Writing it anyway needs WRITE_DAC, which the broker lacks on
        // objects such as the Windows directory; failing there would block
        // recovery for good.
        let current = Self::capture_bound(&object)?;
        if same_expected_descriptor(&current, self) {
            return Ok(());
        }
        if let Some(expected) = &self.expected_descriptor {
            let matches = if let Some(expected_fingerprint) = &self.expected_semantic_fingerprint {
                current.semantic_fingerprint.as_ref() == Some(expected_fingerprint)
            } else {
                &current.descriptor == expected
            };
            if !matches {
                return Err(SandboxError::new(
                    ErrorStage::Acl,
                    "AclSnapshot::restore",
                    "ACL target DACL drifted while the mutation was active",
                )
                .with_resource(resource_diagnostic(
                    "acl_snapshot",
                    &self.path,
                    self,
                    &current,
                )));
            }
        }
        // The write needs a handle with WRITE_DAC, opened only now (see
        // above); it must be the object that was just compared. The DACL is
        // written to this object alone, as it was captured.
        let object = BoundObject::open(&self.path, READ_CONTROL | WRITE_DAC, false)?;
        object.expect_identity(identity)?;
        object.set_descriptor_only(
            self.descriptor.as_ptr() as PSECURITY_DESCRIPTOR,
            DACL_SECURITY_INFORMATION,
        )
    }
}

fn same_expected_descriptor(current: &AclSnapshot, expected: &AclSnapshot) -> bool {
    match (
        current.semantic_fingerprint.as_ref(),
        expected.semantic_fingerprint.as_ref(),
    ) {
        (Some(current), Some(expected)) => current == expected,
        _ => current.descriptor == expected.descriptor,
    }
}

fn resource_diagnostic(
    kind: &str,
    path: &str,
    expected: &AclSnapshot,
    current: &AclSnapshot,
) -> ResourceDiagnostic {
    ResourceDiagnostic {
        kind: kind.to_owned(),
        path: path.to_owned(),
        expected_descriptor_hash: Some(descriptor_hash(
            expected
                .expected_descriptor
                .as_deref()
                .unwrap_or(&expected.descriptor),
        )),
        current_descriptor_hash: Some(descriptor_hash(&current.descriptor)),
        expected_semantic_hash: expected
            .expected_semantic_fingerprint
            .clone()
            .or_else(|| expected.semantic_fingerprint.clone()),
        current_semantic_hash: current.semantic_fingerprint.clone(),
    }
}

fn descriptor_hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Produce a stable fingerprint from the DACL's semantic ACE payloads. The
/// original self-relative descriptor remains the exact restore payload, while
/// descriptor offsets and ACE order are excluded from drift detection.
fn semantic_acl_fingerprint(descriptor: *mut core::ffi::c_void) -> Result<String, SandboxError> {
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "GetSecurityDescriptorControl"));
    }
    let mut present = 0;
    let mut dacl: *mut ACL = null_mut();
    let mut defaulted = 0;
    if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(win32_error(ErrorStage::Acl, "GetSecurityDescriptorDacl"));
    }

    let mut hasher = Sha256::new();
    hasher.update(control.to_le_bytes());
    hasher.update(revision.to_le_bytes());
    hasher.update([present as u8, defaulted as u8]);
    let mut aces = Vec::new();
    if present != 0 && !dacl.is_null() {
        let header = unsafe { *dacl };
        hasher.update([
            header.AclRevision,
            header.Sbz1,
            (header.AceCount & 0xff) as u8,
            (header.AceCount >> 8) as u8,
        ]);
        for index in 0..u32::from(header.AceCount) {
            let mut raw = null_mut();
            if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
                return Err(win32_error(ErrorStage::Acl, "GetAce(ACL fingerprint)"));
            }
            let ace_header = unsafe { &*raw.cast::<ACE_HEADER>() };
            let length = usize::from(ace_header.AceSize);
            if length < core::mem::size_of::<ACE_HEADER>() {
                return Err(SandboxError::new(
                    ErrorStage::Acl,
                    "AclSnapshot::semantic_fingerprint",
                    "ACL ACE has an invalid size",
                ));
            }
            aces.push(unsafe { std::slice::from_raw_parts(raw.cast::<u8>(), length) }.to_vec());
        }
    }
    // Normalize only the ordering Windows itself is allowed to canonicalize:
    // explicit deny, explicit allow, inherited deny, inherited allow. Unknown
    // ACE types remain in a final bucket and retain their complete payload.
    // This avoids treating harmless canonicalization as drift without making
    // arbitrary deny/allow reordering invisible.
    aces.sort_by_key(|ace| {
        let ace_type = ace.first().copied().unwrap_or(u8::MAX);
        let ace_flags = ace.get(1).copied().unwrap_or(0);
        let inherited = u8::from(ace_flags & 0x10 != 0);
        let kind = match ace_type {
            1 => 0u8, // ACCESS_DENIED_ACE_TYPE
            0 => 1u8, // ACCESS_ALLOWED_ACE_TYPE
            _ => 2u8,
        };
        (inherited, kind, ace.clone())
    });
    for ace in aces {
        hasher.update((ace.len() as u32).to_le_bytes());
        hasher.update(ace);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn capture_acl_identity(path: &str) -> Result<AclObjectIdentity, SandboxError> {
    let object = BoundObject::open(path, READ_CONTROL, false)?;
    object.refuse_hard_links()?;
    Ok(object.identity)
}

/// Rights that make a folder handle count for sharing (see
/// [`BoundObject::open`]): listing and traversing, which SYSTEM holds on
/// nearly every folder and which a propagating write lists anyway.
const PIN_FOLDER_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE;

/// A file or folder opened for a security change, and proven to be the object
/// its path names.
///
/// Writing a DACL by name (`SetNamedSecurityInfoW`, `SetFileSecurityW`)
/// resolves the name again when it writes, so a check made before (no reparse
/// point on the path) says nothing about the object written: a folder swapped
/// for a junction in between, by a user who passed the workspace check or by
/// a sandboxed command of an enclosing workspace (whose grant lets it rename
/// the inner workspace's folder), would have SYSTEM write the grant on the
/// junction's target. Every write here goes through the handle the checks
/// were made on instead (`GetSecurityInfo`, `SetSecurityInfo`,
/// `SetKernelObjectSecurity`).
struct BoundObject {
    handle: OwnedHandle,
    path: String,
    identity: AclObjectIdentity,
    attributes: u32,
    links: u32,
    pinned: bool,
}

/// Temporary ACEs for one AppContainer. Remove only the session's explicit
/// entries on the pinned object, so another session's grants survive cleanup.
pub(super) struct PackageGrant {
    object: BoundObject,
    trustees: Vec<String>,
    propagate: bool,
}

impl PackageGrant {
    pub(super) fn read(path: &str, package: &str) -> Result<Self, SandboxError> {
        Self::apply(
            path,
            &[package],
            &[(READ_ROOT_PERMISSIONS, GRANT_ACCESS)],
            false,
        )
    }

    pub(super) fn read_only_workspace(path: &str, trustees: &[&str]) -> Result<Self, SandboxError> {
        Self::apply(
            path,
            trustees,
            &[
                (DENY_WRITE_PERMISSIONS, DENY_ACCESS),
                (READ_ROOT_PERMISSIONS, GRANT_ACCESS),
            ],
            false,
        )
    }

    pub(super) fn workspace(path: &str, trustees: &[&str]) -> Result<Self, SandboxError> {
        let [root, child] = workspace_grant_aces();
        Self::apply_aces(
            path,
            trustees,
            true,
            false,
            &[
                (root.mask, root.flags, GRANT_ACCESS),
                (child.mask, child.flags, GRANT_ACCESS),
            ],
        )
    }

    pub(super) fn deny_write(path: &str, trustees: &[&str]) -> Result<Self, SandboxError> {
        Self::apply(
            path,
            trustees,
            &[(DENY_WRITE_PERMISSIONS, DENY_ACCESS)],
            true,
        )
    }

    fn apply(
        path: &str,
        trustees: &[&str],
        entries: &[(u32, ACCESS_MODE)],
        pin_file: bool,
    ) -> Result<Self, SandboxError> {
        let attributes = unsafe { GetFileAttributesW(wide(path).as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES {
            return Err(win32_error(ErrorStage::Acl, "GetFileAttributesW"));
        }
        let folder = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let entries = entries
            .iter()
            .map(|&(mask, mode)| {
                let flags = if folder {
                    CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
                } else {
                    0
                };
                (mask, flags, mode)
            })
            .collect::<Vec<_>>();
        Self::apply_aces(path, trustees, folder, pin_file && !folder, &entries)
    }

    fn apply_aces(
        path: &str,
        trustees: &[&str],
        propagate: bool,
        pin_file: bool,
        entries: &[(u32, u32, ACCESS_MODE)],
    ) -> Result<Self, SandboxError> {
        let path = normalize_windows_path(path)?;
        if is_volume_or_share_root(&path) {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "PackageGrant",
                "AppContainer grants require a folder below the volume root",
            ));
        }
        validate_path_components(&path)?;
        let access = READ_CONTROL | WRITE_DAC | if pin_file { FILE_READ_DATA } else { 0 };
        let object = BoundObject::open(&path, access, propagate)?;
        object.refuse_hard_links()?;
        if object.is_directory() != propagate {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "PackageGrant",
                "ACL target changed type",
            ));
        }
        // Install the package and write-restriction entries in a single
        // propagation pass over the tree, through the same pinned object.
        let sids = trustees
            .iter()
            .map(|sid| parse_sid(sid))
            .collect::<Result<Vec<_>, _>>()?;
        let mut changes = Vec::with_capacity(sids.len() * entries.len());
        for sid in &sids {
            for &(mask, flags, mode) in entries {
                changes.push(EXPLICIT_ACCESS_W {
                    grfAccessPermissions: mask,
                    grfAccessMode: mode,
                    grfInheritance: flags,
                    Trustee: trustee(sid.as_ptr()),
                });
            }
        }
        if propagate {
            object.update_dacl(&[&changes])?;
        } else {
            object.add_entries_without_propagation(&changes)?;
        }
        Ok(Self {
            object,
            trustees: trustees.iter().map(|sid| (*sid).to_owned()).collect(),
            propagate,
        })
    }

    /// Check the actual suspended child's token after the workspace grant has
    /// propagated. Both bits also cover creating files and subdirectories.
    pub(super) fn verify_write_denied(&self, token: &OwnedHandle) -> Result<(), SandboxError> {
        for right in [FILE_WRITE_DATA, FILE_APPEND_DATA] {
            if super::workspace_access::file_access(token.raw(), &self.object.handle, right)? {
                return Err(SandboxError::new(
                    ErrorStage::PolicyAuthorize,
                    "AccessCheck(AppContainer)",
                    format!(
                        "protected path is writable by the child: {}",
                        self.object.path
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn release(&self) -> Result<(), SandboxError> {
        let sids = self
            .trustees
            .iter()
            .map(|sid| parse_sid(sid))
            .collect::<Result<Vec<_>, _>>()?;
        let before = self.object.security(DACL_SECURITY_INFORMATION)?;
        if before.dacl.is_null() {
            return Ok(());
        }
        // REVOKE_ACCESS only guarantees removal of allow ACEs. Remove both
        // kinds explicitly, while preserving the current descriptor's order.
        let size = usize::from(unsafe { (*before.dacl).AclSize });
        let mut copy = vec![0u32; size.div_ceil(size_of::<u32>())];
        let acl = copy.as_mut_ptr().cast::<ACL>();
        unsafe { std::ptr::copy_nonoverlapping(before.dacl.cast::<u8>(), acl.cast(), size) };
        let mut changed = false;
        for index in (0..u32::from(unsafe { (*acl).AceCount })).rev() {
            let mut raw = null_mut();
            if unsafe { GetAce(acl, index, &mut raw) } == 0 || raw.is_null() {
                return Err(win32_error(ErrorStage::Acl, "GetAce"));
            }
            let header = unsafe { &*raw.cast::<ACE_HEADER>() };
            if !matches!(header.AceType, ACCESS_ALLOWED | ACCESS_DENIED)
                || u32::from(header.AceFlags) & INHERITED_ACE != 0
            {
                continue;
            }
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            let trustee = unsafe { std::ptr::addr_of_mut!((*ace).SidStart) }.cast();
            if sids
                .iter()
                .any(|sid| unsafe { EqualSid(trustee, sid.as_ptr()) != 0 })
            {
                if unsafe { DeleteAce(acl, index) } == 0 {
                    return Err(win32_error(ErrorStage::Acl, "DeleteAce"));
                }
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        if self.propagate {
            set_dacl_propagating(self.object.handle.raw(), acl)
        } else {
            set_dacl_only(self.object.handle.raw(), acl, before.control()?)
        }
    }
}

impl BoundObject {
    /// Opens the object the normalized `path` names, itself and never a
    /// reparse point's target, with `access`, and checks that it is not a
    /// reparse point and that its final path is `path`, so that no component
    /// on the way was a junction, a link or a mount point either.
    ///
    /// No handle here shares delete access, but a handle restricts other opens
    /// only when it holds a right Windows counts for sharing (reading or
    /// writing data, executing, deleting); READ_CONTROL, WRITE_DAC and
    /// WRITE_OWNER do not count. With `pin`, a folder is therefore opened with
    /// list and traverse rights as well, and while this value lives it cannot
    /// be renamed, deleted or replaced through its name. A propagating write
    /// needs that, because the inherited entries reach the children by name.
    /// The pin does not hold the folder's ancestors: one of them can still be
    /// renamed and replaced by a junction, which changes what the path names,
    /// though not what this handle names. A propagating write therefore checks
    /// the path again when it is done ([`Self::confirm_path_or_restore`]).
    ///
    /// Files are never pinned. A write through the handle lands on the
    /// checked file even if it is renamed meanwhile, and a counted right would
    /// make the open fail while an editor holds the file without sharing it.
    fn open(path: &str, access: u32, pin: bool) -> Result<Self, SandboxError> {
        let object = Self::open_once(path, access)?;
        if !pin || !object.is_directory() {
            return Ok(object);
        }
        let mut pinned = Self::open_once(path, access | PIN_FOLDER_ACCESS)?;
        if pinned.identity != object.identity {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "BoundObject::open",
                format!("ACL target changed while it was opened: {path}"),
            ));
        }
        pinned.pinned = true;
        Ok(pinned)
    }

    fn open_once(path: &str, access: u32) -> Result<Self, SandboxError> {
        let raw = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                access | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        let handle = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(ACL target)")? };
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(handle.raw(), &mut information) } == 0 {
            return Err(win32_error(
                ErrorStage::Acl,
                "GetFileInformationByHandle(ACL target)",
            ));
        }
        if information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "BoundObject::open",
                format!("ACL target is a reparse point: {path}"),
            ));
        }
        if !super::trusted_file::is_final_path(handle.raw(), path)? {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "GetFinalPathNameByHandleW",
                format!("ACL target is reached through a junction, link or mount point: {path}"),
            ));
        }
        Ok(Self {
            handle,
            path: path.to_owned(),
            identity: AclObjectIdentity {
                volume_serial_number: information.dwVolumeSerialNumber,
                file_index: (u64::from(information.nFileIndexHigh) << 32)
                    | u64::from(information.nFileIndexLow),
            },
            attributes: information.dwFileAttributes,
            links: information.nNumberOfLinks,
            pinned: false,
        })
    }

    fn is_directory(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }

    /// A snapshot of a hard-linked file would restore the DACL of a file
    /// that other names share, so it is refused.
    fn refuse_hard_links(&self) -> Result<(), SandboxError> {
        if !self.is_directory() && self.links > 1 {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "AclSnapshot::capture",
                "ACL snapshot target is hard-linked",
            ));
        }
        Ok(())
    }

    fn expect_identity(&self, expected: &AclObjectIdentity) -> Result<(), SandboxError> {
        if &self.identity != expected {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "AclSnapshot::verify_current_identity",
                "ACL target object identity changed",
            ));
        }
        Ok(())
    }

    /// Checks that the path still names this object, with no reparse point
    /// on it.
    fn verify_path(&self) -> Result<(), SandboxError> {
        validate_path_components(&self.path)?;
        Self::open_once(&self.path, READ_CONTROL)?.expect_identity(&self.identity)
    }

    /// After a propagating write: when the path no longer names this object,
    /// writes `previous` back through the same handle and fails.
    fn confirm_path_or_restore(&self, previous: *const ACL) -> Result<(), SandboxError> {
        self.verify_path().map_err(|error| {
            merge_acl_error(error, set_dacl_propagating(self.handle.raw(), previous))
        })
    }

    fn security(&self, information: u32) -> Result<LocalDescriptor, SandboxError> {
        security_of(self.handle.raw(), information)
    }

    fn set_descriptor_only(
        &self,
        descriptor: PSECURITY_DESCRIPTOR,
        information: u32,
    ) -> Result<(), SandboxError> {
        set_descriptor_only(self.handle.raw(), descriptor, information)
    }

    fn explicit_aces(&self, sid: &str, ace_type: u8) -> Result<Vec<ExplicitAce>, SandboxError> {
        let sid = parse_sid(sid)?;
        dacl_explicit_aces(
            self.security(DACL_SECURITY_INFORMATION)?.dacl,
            &sid,
            ace_type,
        )
    }

    fn owned_by(&self, owners: &SandboxOwners) -> Result<bool, SandboxError> {
        Ok(owners.own(self.security(OWNER_SECURITY_INFORMATION)?.owner))
    }

    /// Applies each pass of entries to the result of the previous pass and
    /// writes the final DACL once, so a revoke followed by a grant propagates
    /// to the descendants a single time. A folder must be pinned. Afterwards
    /// the path must still name this object; otherwise, or when propagation
    /// fails, the previous DACL is written back through the same handle.
    fn update_dacl(&self, passes: &[&[EXPLICIT_ACCESS_W]]) -> Result<(), SandboxError> {
        self.require_pin()?;
        let before = self.security(DACL_SECURITY_INFORMATION)?;
        let composed = compose_dacl(before.dacl, passes)?;
        if let Err(error) = set_dacl_propagating(self.handle.raw(), composed.0) {
            return Err(merge_acl_error(
                error,
                set_dacl_propagating(self.handle.raw(), before.dacl),
            ));
        }
        self.confirm_path_or_restore(before.dacl)
    }

    fn require_pin(&self) -> Result<(), SandboxError> {
        if self.is_directory() && !self.pinned {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "BoundObject",
                "a propagating DACL write needs a pinned folder handle",
            ));
        }
        Ok(())
    }

    /// Adds non-inheritable `entries` to this object's DACL without
    /// re-deriving the inherited entries of its descendants:
    /// `SetKernelObjectSecurity` writes only the object's own descriptor,
    /// whereas `SetSecurityInfo` walks the subtree. The descriptor's
    /// auto-inherited and protected flags are kept.
    fn add_entries_without_propagation(
        &self,
        entries: &[EXPLICIT_ACCESS_W],
    ) -> Result<(), SandboxError> {
        let before = self.security(DACL_SECURITY_INFORMATION)?;
        let composed = compose_dacl(before.dacl, &[entries])?;
        set_dacl_only(self.handle.raw(), composed.0, before.control()?)
    }

    /// Writes the deny `entry` for the sandbox account on this object.
    ///
    /// With `owners`, the object is first taken from the sandbox when the
    /// sandbox owns it (see [`SandboxOwners`]), and for a folder so is every
    /// object below it that the sandbox owns, before and after the
    /// propagating write: a command of a session that is already running can
    /// create objects in the folder until the inherited deny reaches theirs.
    /// A folder's write ends with a check that its path still names it. When a
    /// folder's write fails, its previous DACL is written back.
    ///
    /// The object's own entries are kept even when the sandbox owned it: the
    /// explicit deny is ordered before every explicit allow, and children
    /// inherit the folder's entries in that order, so an allow the sandbox
    /// added to the object itself cannot outrank the deny. Objects below it
    /// are different, because their own allows come before inherited denies.
    fn write_deny_guard(
        &self,
        owners: Option<&SandboxOwners>,
        entry: &EXPLICIT_ACCESS_W,
    ) -> Result<(), SandboxError> {
        // A folder is listed through this handle, and its write propagates.
        self.require_pin()?;
        let folder = self.is_directory();
        if let Some(owners) = owners {
            take_from_sandbox(self.handle.raw(), owners, false)?;
            if folder {
                take_tree_from_sandbox(self.handle.raw(), owners)?;
            }
        }
        let before = self.security(DACL_SECURITY_INFORMATION)?;
        let composed = compose_dacl(before.dacl, &[std::slice::from_ref(entry)])?;
        if !folder {
            return set_dacl_only(self.handle.raw(), composed.0, before.control()?);
        }
        let write = || -> Result<(), SandboxError> {
            set_dacl_propagating(self.handle.raw(), composed.0)?;
            if let Some(owners) = owners {
                let mut rounds = 0;
                while take_tree_from_sandbox(self.handle.raw(), owners)? > 0 {
                    rounds += 1;
                    if rounds > GUARD_TREE_ROUNDS {
                        return Err(SandboxError::new(
                            ErrorStage::Acl,
                            "BoundObject::write_deny_guard",
                            format!(
                                "sandboxed objects kept appearing in a folder being guarded: {}",
                                self.path
                            ),
                        ));
                    }
                    // What was taken lost its own entries and inherits again;
                    // propagating once more gives it the folder's, the deny
                    // among them.
                    set_dacl_propagating(self.handle.raw(), composed.0)?;
                }
            }
            self.verify_path()
        };
        write().map_err(|error| {
            merge_acl_error(error, set_dacl_propagating(self.handle.raw(), before.dacl))
        })
    }
}

/// How many times a guarded folder is walked again after it propagated and
/// still had objects of the sandbox. Each walk finds only objects created
/// while the previous propagation ran, so more rounds mean a command is
/// racing the guard on purpose, and the guard fails instead of looping.
const GUARD_TREE_ROUNDS: usize = 2;

/// A security descriptor allocated by `GetSecurityInfo`, freed on drop. The
/// owner and DACL point into it.
struct LocalDescriptor {
    descriptor: PSECURITY_DESCRIPTOR,
    owner: PSID,
    dacl: *mut ACL,
}

impl LocalDescriptor {
    fn control(&self) -> Result<u16, SandboxError> {
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(self.descriptor, &mut control, &mut revision) }
            == 0
        {
            return Err(win32_error(ErrorStage::Acl, "GetSecurityDescriptorControl"));
        }
        Ok(control)
    }

    /// A copy of the self-relative descriptor.
    fn bytes(&self) -> Vec<u8> {
        let length = unsafe { GetSecurityDescriptorLength(self.descriptor) } as usize;
        unsafe { std::slice::from_raw_parts(self.descriptor as *const u8, length) }.to_vec()
    }
}

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        free_local(self.descriptor);
    }
}

/// An ACL allocated by `SetEntriesInAclW`, freed on drop.
struct LocalAcl(*mut ACL);

impl Drop for LocalAcl {
    fn drop(&mut self) {
        free_local(self.0.cast());
    }
}

/// Applies each pass of `entries` to the result of the previous one,
/// starting from `source` (which may be null). `passes` must not be empty.
fn compose_dacl(
    source: *mut ACL,
    passes: &[&[EXPLICIT_ACCESS_W]],
) -> Result<LocalAcl, SandboxError> {
    let mut composed = LocalAcl(null_mut());
    for entries in passes {
        let from = if composed.0.is_null() {
            source
        } else {
            composed.0
        };
        let mut next: *mut ACL = null_mut();
        let status =
            unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), from, &mut next) };
        if status != 0 {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "SetEntriesInAclW",
                "failed to compose the new DACL",
            )
            .with_win32_error(status));
        }
        composed = LocalAcl(next);
    }
    if composed.0.is_null() {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SetEntriesInAclW",
            "no DACL entries to compose",
        ));
    }
    Ok(composed)
}

fn security_of(handle: HANDLE, information: u32) -> Result<LocalDescriptor, SandboxError> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            information,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        free_local(descriptor);
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetSecurityInfo",
            "failed to read the security descriptor",
        )
        .with_win32_error(status));
    }
    Ok(LocalDescriptor {
        descriptor,
        owner,
        dacl,
    })
}

/// Writes `dacl` through `handle`; Windows propagates its inheritable entries
/// to the existing children. A null `dacl` is written as it is: it restores
/// an object that had none.
fn set_dacl_propagating(handle: HANDLE, dacl: *const ACL) -> Result<(), SandboxError> {
    let status = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SetSecurityInfo",
            "failed to apply the composed DACL",
        )
        .with_win32_error(status));
    }
    Ok(())
}

/// Writes `dacl` to the object of `handle` alone, keeping the
/// auto-inherited and protected bits of `control`.
fn set_dacl_only(handle: HANDLE, dacl: *mut ACL, control: u16) -> Result<(), SandboxError> {
    let mut absolute = SECURITY_DESCRIPTOR::default();
    let absolute_ptr = (&mut absolute as *mut SECURITY_DESCRIPTOR).cast();
    // SECURITY_DESCRIPTOR_REVISION is 1.
    if unsafe { InitializeSecurityDescriptor(absolute_ptr, 1) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "InitializeSecurityDescriptor"));
    }
    if unsafe { SetSecurityDescriptorDacl(absolute_ptr, 1, dacl, 0) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "SetSecurityDescriptorDacl"));
    }
    let kept = SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
    if unsafe { SetSecurityDescriptorControl(absolute_ptr, kept, control & kept) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "SetSecurityDescriptorControl"));
    }
    set_descriptor_only(handle, absolute_ptr, DACL_SECURITY_INFORMATION)
}

fn set_descriptor_only(
    handle: HANDLE,
    descriptor: PSECURITY_DESCRIPTOR,
    information: u32,
) -> Result<(), SandboxError> {
    if unsafe { SetKernelObjectSecurity(handle, information, descriptor) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "SetKernelObjectSecurity"));
    }
    Ok(())
}

/// The owners that let a sandboxed command rewrite an object's DACL, and
/// the owner the broker gives such an object instead.
///
/// Windows grants an object's owner READ_CONTROL and WRITE_DAC before it reads
/// the DACL, so no deny entry takes them away. A write-restricted token keeps
/// that right when the owner SID is in both of its SID lists. The account SID
/// is (Git Bash needs it as a restricting SID), and so are Everyone and
/// RESTRICTED, so a deny on an object one of them owns, such as a `.git` a
/// sandboxed `git init` made or a file an earlier session created at a denied
/// path, could be removed by any session. Only objects of these three owners
/// are taken. A command cannot make itself the owner of anything else: it
/// holds no privilege, and WRITE_OWNER lets a token name only itself (or an
/// owner group it holds) as owner. An object of any other owner, the user
/// who opened the workspace included, is left as it is: the sandbox cannot
/// use that ownership, and changing it would take the user's own files.
///
/// An `OWNER RIGHTS` (S-1-3-4) entry would also cancel the implicit right
/// without a change of owner, which is how the session token's default DACL
/// limits the owner of objects created without inherited entries. It is not
/// used here because it cancels the right for every owner: inherited from a
/// guarded folder, it would also take it from the user on the user's own
/// files. It would also not undo what a command already wrote while it owned
/// an object: a protected DACL or an explicit allow.
///
/// Taking requires the broker's backup and restore privileges: they open an
/// object whose DACL a command rewrote to shut SYSTEM out, and name
/// Administrators as its owner. A process without them (tests, tools run by a
/// user) writes the deny alone, as before.
struct SandboxOwners {
    sids: [OwnedSid; 3],
    administrators: OwnedSid,
}

impl SandboxOwners {
    fn new(account_sid: &str) -> Result<Self, SandboxError> {
        Ok(Self {
            sids: [
                parse_sid(account_sid)?,
                parse_sid("S-1-1-0")?,
                parse_sid("S-1-5-12")?,
            ],
            administrators: parse_sid("S-1-5-32-544")?,
        })
    }

    fn account(&self) -> &OwnedSid {
        &self.sids[0]
    }

    /// Whether an object owned by `owner` is one the sandbox may rewrite.
    fn own(&self, owner: PSID) -> bool {
        !owner.is_null()
            && self
                .sids
                .iter()
                .any(|sid| unsafe { EqualSid(owner, sid.as_ptr()) } != 0)
    }
}

/// Gives the object of `handle`, opened with READ_CONTROL, WRITE_DAC and
/// WRITE_OWNER, to the Administrators group when the sandbox owns it, and
/// returns whether it did. With `strip`, the object also loses every explicit
/// entry except the account's own denies, and inherits again: it ends up as
/// if it had been created now in its folder. A command that owned it could
/// have protected its DACL, which keeps inherited denies out, or added an
/// explicit allow, which comes before them.
fn take_from_sandbox(
    handle: HANDLE,
    owners: &SandboxOwners,
    strip: bool,
) -> Result<bool, SandboxError> {
    let current = security_of(
        handle,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
    )?;
    if !owners.own(current.owner) {
        return Ok(false);
    }
    let mut absolute = SECURITY_DESCRIPTOR::default();
    let absolute_ptr = (&mut absolute as *mut SECURITY_DESCRIPTOR).cast();
    // SECURITY_DESCRIPTOR_REVISION is 1.
    if unsafe { InitializeSecurityDescriptor(absolute_ptr, 1) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "InitializeSecurityDescriptor"));
    }
    if unsafe { SetSecurityDescriptorOwner(absolute_ptr, owners.administrators.as_ptr(), 0) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "SetSecurityDescriptorOwner"));
    }
    set_descriptor_only(handle, absolute_ptr, OWNER_SECURITY_INFORMATION)?;
    if strip {
        let mut kept = inherited_and_account_denies(current.dacl, owners.account())?;
        let control = (current.control()? | SE_DACL_AUTO_INHERITED) & !SE_DACL_PROTECTED;
        set_dacl_only(handle, kept.as_mut_ptr().cast(), control)?;
    }
    Ok(true)
}

/// A copy of `dacl` (which may be null) holding only its inherited entries
/// and its explicit denies for `account`, in their order.
fn inherited_and_account_denies(
    dacl: *mut ACL,
    account: &OwnedSid,
) -> Result<Vec<u64>, SandboxError> {
    let (size, revision, count) = if dacl.is_null() {
        (std::mem::size_of::<ACL>(), ACL_REVISION, 0)
    } else {
        let header = unsafe { *dacl };
        (
            usize::from(header.AclSize),
            u32::from(header.AclRevision),
            header.AceCount,
        )
    };
    // An ACL's size is a multiple of four; the u64 buffer aligns it.
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let acl = buffer.as_mut_ptr().cast::<ACL>();
    if unsafe { InitializeAcl(acl, size as u32, revision) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "InitializeAcl"));
    }
    for index in 0..u32::from(count) {
        let mut raw = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
            return Err(win32_error(ErrorStage::Acl, "GetAce"));
        }
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        let inherited = u32::from(header.AceFlags) & INHERITED_ACE != 0;
        let account_deny = header.AceType == ACCESS_DENIED && {
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            let sid: PSID = unsafe { std::ptr::addr_of_mut!((*ace).SidStart) }.cast();
            let equal = unsafe { EqualSid(sid, account.as_ptr()) };
            equal != 0
        };
        if (inherited || account_deny)
            && unsafe { AddAce(acl, revision, u32::MAX, raw, u32::from(header.AceSize)) } == 0
        {
            return Err(win32_error(ErrorStage::Acl, "AddAce"));
        }
    }
    Ok(buffer)
}

/// Takes every object below the folder of `root` that the sandbox owns from
/// it (see [`take_from_sandbox`]) and returns how many there were.
///
/// Entries are listed through the held folder handles and each is opened by
/// its file ID, never by name, so a junction or link planted below the
/// folder is not followed and cannot send a write elsewhere: a reparse point
/// is handled as an object of its own and not descended into.
fn take_tree_from_sandbox(root: HANDLE, owners: &SandboxOwners) -> Result<usize, SandboxError> {
    let mut taken = 0;
    // `None` is the root itself, which the caller handles.
    let mut folders: Vec<Option<FILE_ID_128>> = vec![None];
    while let Some(folder) = folders.pop() {
        let opened = match folder {
            None => None,
            Some(id) => match open_by_id(root, &id, READ_CONTROL | FILE_LIST_DIRECTORY)? {
                Some(handle) => {
                    taken += take_if_sandbox_owned(root, &id, handle.raw(), owners)?;
                    Some(handle)
                }
                None => continue,
            },
        };
        let listed = opened.as_ref().map_or(root, OwnedHandle::raw);
        for (id, attributes) in folder_entries(listed)? {
            if attributes & FILE_ATTRIBUTE_DIRECTORY != 0
                && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            {
                folders.push(Some(id));
                continue;
            }
            if let Some(child) = open_by_id(root, &id, READ_CONTROL)? {
                taken += take_if_sandbox_owned(root, &id, child.raw(), owners)?;
            }
        }
    }
    Ok(taken)
}

/// Reads the owner through `handle`, and only for an object the sandbox
/// owns opens it again by `id` with the rights to take it, so the walk asks
/// for no more than READ_CONTROL on everything else.
fn take_if_sandbox_owned(
    volume: HANDLE,
    id: &FILE_ID_128,
    handle: HANDLE,
    owners: &SandboxOwners,
) -> Result<usize, SandboxError> {
    if !owners.own(security_of(handle, OWNER_SECURITY_INFORMATION)?.owner) {
        return Ok(0);
    }
    let Some(writable) = open_by_id(volume, id, READ_CONTROL | WRITE_DAC | WRITE_OWNER)? else {
        return Ok(0);
    };
    Ok(usize::from(take_from_sandbox(
        writable.raw(),
        owners,
        true,
    )?))
}

/// Opens the object with file ID `id` on the volume of `volume`, itself and
/// not a reparse point's target. `None` when it was removed after it was
/// listed. The handle shares everything: the walk must not get in the way of
/// the user's tools.
fn open_by_id(
    volume: HANDLE,
    id: &FILE_ID_128,
    access: u32,
) -> Result<Option<OwnedHandle>, SandboxError> {
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: ExtendedFileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            ExtendedFileId: *id,
        },
    };
    let raw = unsafe {
        OpenFileById(
            volume,
            &descriptor,
            access | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        let error = unsafe { GetLastError() };
        if matches!(
            error,
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_INVALID_PARAMETER
        ) {
            return Ok(None);
        }
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "OpenFileById",
            "cannot open an object in a guarded folder",
        )
        .with_win32_error(error));
    }
    Ok(Some(unsafe { OwnedHandle::from_raw(raw, "OpenFileById")? }))
}

/// The entries of the folder of `folder` (without `.` and `..`), by file ID,
/// with their attributes.
fn folder_entries(folder: HANDLE) -> Result<Vec<(FILE_ID_128, u32)>, SandboxError> {
    const DOT: u16 = b'.' as u16;
    let name_offset = std::mem::offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
    // Entries are aligned to eight bytes; so is a u64 buffer.
    let mut buffer = vec![0u64; 8 * 1024];
    let size = buffer.len() * 8;
    let mut entries = Vec::new();
    let mut class = FileIdExtdDirectoryRestartInfo;
    loop {
        let listed = unsafe {
            GetFileInformationByHandleEx(folder, class, buffer.as_mut_ptr().cast(), size as u32)
        };
        if listed == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_NO_MORE_FILES {
                return Ok(entries);
            }
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "GetFileInformationByHandleEx",
                "cannot list a guarded folder",
            )
            .with_win32_error(error));
        }
        class = FileIdExtdDirectoryInfo;
        let base = buffer.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            if offset + name_offset > size {
                return Err(malformed_listing());
            }
            let entry = unsafe { base.add(offset) }.cast::<FILE_ID_EXTD_DIR_INFO>();
            let (next, attributes, id, name_bytes) = unsafe {
                (
                    std::ptr::addr_of!((*entry).NextEntryOffset).read_unaligned(),
                    std::ptr::addr_of!((*entry).FileAttributes).read_unaligned(),
                    std::ptr::addr_of!((*entry).FileId).read_unaligned(),
                    std::ptr::addr_of!((*entry).FileNameLength).read_unaligned() as usize,
                )
            };
            if offset + name_offset + name_bytes > size {
                return Err(malformed_listing());
            }
            let name = unsafe {
                std::slice::from_raw_parts(
                    std::ptr::addr_of!((*entry).FileName).cast::<u16>(),
                    name_bytes / 2,
                )
            };
            if name != [DOT] && name != [DOT, DOT] {
                entries.push((id, attributes));
            }
            if next == 0 {
                break;
            }
            offset += next as usize;
        }
    }
}

fn malformed_listing() -> SandboxError {
    SandboxError::new(
        ErrorStage::Acl,
        "GetFileInformationByHandleEx",
        "folder listing is malformed",
    )
}

#[derive(Debug)]
pub struct AclTransaction {
    snapshots: Vec<AclSnapshot>,
    committed: bool,
}

pub fn writable_root_acl_paths(root: &str) -> Result<Vec<String>, SandboxError> {
    let root = normalize_windows_path(root)?;
    let parent = parent_path(&root).ok_or_else(|| {
        SandboxError::new(
            ErrorStage::Acl,
            "writable_root_acl_paths",
            "writable root has no parent",
        )
    })?;
    if is_volume_or_share_root(&root) || is_volume_or_share_root(&parent) {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "writable_root_acl_paths",
            "volume and UNC share roots are not eligible for ACL mutation",
        ));
    }
    Ok(vec![root, parent])
}

pub fn apply_materialized_deny_read(
    materialization: &ReadMaterialization,
    account_sid: &str,
) -> Result<Vec<AclSnapshot>, SandboxError> {
    let mut snapshots: Vec<AclSnapshot> = Vec::new();
    for path in &materialization.deny_paths {
        let snapshot = AclSnapshot::capture(path)?;
        if let Err(error) = apply_deny_read(path, account_sid) {
            for previous in snapshots.iter().rev() {
                let _ = previous.restore();
            }
            return Err(error);
        }
        snapshots.push(snapshot);
    }
    Ok(snapshots)
}

/// Apply an account-scoped deny-write ACE to each concrete denyWrite path.
/// The caller receives original descriptors and must keep them in its lease.
pub fn apply_materialized_deny_write(
    materialization: &ReadMaterialization,
    account_sid: &str,
) -> Result<Vec<AclSnapshot>, SandboxError> {
    apply_materialized_deny(
        materialization,
        account_sid,
        DENY_WRITE_PERMISSIONS,
        "deny-write",
    )
}

/// Grant a broker-selected read identity access to one concrete read root.
///
/// The caller must capture an [`AclSnapshot`] before invoking this function
/// when the change needs to survive session cleanup or service restart. The
/// function itself performs a transactional DACL update and refuses roots
/// whose ownership boundary cannot be safely restored.
pub fn apply_read_root(root: &str, read_sid: &str) -> Result<(), SandboxError> {
    apply_package_root(root, read_sid, READ_ROOT_PERMISSIONS)
}

pub fn apply_app_container_write_root(root: &str, package_sid: &str) -> Result<(), SandboxError> {
    apply_package_root(
        root,
        package_sid,
        READ_ROOT_PERMISSIONS | WORKSPACE_WRITE_PERMISSIONS,
    )
}

fn apply_package_root(root: &str, read_sid: &str, permissions: u32) -> Result<(), SandboxError> {
    let root = normalize_windows_path(root)?;
    if is_volume_or_share_root(&root) {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "apply_read_root",
            "refusing to modify a volume or UNC share root",
        ));
    }
    validate_path_components(&root)?;
    let attributes = unsafe { GetFileAttributesW(wide(&root).as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(win32_error(ErrorStage::Acl, "GetFileAttributesW"));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetFileAttributesW",
            "refusing to apply read ACL to a reparse-point object",
        ));
    }
    let sid = parse_sid(read_sid)?;
    let inheritance = if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
    } else {
        NO_INHERITANCE
    };
    let transaction = AclTransaction::capture(&[&root])?;
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: SET_ACCESS,
        grfInheritance: inheritance,
        Trustee: trustee(sid.as_ptr()),
    };
    if let Err(error) = update_dacl(&root, &[entry]).and_then(|_| verify_dacl_present(&root)) {
        let rollback = transaction.rollback();
        return Err(merge_acl_error(error, rollback));
    }
    transaction.commit();
    Ok(())
}

pub fn materialize_and_apply_deny_read(
    policy: &PolicySnapshot,
    config: &ReadMaterializerConfig,
    account_sid: &str,
) -> Result<(ReadMaterialization, Vec<AclSnapshot>), SandboxError> {
    let materialization = materialize_deny_read(policy, config)?;
    let snapshots = apply_materialized_deny_read(&materialization, account_sid)?;
    Ok((materialization, snapshots))
}

pub fn materialize_and_apply_deny_write(
    policy: &PolicySnapshot,
    config: &ReadMaterializerConfig,
    account_sid: &str,
) -> Result<(ReadMaterialization, Vec<AclSnapshot>), SandboxError> {
    let materialization = crate::read_isolation::materialize_deny_write(policy, config)?;
    let snapshots = apply_materialized_deny_write(&materialization, account_sid)?;
    Ok((materialization, snapshots))
}

fn apply_materialized_deny(
    materialization: &ReadMaterialization,
    account_sid: &str,
    permissions: u32,
    label: &'static str,
) -> Result<Vec<AclSnapshot>, SandboxError> {
    let mut snapshots: Vec<AclSnapshot> = Vec::new();
    for path in &materialization.deny_paths {
        let mut snapshot = AclSnapshot::capture(path)?;
        if let Err(error) = apply_deny(path, account_sid, permissions, label) {
            for previous in snapshots.iter().rev() {
                let _ = previous.restore();
            }
            return Err(error);
        }
        if let Err(error) = snapshot.record_expected_current() {
            let _ = snapshot.restore();
            for previous in snapshots.iter().rev() {
                let _ = previous.restore();
            }
            return Err(error);
        }
        snapshots.push(snapshot);
    }
    Ok(snapshots)
}

fn apply_deny_read(path: &str, account_sid: &str) -> Result<(), SandboxError> {
    apply_deny(path, account_sid, FILE_GENERIC_READ, "deny-read")
}

fn apply_deny(
    path: &str,
    account_sid: &str,
    permissions: u32,
    label: &'static str,
) -> Result<(), SandboxError> {
    let path = normalize_windows_path(path)?;
    validate_path_components(&path)?;
    let owners = SandboxOwners::new(account_sid)?;
    // Taking objects from the sandbox needs the broker's privileges (see
    // `SandboxOwners`); without them the deny is written alone.
    let privileges = BackupRestorePrivileges::enter().ok();
    let take = privileges.as_ref().map(|_| &owners);
    let access = READ_CONTROL | WRITE_DAC | if take.is_some() { WRITE_OWNER } else { 0 };
    let object = BoundObject::open(&path, access, true)?;
    let inheritance = if object.is_directory() {
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
    } else {
        NO_INHERITANCE
    };
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: inheritance,
        Trustee: trustee(owners.account().as_ptr()),
    };
    object.write_deny_guard(take, &entry).map_err(|mut error| {
        error.message = format!("failed to apply {label} DACL: {}", error.message);
        error
    })
}

impl AclTransaction {
    pub fn capture(paths: &[&str]) -> Result<Self, SandboxError> {
        let snapshots = paths
            .iter()
            .map(|path| AclSnapshot::capture(path))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            snapshots,
            committed: false,
        })
    }

    pub fn commit(mut self) {
        self.committed = true;
    }

    pub fn rollback(&self) -> Result<(), SandboxError> {
        let mut first_error = None;
        for snapshot in self.snapshots.iter().rev() {
            if let Err(error) = snapshot.restore() {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for AclTransaction {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.rollback();
        }
    }
}

/// Apply a broker-owned capability SID to a writable directory and prevent
/// deletion of that directory through its parent. This intentionally refuses
/// to modify a drive root or UNC share root; provisioning must create and own a
/// dedicated parent directory before this function is used.
pub fn apply_writable_root(root: &str, capability_sid: &str) -> Result<(), SandboxError> {
    let root = normalize_windows_path(root)?;
    if is_volume_or_share_root(&root) {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "apply_writable_root",
            "refusing to modify a volume or UNC share root",
        ));
    }
    validate_path_components(&root)?;
    let attributes = unsafe { GetFileAttributesW(wide(&root).as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(win32_error(ErrorStage::Acl, "GetFileAttributesW"));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetFileAttributesW",
            "writable root is not a directory",
        ));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetFileAttributesW",
            "refusing to apply ACL to a reparse-point directory",
        ));
    }
    let capability = parse_sid(capability_sid)?;
    let parent = parent_path(&root).ok_or_else(|| {
        SandboxError::new(
            ErrorStage::Acl,
            "apply_writable_root",
            "writable root has no safe parent directory",
        )
    })?;
    if is_volume_or_share_root(&parent) {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "apply_writable_root",
            "parent is a volume or UNC share root; provision a managed sandbox parent",
        ));
    }
    validate_path_components(&parent)?;
    let transaction = AclTransaction::capture(&[&root, &parent])?;
    let result = update_dacl(
        &root,
        &[grant_entry(
            capability.as_ptr(),
            WORKSPACE_WRITE_PERMISSIONS,
        )],
    );
    if let Err(error) = result {
        let rollback = transaction.rollback();
        return Err(merge_acl_error(error, rollback));
    }
    let everyone = parse_sid("S-1-1-0")?;
    let result = update_dacl(&parent, &[deny_entry(everyone.as_ptr(), FILE_DELETE_CHILD)])
        .and_then(|_| verify_dacl_present(&root))
        .and_then(|_| verify_dacl_present(&parent));
    if let Err(error) = result {
        let rollback = transaction.rollback();
        return Err(merge_acl_error(error, rollback));
    }
    transaction.commit();
    Ok(())
}

fn merge_acl_error(primary: SandboxError, rollback: Result<(), SandboxError>) -> SandboxError {
    if let Err(rollback) = rollback {
        SandboxError::new(
            ErrorStage::Acl,
            "AclTransaction",
            format!("{}; rollback failed: {}", primary.message, rollback.message),
        )
        .with_win32_error(rollback.win32_error.unwrap_or(0))
    } else {
        primary
    }
}

fn grant_entry(sid: PSID, permissions: u32) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: SET_ACCESS,
        grfInheritance: CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
        Trustee: trustee(sid),
    }
}

fn deny_entry(sid: PSID, permissions: u32) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: trustee(sid),
    }
}

fn trustee(sid: PSID) -> TRUSTEE_W {
    TRUSTEE_W {
        pMultipleTrustee: null_mut(),
        MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstrName: sid as *mut u16,
    }
}

fn update_dacl(path: &str, entries: &[EXPLICIT_ACCESS_W]) -> Result<(), SandboxError> {
    update_dacl_in_passes(path, &[entries])
}

/// Applies each pass of entries to the result of the previous pass and writes
/// the final DACL once, with propagation, through a handle bound to the
/// object `path` names (see [`BoundObject::update_dacl`]).
fn update_dacl_in_passes(path: &str, passes: &[&[EXPLICIT_ACCESS_W]]) -> Result<(), SandboxError> {
    let path = normalize_windows_path(path)?;
    BoundObject::open(&path, READ_CONTROL | WRITE_DAC, true)?.update_dacl(passes)
}

fn verify_dacl_present(path: &str) -> Result<(), SandboxError> {
    let path = wide(path);
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    let present = status == 0 && !dacl.is_null();
    free_local(descriptor);
    if !present {
        let code = if status == 0 {
            unsafe { GetLastError() }
        } else {
            status
        };
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetNamedSecurityInfoW",
            "DACL verification failed",
        )
        .with_win32_error(code));
    }
    Ok(())
}

/// Reports whether `path` itself carries an explicit allow ACE for `sid` that
/// is inherited by files and subdirectories and grants every bit in `mask`.
///
/// Inherited ACEs do not count, so a grant on an ancestor never makes a
/// directory look as if it owned its own grant.
pub fn has_inheritable_allow_ace(path: &str, sid: &str, mask: u32) -> Result<bool, SandboxError> {
    let inheritable = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    Ok(explicit_aces(path, sid, ACCESS_ALLOWED)?
        .iter()
        .any(|ace| ace.flags & inheritable == inheritable && ace.mask & mask == mask))
}

/// One explicit ACE: its inheritance flags (`OBJECT_INHERIT_ACE`,
/// `CONTAINER_INHERIT_ACE`, `NO_PROPAGATE_INHERIT_ACE`, `INHERIT_ONLY_ACE`)
/// and its access mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExplicitAce {
    flags: u32,
    mask: u32,
}

const INHERITANCE_FLAGS: u32 = 0x0f;
// ACCESS_ALLOWED_ACE_TYPE and ACCESS_DENIED_ACE_TYPE; their constants live in
// a windows-sys feature this crate does not otherwise need.
const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;

/// Lists the explicit, non-inherited ACEs of `ace_type` that `path` holds for
/// `sid`. Allowed and denied ACEs share the `ACCESS_ALLOWED_ACE` layout.
fn explicit_aces(path: &str, sid: &str, ace_type: u8) -> Result<Vec<ExplicitAce>, SandboxError> {
    explicit_aces_on(SE_FILE_OBJECT, path, sid, ace_type)
}

fn explicit_aces_on(
    object: SE_OBJECT_TYPE,
    path: &str,
    sid: &str,
    ace_type: u8,
) -> Result<Vec<ExplicitAce>, SandboxError> {
    let sid = parse_sid(sid)?;
    let wide_path = wide(path);
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            object,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        free_local(descriptor);
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetNamedSecurityInfoW",
            "failed to read the DACL",
        )
        .with_win32_error(status));
    }
    let aces = dacl_explicit_aces(dacl, &sid, ace_type);
    free_local(descriptor);
    aces
}

/// The explicit ACEs of `ace_type` for `sid` in `dacl` (which may be null).
fn dacl_explicit_aces(
    dacl: *mut ACL,
    sid: &OwnedSid,
    ace_type: u8,
) -> Result<Vec<ExplicitAce>, SandboxError> {
    let mut aces = Vec::new();
    let count = if dacl.is_null() {
        0
    } else {
        unsafe { (*dacl).AceCount }
    };
    for index in 0..u32::from(count) {
        let mut raw = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
            return Err(win32_error(ErrorStage::Acl, "GetAce"));
        }
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        let flags = u32::from(header.AceFlags);
        if header.AceType != ace_type || flags & INHERITED_ACE != 0 {
            continue;
        }
        let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
        let ace_sid: PSID = unsafe { std::ptr::addr_of_mut!((*ace).SidStart) }.cast();
        if unsafe { EqualSid(ace_sid, sid.as_ptr()) } != 0 {
            aces.push(ExplicitAce {
                flags: flags & INHERITANCE_FLAGS,
                mask: unsafe { (*ace).Mask },
            });
        }
    }
    Ok(aces)
}

/// Serializes the slow path of [`ensure_persistent_workspace_grant`] inside
/// the broker, so concurrent sessions never propagate the same grant twice.
static WORKSPACE_GRANT_UPDATE: Mutex<()> = Mutex::new(());

/// The exact explicit ACEs a workspace capability holds on its root.
fn workspace_grant_aces() -> [ExplicitAce; 2] {
    [
        ExplicitAce {
            flags: 0,
            mask: WORKSPACE_ROOT_PERMISSIONS,
        },
        ExplicitAce {
            flags: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE,
            mask: WORKSPACE_CHILD_PERMISSIONS,
        },
    ]
}

/// Whether `root` holds exactly the workspace grant for `sid`: the root-only
/// ACE and the inherit-only ACE, and no other explicit allow for `sid`.
pub fn workspace_grant_is_current(root: &str, sid: &str) -> Result<bool, SandboxError> {
    Ok(is_workspace_grant(&explicit_aces(
        root,
        sid,
        ACCESS_ALLOWED,
    )?))
}

fn is_workspace_grant(aces: &[ExplicitAce]) -> bool {
    let expected = workspace_grant_aces();
    aces.len() == expected.len() && expected.iter().all(|ace| aces.contains(ace))
}

/// Gives the workspace capability `sid` write access below `root` and keeps it
/// there across sessions. Returns whether the DACL had to change.
///
/// Only sandbox tokens for this workspace carry `sid` as a restricting SID, and
/// a write-restricted token needs a restricting SID granted for every write and
/// for DELETE, so the grant is usable only by this workspace's sandboxed
/// processes. Leaving it in place removes the per-session propagation over
/// every file in the workspace; when it is already present this is one DACL
/// read.
///
/// The root itself gets no DELETE, so a sandboxed process cannot delete it
/// through its own DACL; [`ensure_parent_delete_guard`] covers deletion through
/// the parent. FILE_DELETE_CHILD is withheld everywhere: a write-restricted
/// token's FILE_DELETE_CHILD is checked only against its ordinary SIDs, and the
/// sandbox account is a standing member of this workspace group, so granting it
/// would let any session delete entries, including denyWrite carve-outs,
/// through their directory regardless of restricting SIDs.
///
/// The grant is written through a pinned handle of the folder that was
/// checked (see [`BoundObject`]): a folder swapped for a junction, before or
/// during the write, makes it fail rather than land on the junction's target.
pub fn ensure_persistent_workspace_grant(root: &str, sid: &str) -> Result<bool, SandboxError> {
    let root = normalize_windows_path(root)?;
    if is_volume_or_share_root(&root) {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "ensure_persistent_workspace_grant",
            "refusing to grant a volume or UNC share root",
        ));
    }
    validate_path_components(&root)?;
    let current = |folder: &BoundObject| -> Result<bool, SandboxError> {
        if !folder.is_directory() {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "ensure_persistent_workspace_grant",
                "workspace root is not a directory",
            ));
        }
        Ok(is_workspace_grant(
            &folder.explicit_aces(sid, ACCESS_ALLOWED)?,
        ))
    };
    if current(&BoundObject::open(&root, READ_CONTROL, false)?)? {
        return Ok(false);
    }
    let _update = WORKSPACE_GRANT_UPDATE.lock().map_err(|_| {
        SandboxError::new(
            ErrorStage::Acl,
            "ensure_persistent_workspace_grant",
            "workspace grant lock poisoned",
        )
    })?;
    // Held until the grant has propagated and the path was checked again.
    let folder = BoundObject::open(&root, READ_CONTROL | WRITE_DAC, true)?;
    // Another session may have applied the grant while this one waited.
    if current(&folder)? {
        return Ok(false);
    }
    let owned_sid = parse_sid(sid)?;
    let revoke = EXPLICIT_ACCESS_W {
        grfAccessPermissions: 0,
        grfAccessMode: REVOKE_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: trustee(owned_sid.as_ptr()),
    };
    let grants = workspace_grant_aces().map(|ace| EXPLICIT_ACCESS_W {
        grfAccessPermissions: ace.mask,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: ace.flags,
        Trustee: trustee(owned_sid.as_ptr()),
    });
    // Replace any older explicit grant for this SID, such as the pre-persistence
    // root ACE that also carried DELETE and FILE_DELETE_CHILD, then propagate once.
    folder.update_dacl(&[&[revoke], &grants])?;
    if !current(&folder)? {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "ensure_persistent_workspace_grant",
            "workspace grant did not converge to the expected ACEs",
        ));
    }
    Ok(true)
}

/// Whether `parent` holds an explicit, non-inheritable ACE denying
/// FILE_DELETE_CHILD to `account_sid`.
pub fn parent_delete_guard_is_current(
    parent: &str,
    account_sid: &str,
) -> Result<bool, SandboxError> {
    Ok(explicit_aces(parent, account_sid, ACCESS_DENIED)?
        .iter()
        .any(|ace| ace.flags == 0 && ace.mask & FILE_DELETE_CHILD != 0))
}

/// Keeps the sandbox account from deleting the workspace root through its
/// parent, and keeps that guard across sessions. Returns whether the parent's
/// DACL had to change.
///
/// A write-restricted token's FILE_DELETE_CHILD is checked only against its
/// ordinary SIDs, so a parent that grants it to Authenticated Users or Everyone
/// would let a sandboxed process delete the workspace root. A deny ACE for the
/// account SID matches every token derived from the account. The ACE is not
/// inheritable, so it is written without propagation: one DACL write instead
/// of re-deriving the inherited ACEs of every file under the parent, which
/// includes unrelated projects.
pub fn ensure_parent_delete_guard(
    workspace_root: &str,
    account_sid: &str,
) -> Result<bool, SandboxError> {
    let root = normalize_windows_path(workspace_root)?;
    let parent = parent_path(&root).ok_or_else(|| {
        SandboxError::new(
            ErrorStage::Acl,
            "ensure_parent_delete_guard",
            "workspace root has no parent",
        )
    })?;
    if is_volume_or_share_root(&parent) {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "ensure_parent_delete_guard",
            "refusing to guard a volume or UNC share root; place the workspace in a subdirectory",
        ));
    }
    ensure_delete_child_guard(&parent, account_sid)
}

/// Keeps the sandbox account from deleting or renaming the entries of
/// `folder` through the folder itself, and keeps that guard across sessions.
/// Returns whether the folder's DACL had to change.
///
/// Used for the parent of a workspace root, and for the folder of every
/// exact denyWrite path: the deny ACE on a protected file or its placeholder
/// covers `DELETE` on the file, but Windows also lets a caller with
/// FILE_DELETE_CHILD on the folder delete any entry, and a write-restricted
/// token's FILE_DELETE_CHILD is checked against its ordinary SIDs only. A
/// folder that grants `Users` full control, as folders at a drive's root can,
/// would otherwise let a sandboxed command delete `.env`, or its placeholder,
/// and put a file of its own there. Workspace grants never include
/// FILE_DELETE_CHILD, so the deny takes nothing a command needs: it deletes
/// through `DELETE` on the entry. The ACE is not inheritable and is written
/// without propagation.
///
/// A folder the sandbox owns, such as one a command created to hold a denied
/// file, is first given to Administrators (see [`SandboxOwners`]): as its
/// owner, any session could remove the deny again and delete the file
/// through it.
pub fn ensure_delete_child_guard(folder: &str, account_sid: &str) -> Result<bool, SandboxError> {
    let folder = normalize_windows_path(folder)?;
    validate_path_components(&folder)?;
    let owners = SandboxOwners::new(account_sid)?;
    // Present, and not on a folder the sandbox could rewrite as its owner.
    let guarded =
        |object: &BoundObject, take: Option<&SandboxOwners>| -> Result<bool, SandboxError> {
            let denied = object
                .explicit_aces(account_sid, ACCESS_DENIED)?
                .iter()
                .any(|ace| ace.flags == 0 && ace.mask & FILE_DELETE_CHILD != 0);
            Ok(denied && !take.map_or(Ok(false), |owners| object.owned_by(owners))?)
        };
    if parent_delete_guard_is_current(&folder, account_sid)?
        && guarded(
            &BoundObject::open(&folder, READ_CONTROL, false)?,
            Some(&owners),
        )?
    {
        return Ok(false);
    }
    let _update = WORKSPACE_GRANT_UPDATE.lock().map_err(|_| {
        SandboxError::new(
            ErrorStage::Acl,
            "ensure_delete_child_guard",
            "workspace grant lock poisoned",
        )
    })?;
    let privileges = BackupRestorePrivileges::enter().ok();
    let take = privileges.as_ref().map(|_| &owners);
    let access = READ_CONTROL | WRITE_DAC | if take.is_some() { WRITE_OWNER } else { 0 };
    let object = BoundObject::open(&folder, access, false)?;
    if guarded(&object, take)? {
        return Ok(false);
    }
    if let Some(owners) = take {
        take_from_sandbox(object.handle.raw(), owners, false)?;
    }
    object.add_entries_without_propagation(&[deny_entry(
        owners.account().as_ptr(),
        FILE_DELETE_CHILD,
    )])?;
    if !guarded(&object, take)? {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "ensure_delete_child_guard",
            "delete guard did not converge",
        ));
    }
    Ok(true)
}

/// Keeps the git metadata of a writable root read-only for the sandbox
/// account, across sessions. Returns whether a DACL had to change.
///
/// Sandboxed git can still read the repository (`status`, `diff`, `log`);
/// commands that write `.git`, such as `add` and `commit`, have to run outside
/// the sandbox after the user approves. See [`crate::git_metadata`] for why
/// the whole git directory is protected. The ACE is for the account SID, so it
/// matches every sandbox token, and like the workspace grant it is checked
/// first and propagated once, not per session.
///
/// A git directory the sandbox owns, such as one a sandboxed `git init` made
/// at the root, is taken from it together with everything in it that it owns
/// (see [`SandboxOwners`]); otherwise any session could, as the owner, remove
/// the deny again. Nested repositories the sandbox owns are left out by
/// [`crate::git_metadata::git_metadata_to_guard`], since the user's git
/// refuses them anyway.
pub fn ensure_git_metadata_guard(
    workspace_root: &str,
    account_sid: &str,
) -> Result<bool, SandboxError> {
    let root = normalize_windows_path(workspace_root)?;
    let targets =
        crate::git_metadata::git_metadata_to_guard(std::path::Path::new(&root), account_sid)
            .map_err(|error| {
                SandboxError::new(ErrorStage::Acl, "ensure_git_metadata_guard", error)
            })?;
    let mut changed = false;
    for target in targets {
        let (path, flags) = match &target {
            crate::git_metadata::GitMetadata::Directory(path) => {
                (path, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
            }
            crate::git_metadata::GitMetadata::File(path) => (path, 0),
        };
        changed |= ensure_deny_ace(&path.to_string_lossy(), account_sid, flags, true)?;
    }
    Ok(changed)
}

const ATTRIBUTE_READ: u32 =
    FILE_READ_ATTRIBUTES | windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;

/// Lets the sandbox account read the attributes of `path`, a directory
/// between a user profile and a tool root, and nothing else: no listing, no
/// inheritance. Path resolution `lstat`s every component (Node's `realpath`
/// does before it loads a script), and the account can see a profile itself
/// only because it may list `C:\Users`; for `scoop` in
/// `C:\Users\me\scoop\apps\nodejs` it fails, so `npm` cannot start. Written
/// without propagation. Returns whether the DACL changed.
pub fn ensure_attribute_read_grant(path: &str, account_sid: &str) -> Result<bool, SandboxError> {
    let path = normalize_windows_path(path)?;
    validate_path_components(&path)?;
    if attribute_read_grant_present(&path, account_sid)? {
        return Ok(false);
    }
    let sid = parse_sid(account_sid)?;
    add_entries_without_propagation(
        &path,
        &[EXPLICIT_ACCESS_W {
            grfAccessPermissions: ATTRIBUTE_READ,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: 0,
            Trustee: trustee(sid.as_ptr()),
        }],
    )?;
    if !attribute_read_grant_present(&path, account_sid)? {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "ensure_attribute_read_grant",
            "attribute grant did not converge",
        ));
    }
    Ok(true)
}

/// Removes every allow ACE for `account_sid` from `path`, without
/// propagation; undoes [`ensure_attribute_read_grant`].
pub fn remove_attribute_read_grant(path: &str, account_sid: &str) -> Result<(), SandboxError> {
    let path = normalize_windows_path(path)?;
    validate_path_components(&path)?;
    if explicit_aces(&path, account_sid, ACCESS_ALLOWED)?.is_empty() {
        return Ok(());
    }
    let sid = parse_sid(account_sid)?;
    add_entries_without_propagation(
        &path,
        &[EXPLICIT_ACCESS_W {
            grfAccessPermissions: 0,
            grfAccessMode: REVOKE_ACCESS,
            grfInheritance: 0,
            Trustee: trustee(sid.as_ptr()),
        }],
    )
}

fn attribute_read_grant_present(path: &str, account_sid: &str) -> Result<bool, SandboxError> {
    Ok(explicit_aces(path, account_sid, ACCESS_ALLOWED)?
        .iter()
        .any(|ace| {
            ace.flags & INHERITANCE_FLAGS == 0 && ace.mask & ATTRIBUTE_READ == ATTRIBUTE_READ
        }))
}

// KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE | WRITE_DAC | WRITE_OWNER
const DENY_KEY_WRITE: u32 = 0x0002 | 0x0004 | 0x0020 | DELETE | WRITE_DAC | WRITE_OWNER;

/// Keeps the sandbox account's profile folder and registry hives read-only
/// for every process running as the account, across sessions. Returns
/// whether a DACL had to change.
///
/// Sessions share the account, and so its profile (Git Bash's default home)
/// and HKCU, which grant the account itself. Writable, they let one session
/// leave code that a later one runs: a `Command Processor\AutoRun` value runs
/// in every `cmd` started without `/d`, a file association in the
/// `<sid>_Classes` hive in every `start`. Removing the account SID from the
/// restricting SIDs would also stop it, but breaks runtimes that create
/// objects whose descriptor names only the user, such as Git Bash's signal
/// pipes. Only sandboxed processes run as the account (the profile service
/// loads and saves the hive as SYSTEM), so a deny ACE for the account SID
/// affects nothing else. Workloads get a private HOME and AppData instead.
pub fn ensure_account_profile_guard(
    profile_dir: &str,
    account_sid: &str,
) -> Result<usize, SandboxError> {
    // The profile is not taken from the account even where the account owns
    // it: the profile service loads, saves and checks it as the account's,
    // and a walk would stop at the hive files it holds open.
    let mut changed = usize::from(ensure_deny_ace(
        profile_dir,
        account_sid,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        false,
    )?);
    for hive in [account_sid.to_owned(), format!("{account_sid}_Classes")] {
        changed += deny_registry_tree(&hive, account_sid)?;
    }
    Ok(changed)
}

/// Adds a write deny for `account_sid`, inherited by new subkeys, to
/// `HKEY_USERS\<subkey>` and every key below it that lacks one. Returns how
/// many keys changed; a hive that is not loaded changes nothing.
///
/// A deny on the hive root alone is not enough: the keys of a user hive carry
/// protected DACLs with their own grant to the user, so nothing inherits it.
/// Link keys (such as `Software\Classes`) are opened as links, not followed.
fn deny_registry_tree(subkey: &str, account_sid: &str) -> Result<usize, SandboxError> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_USERS, KEY_ENUMERATE_SUB_KEYS, REG_OPTION_BACKUP_RESTORE, REG_OPTION_OPEN_LINK,
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
    };
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }
    let sid = parse_sid(account_sid)?;
    // A user hive can hold keys whose DACL grants only the user, which even
    // SYSTEM cannot open. Backup-restore intent with both privileges enabled
    // opens them anyway; without the privileges (tests run as a normal user)
    // an ordinary open is used.
    let privileges = BackupRestorePrivileges::enter().ok();
    let options = if privileges.is_some() {
        REG_OPTION_OPEN_LINK | REG_OPTION_BACKUP_RESTORE
    } else {
        REG_OPTION_OPEN_LINK
    };
    let mut changed = 0;
    let mut stack = vec![subkey.to_owned()];
    while let Some(path) = stack.pop() {
        let mut raw: HKEY = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_USERS,
                wide(&path).as_ptr(),
                options,
                KEY_ENUMERATE_SUB_KEYS | READ_CONTROL | WRITE_DAC,
                &mut raw,
            )
        };
        // The hive is not loaded, or the key was deleted while walking.
        if status == ERROR_FILE_NOT_FOUND {
            continue;
        }
        if status != 0 {
            return Err(registry_error("RegOpenKeyExW", &path, status));
        }
        let key = Key(raw);
        let denied = deny_key_write(key.0, &sid).map_err(|error| {
            let code = error.win32_error.unwrap_or(0);
            registry_error(error.api, &path, code)
        })?;
        if denied {
            changed += 1;
        }
        let mut index = 0;
        loop {
            let mut name = [0u16; 256];
            let mut length = name.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    key.0,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != 0 {
                return Err(registry_error("RegEnumKeyExW", &path, status));
            }
            stack.push(format!(
                "{path}\\{}",
                String::from_utf16_lossy(&name[..length as usize])
            ));
            index += 1;
        }
    }
    Ok(changed)
}

/// Enables the backup and restore privileges for the current thread only,
/// by impersonating the process's own token, until dropped.
struct BackupRestorePrivileges;

impl BackupRestorePrivileges {
    fn enter() -> Result<Self, SandboxError> {
        use windows_sys::Win32::Foundation::LUID;
        use windows_sys::Win32::Security::{
            AdjustTokenPrivileges, ImpersonateSelf, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
            SE_PRIVILEGE_ENABLED, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
            TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
        if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
            return Err(win32_error(ErrorStage::Acl, "ImpersonateSelf"));
        }
        // From here on, dropping the scope reverts the impersonation.
        let scope = Self;
        let mut raw = null_mut();
        if unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                0,
                &mut raw,
            )
        } == 0
        {
            return Err(win32_error(ErrorStage::Acl, "OpenThreadToken"));
        }
        let token = unsafe { OwnedHandle::from_raw(raw, "OpenThreadToken")? };
        for name in ["SeBackupPrivilege", "SeRestorePrivilege"] {
            let mut id = LUID::default();
            if unsafe { LookupPrivilegeValueW(null_mut(), wide(name).as_ptr(), &mut id) } == 0 {
                return Err(win32_error(ErrorStage::Acl, "LookupPrivilegeValueW"));
            }
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: id,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            if unsafe {
                AdjustTokenPrivileges(token.raw(), 0, &privileges, 0, null_mut(), null_mut())
            } == 0
                || unsafe { GetLastError() } != 0
            {
                return Err(win32_error(ErrorStage::Acl, "AdjustTokenPrivileges"));
            }
        }
        Ok(scope)
    }
}

impl Drop for BackupRestorePrivileges {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Security::RevertToSelf() };
    }
}

/// Adds the account's write deny to one open key unless it already has it.
/// Writes only this key's DACL and keeps its protection state.
fn deny_key_write(
    key: windows_sys::Win32::System::Registry::HKEY,
    sid: &OwnedSid,
) -> Result<bool, SandboxError> {
    use windows_sys::Win32::System::Registry::{RegGetKeySecurity, RegSetKeySecurity};
    let mut size = 0u32;
    unsafe { RegGetKeySecurity(key, DACL_SECURITY_INFORMATION, null_mut(), &mut size) };
    if size == 0 {
        return Err(win32_error(ErrorStage::Acl, "RegGetKeySecurity(size)"));
    }
    let mut buffer = vec![0u8; size as usize];
    let status = unsafe {
        RegGetKeySecurity(
            key,
            DACL_SECURITY_INFORMATION,
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "RegGetKeySecurity",
            "failed to read a key DACL",
        )
        .with_win32_error(status));
    }
    let descriptor = buffer.as_mut_ptr().cast();
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = null_mut();
    if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(win32_error(ErrorStage::Acl, "GetSecurityDescriptorDacl"));
    }
    if present == 0 {
        dacl = null_mut();
    }
    if dacl_explicit_aces(dacl, sid, ACCESS_DENIED)?
        .iter()
        .any(|ace| {
            ace.flags & CONTAINER_INHERIT_ACE != 0 && ace.mask & DENY_KEY_WRITE == DENY_KEY_WRITE
        })
    {
        return Ok(false);
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "GetSecurityDescriptorControl"));
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: DENY_KEY_WRITE,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: CONTAINER_INHERIT_ACE,
        Trustee: trustee(sid.as_ptr()),
    };
    let mut new_dacl: *mut ACL = null_mut();
    let status = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SetEntriesInAclW",
            "failed to compose a key DACL",
        )
        .with_win32_error(status));
    }
    let result = (|| {
        let mut absolute = SECURITY_DESCRIPTOR::default();
        let absolute_ptr = (&mut absolute as *mut SECURITY_DESCRIPTOR).cast();
        // SECURITY_DESCRIPTOR_REVISION is 1.
        if unsafe { InitializeSecurityDescriptor(absolute_ptr, 1) } == 0 {
            return Err(win32_error(ErrorStage::Acl, "InitializeSecurityDescriptor"));
        }
        if unsafe { SetSecurityDescriptorDacl(absolute_ptr, 1, new_dacl, 0) } == 0 {
            return Err(win32_error(ErrorStage::Acl, "SetSecurityDescriptorDacl"));
        }
        let kept = SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
        if unsafe { SetSecurityDescriptorControl(absolute_ptr, kept, control & kept) } == 0 {
            return Err(win32_error(ErrorStage::Acl, "SetSecurityDescriptorControl"));
        }
        let status = unsafe { RegSetKeySecurity(key, DACL_SECURITY_INFORMATION, absolute_ptr) };
        if status != 0 {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "RegSetKeySecurity",
                "failed to write a key DACL",
            )
            .with_win32_error(status));
        }
        Ok(())
    })();
    free_local(new_dacl as _);
    result.map(|()| true)
}

fn registry_error(api: impl Into<String>, path: &str, status: u32) -> SandboxError {
    SandboxError::new(
        ErrorStage::Acl,
        api,
        format!("registry operation failed on HKEY_USERS\\{path}"),
    )
    .with_win32_error(status)
}

/// Whether `path` holds an explicit deny ACE for `account_sid` with exactly
/// `flags` that denies every right in [`DENY_WRITE_PERMISSIONS`].
fn deny_ace_is_current(path: &str, account_sid: &str, flags: u32) -> Result<bool, SandboxError> {
    Ok(explicit_aces(path, account_sid, ACCESS_DENIED)?
        .iter()
        .any(|ace| {
            ace.flags == flags && ace.mask & DENY_WRITE_PERMISSIONS == DENY_WRITE_PERMISSIONS
        }))
}

/// Keeps a write deny for `account_sid` with inheritance `flags` on `path`
/// (a git directory or `.git` file, or the account's profile folder).
/// Returns whether a DACL had to change. With `take_over`, an object the
/// sandbox owns is taken from it, and for a folder everything in it the
/// sandbox owns (see [`BoundObject::write_deny_guard`]); a guard on such an
/// object counts as missing.
fn ensure_deny_ace(
    path: &str,
    account_sid: &str,
    flags: u32,
    take_over: bool,
) -> Result<bool, SandboxError> {
    let path = normalize_windows_path(path)?;
    validate_path_components(&path)?;
    let owners = SandboxOwners::new(account_sid)?;
    let sandbox_owned =
        |object: &BoundObject, take: Option<&SandboxOwners>| -> Result<bool, SandboxError> {
            take.map_or(Ok(false), |owners| object.owned_by(owners))
        };
    if deny_ace_is_current(&path, account_sid, flags)?
        && !sandbox_owned(
            &BoundObject::open(&path, READ_CONTROL, false)?,
            take_over.then_some(&owners),
        )?
    {
        return Ok(false);
    }
    let _update = WORKSPACE_GRANT_UPDATE.lock().map_err(|_| {
        SandboxError::new(
            ErrorStage::Acl,
            "ensure_git_metadata_guard",
            "workspace grant lock poisoned",
        )
    })?;
    // Taking objects from the sandbox needs the broker's privileges (see
    // `SandboxOwners`); without them the deny is written alone.
    let privileges = if take_over {
        BackupRestorePrivileges::enter().ok()
    } else {
        None
    };
    let take = privileges.as_ref().map(|_| &owners);
    let access = READ_CONTROL | WRITE_DAC | if take.is_some() { WRITE_OWNER } else { 0 };
    // An inheritable ACE reaches existing descendants only through the
    // propagating write, which needs the folder pinned; a file's ACE needs
    // none.
    let object = BoundObject::open(&path, access, flags != 0)?;
    let current = |object: &BoundObject| -> Result<bool, SandboxError> {
        Ok(object
            .explicit_aces(account_sid, ACCESS_DENIED)?
            .iter()
            .any(|ace| {
                ace.flags == flags && ace.mask & DENY_WRITE_PERMISSIONS == DENY_WRITE_PERMISSIONS
            }))
    };
    if current(&object)? && !sandbox_owned(&object, take)? {
        return Ok(false);
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: DENY_WRITE_PERMISSIONS,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: flags,
        Trustee: trustee(owners.account().as_ptr()),
    };
    object.write_deny_guard(take, &entry)?;
    if !current(&object)? {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "ensure_git_metadata_guard",
            format!("git metadata guard did not converge: {path}"),
        ));
    }
    Ok(true)
}

/// Adds non-inheritable `entries` to the DACL of `path`, without
/// propagation, through a handle bound to the object `path` names (see
/// [`BoundObject::add_entries_without_propagation`]).
fn add_entries_without_propagation(
    path: &str,
    entries: &[EXPLICIT_ACCESS_W],
) -> Result<(), SandboxError> {
    BoundObject::open(path, READ_CONTROL | WRITE_DAC, false)?
        .add_entries_without_propagation(entries)
}

fn parse_sid(value: &str) -> Result<OwnedSid, SandboxError> {
    // Reuse the token module's strict parser through the same Win32 conversion
    // boundary without accepting arbitrary non-SID trustee names.
    super::token::parse_broker_sid(value)
}

fn free_local(pointer: *mut std::ffi::c_void) {
    if !pointer.is_null() {
        unsafe {
            let _ = LocalFree(pointer as _);
        }
    }
}

fn parent_path(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('\\');
    let index = trimmed.rfind('\\')?;
    if index == 2 && trimmed.as_bytes().get(1) == Some(&b':') {
        return Some(trimmed[..3].to_owned());
    }
    Some(trimmed[..index].to_owned())
}

fn is_volume_or_share_root(path: &str) -> bool {
    if path.len() == 3 && path.as_bytes()[1] == b':' && path.ends_with('\\') {
        return true;
    }
    if !path.starts_with("\\\\") {
        return false;
    }
    path.trim_start_matches('\\').split('\\').count() == 2
}

fn validate_path_components(path: &str) -> Result<(), SandboxError> {
    let prefixes = if path.starts_with("\\\\") {
        let mut parts = path.trim_start_matches('\\').split('\\');
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        let mut current = format!("\\\\{server}\\{share}");
        let mut values = vec![current.clone()];
        for part in parts {
            if part.is_empty() {
                continue;
            }
            current.push('\\');
            current.push_str(part);
            values.push(current.clone());
        }
        values
    } else {
        let mut components = path.split('\\');
        let drive = components.next().unwrap_or_default();
        let mut current = format!("{drive}\\");
        let mut values = vec![current.clone()];
        for part in components {
            if part.is_empty() {
                continue;
            }
            current.push_str(part);
            values.push(current.clone());
            current.push('\\');
        }
        values
    };
    for prefix in prefixes {
        let attributes = unsafe { GetFileAttributesW(wide(&prefix).as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES {
            return Err(win32_error(ErrorStage::Acl, "GetFileAttributesW"));
        }
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "GetFileAttributesW",
                "path component is a reparse point",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;

    /// A new folder under %TEMP%, removed on drop.
    struct TempFolder(std::path::PathBuf);

    impl TempFolder {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!("sandbox-{label}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn text(&self, child: &str) -> String {
            self.0.join(child).to_string_lossy().into_owned()
        }
    }

    impl Drop for TempFolder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn junction(link: &std::path::Path, target: &std::path::Path) {
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink /J failed");
    }

    fn normalized(path: &str) -> String {
        normalize_windows_path(path).unwrap()
    }

    #[test]
    fn a_bound_object_is_never_a_junction_or_reached_through_one() {
        let folder = TempFolder::new("bound");
        std::fs::create_dir_all(folder.0.join(r"real\sub")).unwrap();
        junction(&folder.0.join("link"), &folder.0.join("real"));
        let sub = normalized(&folder.text(r"real\sub"));
        assert!(
            BoundObject::open(&sub, READ_CONTROL, true)
                .unwrap()
                .is_directory()
        );
        assert!(BoundObject::open(&normalized(&folder.text("link")), READ_CONTROL, false).is_err());
        assert!(
            BoundObject::open(&normalized(&folder.text(r"link\sub")), READ_CONTROL, false).is_err()
        );
        // Removing the junction leaves its target alone.
        std::fs::remove_dir(folder.0.join("link")).unwrap();
    }

    #[test]
    fn a_pinned_folder_cannot_be_renamed_until_it_is_released() {
        let folder = TempFolder::new("pin");
        std::fs::create_dir_all(folder.0.join("workspace")).unwrap();
        let workspace = normalized(&folder.text("workspace"));
        let pinned = BoundObject::open(&workspace, READ_CONTROL, true).unwrap();
        assert!(pinned.pinned);
        let moved = folder.0.join("moved");
        assert!(std::fs::rename(folder.0.join("workspace"), &moved).is_err());
        pinned.verify_path().unwrap();
        drop(pinned);
        std::fs::rename(folder.0.join("workspace"), &moved).unwrap();
        // A file is not pinned: an editor holding it must not be in the way.
        std::fs::write(moved.join("file.txt"), b"x").unwrap();
        let file = BoundObject::open(
            &normalized(&moved.join("file.txt").to_string_lossy()),
            READ_CONTROL,
            true,
        )
        .unwrap();
        assert!(!file.pinned);
    }

    #[test]
    fn only_owners_a_sandbox_token_holds_in_both_lists_are_taken() {
        let owners = SandboxOwners::new(DENIED_SID).unwrap();
        for sid in [DENIED_SID, "S-1-1-0", "S-1-5-12"] {
            assert!(owners.own(parse_sid(sid).unwrap().as_ptr()), "{sid}");
        }
        for sid in [
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-32-545",
            "S-1-5-21-9-9-9-1001",
        ] {
            assert!(!owners.own(parse_sid(sid).unwrap().as_ptr()), "{sid}");
        }
        assert!(!owners.own(null_mut()));
    }

    #[test]
    fn a_taken_object_keeps_inherited_entries_and_the_accounts_denies() {
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide(&format!(
                        "D:(D;;FA;;;{DENIED_SID})(D;;FA;;;S-1-5-32-545)(A;;FA;;;S-1-1-0)(A;ID;FA;;;S-1-5-18)"
                    ))
                    .as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut::<ACL>());
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        let account = parse_sid(DENIED_SID).unwrap();
        let mut kept = inherited_and_account_denies(dacl, &account).unwrap();
        let kept = kept.as_mut_ptr().cast::<ACL>();
        let count = unsafe { (*kept).AceCount };
        assert_eq!(count, 2);
        let deny = dacl_explicit_aces(kept, &account, ACCESS_DENIED).unwrap();
        assert_eq!(deny.len(), 1);
        let everyone = parse_sid("S-1-1-0").unwrap();
        assert!(
            dacl_explicit_aces(kept, &everyone, ACCESS_ALLOWED)
                .unwrap()
                .is_empty()
        );
        free_local(descriptor);
        // No DACL at all becomes an empty one, not "everyone may do anything".
        let mut empty = inherited_and_account_denies(null_mut(), &account).unwrap();
        assert_eq!(unsafe { (*empty.as_mut_ptr().cast::<ACL>()).AceCount }, 0);
    }

    #[test]
    fn a_tree_walk_neither_follows_junctions_nor_takes_the_users_objects() {
        let folder = TempFolder::new("walk");
        let outside = TempFolder::new("walk-outside");
        std::fs::create_dir_all(folder.0.join(r"hooks\deep")).unwrap();
        std::fs::write(folder.0.join(r"hooks\deep\file"), b"x").unwrap();
        junction(&folder.0.join("escape"), &outside.0);
        let object = BoundObject::open(&normalized(&folder.text("")), READ_CONTROL, true).unwrap();
        let owners = SandboxOwners::new(DENIED_SID).unwrap();
        assert_eq!(
            take_tree_from_sandbox(object.handle.raw(), &owners).unwrap(),
            0
        );
        std::fs::remove_dir(folder.0.join("escape")).unwrap();
    }

    #[test]
    fn refuses_host_roots() {
        assert!(is_volume_or_share_root(r"C:\"));
        assert!(is_volume_or_share_root(r"\\SERVER\SHARE"));
        assert!(!is_volume_or_share_root(r"C:\SANDBOX"));
    }

    #[test]
    fn registry_write_guard_reaches_keys_with_protected_dacls() {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_REGISTRY_KEY,
        };
        use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE, RegCloseKey,
            RegCreateKeyExW, RegDeleteTreeW,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    windows_sys::Win32::Security::TOKEN_QUERY,
                    &mut token,
                )
            },
            0
        );
        let token = unsafe { OwnedHandle::from_raw(token, "OpenProcessToken(test)").unwrap() };
        let own_sid = super::super::control::token_user_sid(token.raw()).unwrap();
        let relative = format!("Software\\SandboxGuardTest-{}", Uuid::new_v4());
        let child = format!("{relative}\\child");
        let mut key = null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(&child).as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                null_mut(),
                &mut key,
                null_mut(),
            )
        };
        assert_eq!(status, 0);
        unsafe { RegCloseKey(key) };
        // Like the keys of a user hive: a protected DACL with its own grant.
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide(&format!("D:P(A;CI;KA;;;{own_sid})(A;CI;KA;;;SY)")).as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = null_mut();
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) };
        let child_name = wide(&format!("CURRENT_USER\\{child}"));
        let status = unsafe {
            SetNamedSecurityInfoW(
                child_name.as_ptr(),
                SE_REGISTRY_KEY,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        free_local(descriptor);
        assert_eq!(status, 0);

        let tree = format!("{own_sid}\\{relative}");
        assert_eq!(deny_registry_tree(&tree, DENIED_SID).unwrap(), 2);
        assert_eq!(deny_registry_tree(&tree, DENIED_SID).unwrap(), 0);
        let explicit = explicit_aces_on(
            SE_REGISTRY_KEY,
            &format!("CURRENT_USER\\{child}"),
            DENIED_SID,
            ACCESS_DENIED,
        )
        .unwrap();
        assert!(
            explicit
                .iter()
                .any(|ace| ace.mask & DENY_KEY_WRITE == DENY_KEY_WRITE)
        );
        // A hive that is not loaded is skipped.
        assert_eq!(
            deny_registry_tree("S-1-5-21-111-222-333-1001", DENIED_SID).unwrap(),
            0
        );
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(&relative).as_ptr()) };
    }

    #[test]
    fn deny_write_keys_are_told_apart_from_deny_read_keys() {
        let owner = Uuid::new_v4();
        assert!(is_deny_write_grant_key(&deny_grant_key(
            owner,
            DENIED_SID,
            DENY_WRITE_PERMISSIONS
        )));
        assert!(!is_deny_write_grant_key(&deny_grant_key(
            owner,
            DENIED_SID,
            FILE_GENERIC_READ
        )));
        // A broker grant with the same mask is not a deny.
        assert!(!is_deny_write_grant_key(&format!(
            "{owner}:{DENIED_SID}:{DENY_WRITE_PERMISSIONS:08x}"
        )));
    }

    #[test]
    fn restoring_an_unchanged_dacl_needs_no_write_access() {
        // The test user cannot write the Windows directory's DACL. A snapshot
        // of it that was never acted on must still restore.
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let snapshot = AclSnapshot::capture(&windows).unwrap();
        snapshot.restore().unwrap();
    }

    #[test]
    fn shared_acl_ledger_restores_only_after_last_owner() {
        let root = std::env::temp_dir().join(format!("sandbox-acl-ledger-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("target.txt");
        std::fs::write(&path, b"ledger").unwrap();
        let path = path.to_string_lossy().into_owned();
        let first = acquire_shared_acl(&path, Uuid::new_v4(), "S-1-5-21-1", 1, || Ok(()))
            .expect("first owner");
        let second = acquire_shared_acl(&path, Uuid::new_v4(), "S-1-5-21-2", 1, || Ok(()))
            .expect("second owner");
        assert!(shared_acl_snapshot(&path).is_some());
        release_shared_acl(&first).expect("first release");
        assert!(shared_acl_snapshot(&path).is_some());
        release_shared_acl(&second).expect("last release");
        assert!(shared_acl_snapshot(&path).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    const DENIED_SID: &str = "S-1-5-21-1-2-3-4";

    #[test]
    fn git_metadata_guard_is_inherited_and_applied_once() {
        let root = std::env::temp_dir().join(format!("sandbox-git-guard-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".git").join("hooks")).unwrap();
        std::fs::write(root.join(".git").join("config"), b"[core]\n").unwrap();
        let root_text = root.to_string_lossy().into_owned();
        assert!(ensure_git_metadata_guard(&root_text, DENIED_SID).unwrap());
        let git = root.join(".git").to_string_lossy().into_owned();
        assert!(
            deny_ace_is_current(&git, DENIED_SID, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
                .unwrap()
        );
        // Existing files carry the deny through inheritance, not their own ACE.
        let config = root
            .join(".git")
            .join("config")
            .to_string_lossy()
            .into_owned();
        assert!(
            explicit_aces(&config, DENIED_SID, ACCESS_DENIED)
                .unwrap()
                .is_empty()
        );
        assert!(inherited_deny_mask(&config, DENIED_SID) & DENY_WRITE_PERMISSIONS != 0);
        assert!(!ensure_git_metadata_guard(&root_text, DENIED_SID).unwrap());
        // No git metadata, nothing to guard.
        let bare = std::env::temp_dir().join(format!("sandbox-no-git-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&bare).unwrap();
        assert!(!ensure_git_metadata_guard(&bare.to_string_lossy(), DENIED_SID).unwrap());
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(bare).unwrap();
    }

    /// The combined mask of the inherited deny ACEs `path` holds for `sid`.
    fn inherited_deny_mask(path: &str, sid: &str) -> u32 {
        inherited_deny_mask_on(SE_FILE_OBJECT, path, sid)
    }

    fn inherited_deny_mask_on(object: SE_OBJECT_TYPE, path: &str, sid: &str) -> u32 {
        let owned = parse_sid(sid).unwrap();
        let wide_path = wide(path);
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor = null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                object,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(status, 0);
        let mut mask = 0;
        for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
            let mut raw = null_mut();
            assert_ne!(unsafe { GetAce(dacl, index, &mut raw) }, 0);
            let header = unsafe { &*raw.cast::<ACE_HEADER>() };
            if header.AceType != ACCESS_DENIED || u32::from(header.AceFlags) & INHERITED_ACE == 0 {
                continue;
            }
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            let ace_sid: PSID = unsafe { std::ptr::addr_of_mut!((*ace).SidStart) }.cast();
            if unsafe { EqualSid(ace_sid, owned.as_ptr()) } != 0 {
                mask |= unsafe { (*ace).Mask };
            }
        }
        free_local(descriptor);
        mask
    }

    #[test]
    fn deny_write_keeps_reads_working() {
        use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
        // Denying either one fails the synchronous open a reader makes.
        assert_eq!(DENY_WRITE_PERMISSIONS & (SYNCHRONIZE | READ_CONTROL), 0);
        assert_eq!(
            DENY_WRITE_PERMISSIONS & FILE_GENERIC_READ & !SYNCHRONIZE & !READ_CONTROL,
            0
        );
        for right in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            DELETE,
            FILE_DELETE_CHILD,
            WRITE_DAC,
        ] {
            assert_eq!(DENY_WRITE_PERMISSIONS & right, right);
        }
    }

    fn deny_fixture(label: &str) -> (std::path::PathBuf, String) {
        let root = std::env::temp_dir().join(format!("sandbox-deny-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(".env");
        std::fs::write(&path, b"secret").unwrap();
        let path = path.to_string_lossy().into_owned();
        (root, path)
    }

    fn deny_aces(path: &str) -> usize {
        explicit_aces(path, DENIED_SID, ACCESS_DENIED)
            .unwrap()
            .len()
    }

    /// The DACL's ACEs in order, without descriptor control bits (a restore
    /// through SetFileSecurityW keeps SE_DACL_AUTO_INHERITED as it was).
    fn dacl_aces(path: &str) -> Vec<Vec<u8>> {
        let snapshot = AclSnapshot::capture(path).unwrap();
        let descriptor = snapshot.descriptor.as_ptr() as *mut core::ffi::c_void;
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut::<ACL>());
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        (0..u32::from(unsafe { (*dacl).AceCount }))
            .map(|index| {
                let mut raw = null_mut();
                assert_ne!(unsafe { GetAce(dacl, index, &mut raw) }, 0);
                let size = usize::from(unsafe { (*raw.cast::<ACE_HEADER>()).AceSize });
                unsafe { std::slice::from_raw_parts(raw.cast::<u8>(), size) }.to_vec()
            })
            .collect()
    }

    /// Replaces the file the way an editor saving through a temporary file
    /// does: the path now names a new object without the deny ACE.
    fn replace_file(path: &str) {
        let temporary = format!("{path}.tmp");
        std::fs::write(&temporary, b"edited").unwrap();
        std::fs::rename(&temporary, path).unwrap();
    }

    #[test]
    fn a_shared_deny_survives_until_the_last_session_releases_it() {
        let (root, path) = deny_fixture("shared");
        let baseline = dacl_aces(&path);
        let paths = [path.clone()];
        let first =
            acquire_shared_deny(&paths, Uuid::new_v4(), DENIED_SID, DenyKind::Write).unwrap();
        let second =
            acquire_shared_deny(&paths, Uuid::new_v4(), DENIED_SID, DenyKind::Write).unwrap();
        assert_eq!(deny_aces(&path), 1, "one ACE, counted twice");
        release_shared_writable_root(&first).unwrap();
        assert_eq!(deny_aces(&path), 1, "the second session still relies on it");
        release_shared_writable_root(&second).unwrap();
        assert_eq!(dacl_aces(&path), baseline);
        assert!(shared_acl_snapshot(&path).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn releasing_a_deny_leaves_a_replaced_file_alone() {
        let (root, path) = deny_fixture("replaced");
        let grants = acquire_shared_deny(
            std::slice::from_ref(&path),
            Uuid::new_v4(),
            DENIED_SID,
            DenyKind::Write,
        )
        .unwrap();
        replace_file(&path);
        release_shared_writable_root(&grants).expect("a replaced file is not an error");
        assert_eq!(deny_aces(&path), 0);
        assert!(shared_acl_snapshot(&path).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn releasing_a_deny_leaves_a_user_edited_dacl_alone() {
        let (root, path) = deny_fixture("edited");
        let grants = acquire_shared_deny(
            std::slice::from_ref(&path),
            Uuid::new_v4(),
            DENIED_SID,
            DenyKind::Write,
        )
        .unwrap();
        apply_read_root(&path, "S-1-1-0").expect("the user's own ACL change");
        release_shared_writable_root(&grants).expect("an edited DACL is not an error");
        assert_eq!(
            deny_aces(&path),
            1,
            "restoring would discard the user's change"
        );
        assert_eq!(
            explicit_aces(&path, "S-1-1-0", ACCESS_ALLOWED)
                .unwrap()
                .len(),
            1
        );
        assert!(shared_acl_snapshot(&path).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_later_session_denies_a_file_replaced_during_an_earlier_one() {
        let (root, path) = deny_fixture("redeny");
        let paths = [path.clone()];
        let first =
            acquire_shared_deny(&paths, Uuid::new_v4(), DENIED_SID, DenyKind::Write).unwrap();
        replace_file(&path);
        assert_eq!(deny_aces(&path), 0);
        let second =
            acquire_shared_deny(&paths, Uuid::new_v4(), DENIED_SID, DenyKind::Write).unwrap();
        assert_eq!(deny_aces(&path), 1, "the new object is denied again");
        release_shared_writable_root(&first).unwrap();
        assert_eq!(deny_aces(&path), 1);
        release_shared_writable_root(&second).unwrap();
        assert_eq!(
            deny_aces(&path),
            0,
            "the new object's own baseline is restored"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn persistent_workspace_grant_converges_once_and_replaces_older_grants() {
        let root = std::env::temp_dir().join(format!("sandbox-workspace-grant-{}", Uuid::new_v4()));
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("existing.txt"), b"existing").unwrap();
        let workspace = workspace.to_string_lossy().into_owned();
        let sid = "S-1-5-21-1-2-3-4";
        // A pre-persistence grant: one inheritable ACE that also carried
        // FILE_DELETE_CHILD and DELETE on the root.
        apply_writable_root(&workspace, sid).unwrap();
        assert!(!workspace_grant_is_current(&workspace, sid).unwrap());

        assert!(ensure_persistent_workspace_grant(&workspace, sid).unwrap());
        assert!(workspace_grant_is_current(&workspace, sid).unwrap());
        assert_eq!(
            explicit_aces(&workspace, sid, ACCESS_ALLOWED)
                .unwrap()
                .len(),
            2,
            "the older grant must be replaced, not kept beside the new ACEs"
        );
        // Already current: no DACL write and therefore no propagation.
        assert!(!ensure_persistent_workspace_grant(&workspace, sid).unwrap());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn persistent_workspace_grant_refuses_files_and_volume_roots() {
        let root = std::env::temp_dir().join(format!("sandbox-workspace-file-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("file.txt");
        std::fs::write(&file, b"file").unwrap();
        assert!(ensure_persistent_workspace_grant(&file.to_string_lossy(), "S-1-5-21-1").is_err());
        assert!(ensure_persistent_workspace_grant(r"C:\", "S-1-5-21-1").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_if_present_skips_deleted_objects() {
        let root = std::env::temp_dir().join(format!("sandbox-acl-deleted-{}", Uuid::new_v4()));
        let path = root.join("session-temp");
        std::fs::create_dir_all(&path).unwrap();
        let snapshot = AclSnapshot::capture(&path.to_string_lossy()).unwrap();
        std::fs::remove_dir(&path).unwrap();
        assert!(snapshot.restore().is_err());
        assert!(!snapshot.restore_if_present().unwrap());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_acl_rehydration_requires_matching_baseline_identity() {
        let root = std::env::temp_dir().join(format!("sandbox-acl-rehydrate-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let first_path = root.join("first.txt");
        let second_path = root.join("second.txt");
        std::fs::write(&first_path, b"first").unwrap();
        std::fs::write(&second_path, b"second").unwrap();
        let first = AclSnapshot::capture(&first_path.to_string_lossy()).unwrap();
        let second = AclSnapshot::capture(&second_path.to_string_lossy()).unwrap();
        let key = "rehydrated-owner:S-1-5-21-1:00000001";
        rehydrate_shared_acl(&first_path.to_string_lossy(), &first, &first, key)
            .expect("rehydrate");
        let normalized = normalize_windows_path(&first_path.to_string_lossy()).unwrap();
        let entry = shared_acl_ledger()
            .lock()
            .unwrap()
            .remove(&normalized)
            .expect("rehydrated entry");
        apply_read_root(&first_path.to_string_lossy(), "S-1-1-0").expect("drift");
        assert!(
            rehydrate_shared_acl(&first_path.to_string_lossy(), &first, &entry.expected, key)
                .is_err()
        );
        let _ = entry.snapshot.restore();
        assert!(
            rehydrate_shared_acl(&first_path.to_string_lossy(), &second, &second, key).is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_acl_release_refuses_external_dacl_drift() {
        let root = std::env::temp_dir().join(format!("sandbox-acl-drift-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("drift.txt");
        std::fs::write(&path, b"drift").unwrap();
        let path = path.to_string_lossy().into_owned();
        let owner = Uuid::new_v4();
        let grant =
            acquire_shared_acl(&path, owner, "S-1-5-21-1", 1, || Ok(())).expect("shared grant");
        apply_read_root(&path, "S-1-1-0").expect("external ACL mutation");
        assert!(verify_shared_acl_drift().is_err());
        assert!(release_shared_acl(&grant).is_err());
        let normalized = normalize_windows_path(&path).unwrap();
        let baseline = shared_acl_ledger()
            .lock()
            .unwrap()
            .remove(&normalized)
            .expect("ledger entry");
        let _ = baseline.snapshot.restore();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nonshared_snapshot_restore_refuses_expected_dacl_drift() {
        let root = std::env::temp_dir().join(format!("sandbox-acl-expected-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("expected.txt");
        std::fs::write(&path, b"expected").unwrap();
        let path = path.to_string_lossy().into_owned();
        let mut snapshot = AclSnapshot::capture(&path).unwrap();
        apply_read_root(&path, "S-1-1-0").expect("first ACL mutation");
        snapshot.record_expected_current().expect("expected DACL");
        apply_read_root(&path, "S-1-5-32-545").expect("external ACL mutation");
        assert!(snapshot.restore().is_err());
        snapshot.expected_descriptor = None;
        snapshot.restore().expect("test cleanup restore");
        std::fs::remove_dir_all(root).unwrap();
    }
}
