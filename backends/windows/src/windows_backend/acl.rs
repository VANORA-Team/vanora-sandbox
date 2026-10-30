use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ptr::null_mut;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    DENY_ACCESS, EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    SET_ACCESS, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
    TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, NO_INHERITANCE, OBJECT_INHERIT_ACE, PSID,
};
use windows_sys::Win32::Security::{GetSecurityDescriptorLength, SetFileSecurityW};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FILE_WRITE_ATTRIBUTES, GetFileAttributesW, GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES,
    OPEN_EXISTING, READ_CONTROL,
};

use crate::error::{ErrorStage, SandboxError};
use crate::policy::{PolicySnapshot, normalize_windows_path};
use crate::read_isolation::{ReadMaterialization, ReadMaterializerConfig, materialize_deny_read};

use super::handles::{OwnedHandle, OwnedSid};
use super::{wide, win32_error};

/// The access granted to a workspace capability on a writable directory.
pub const WORKSPACE_WRITE_PERMISSIONS: u32 = FILE_GENERIC_READ
    | FILE_GENERIC_WRITE
    | FILE_APPEND_DATA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE;

/// Read-only access inherited by an AppContainer-compatible identity.
pub const READ_ROOT_PERMISSIONS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
/// Traverse/read-attributes only, used on runtime parent directories so a
/// staged interpreter can resolve its own absolute path without granting file
/// reads outside the registered runtime root.
pub const RUNTIME_TRAVERSE_PERMISSIONS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES;
/// Write/delete operations denied to the sandbox account for denyWrite paths.
pub const DENY_WRITE_PERMISSIONS: u32 = FILE_GENERIC_WRITE | FILE_DELETE_CHILD | DELETE;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclSnapshot {
    pub path: String,
    descriptor: Vec<u8>,
    #[serde(default)]
    identity: Option<AclObjectIdentity>,
    #[serde(default)]
    expected_descriptor: Option<Vec<u8>>,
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

pub(crate) fn acquire_shared_acl(
    path: &str,
    owner: Uuid,
    sid: &str,
    permissions: u32,
    apply: impl FnOnce() -> Result<(), SandboxError>,
) -> Result<SharedAclGrant, SandboxError> {
    let path = normalize_windows_path(path)?;
    let key = format!("{owner}:{sid}:{permissions:08x}");
    let mut ledger = shared_acl_ledger()
        .lock()
        .map_err(|_| SandboxError::new(ErrorStage::Acl, "SharedAclLedger", "ledger poisoned"))?;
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
    if entry.grants.len() == 1 {
        let current = AclSnapshot::capture(&grant.path)?;
        if current.descriptor != entry.expected.descriptor {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "SharedAclLedger",
                "shared ACL drifted while the grant was active",
            ));
        }
        entry.snapshot.restore()?;
        ledger.remove(&grant.path);
    } else {
        entry.grants.remove(&grant.key);
    }
    Ok(())
}

pub(crate) fn acquire_shared_writable_root(
    root: &str,
    owner: Uuid,
    sid: &str,
) -> Result<Vec<SharedAclGrant>, SandboxError> {
    let root = normalize_windows_path(root)?;
    let paths = writable_root_acl_paths(&root)?;
    let root_grant =
        acquire_shared_acl(&paths[0], owner, sid, WORKSPACE_WRITE_PERMISSIONS, || {
            apply_writable_root_component(&paths[0], sid, false)
        })?;
    let parent_grant =
        match acquire_shared_acl(&paths[1], owner, "S-1-1-0", FILE_DELETE_CHILD, || {
            apply_writable_root_component(&paths[1], "S-1-1-0", true)
        }) {
            Ok(grant) => grant,
            Err(error) => {
                let _ = release_shared_acl(&root_grant);
                return Err(error);
            }
        };
    Ok(vec![root_grant, parent_grant])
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

fn apply_writable_root_component(path: &str, sid: &str, deny: bool) -> Result<(), SandboxError> {
    let path = normalize_windows_path(path)?;
    validate_path_components(&path)?;
    let attributes = unsafe { GetFileAttributesW(wide(&path).as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(win32_error(ErrorStage::Acl, "GetFileAttributesW"));
    }
    if !deny && attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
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
    let sid = parse_sid(sid)?;
    let entry = if deny {
        deny_entry(sid.as_ptr(), FILE_DELETE_CHILD)
    } else {
        grant_entry(sid.as_ptr(), WORKSPACE_WRITE_PERMISSIONS)
    };
    update_dacl(&path, &[entry]).and_then(|_| verify_dacl_present(&path))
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
        let identity = capture_acl_identity(&path)?;
        let wide_path = wide(&path);
        let mut descriptor = null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "GetNamedSecurityInfoW",
                "failed to capture the original security descriptor",
            )
            .with_win32_error(status));
        }
        if descriptor.is_null() {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "GetNamedSecurityInfoW",
                "security descriptor is null",
            ));
        }
        let length = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
        let bytes = unsafe { std::slice::from_raw_parts(descriptor as *const u8, length) }.to_vec();
        free_local(descriptor);
        Ok(Self {
            path,
            descriptor: bytes,
            identity: Some(identity),
            expected_descriptor: None,
        })
    }

    pub(crate) fn record_expected_current(&mut self) -> Result<(), SandboxError> {
        self.verify_current_identity()?;
        let current = Self::capture(&self.path)?;
        self.expected_descriptor = Some(current.descriptor);
        Ok(())
    }

    pub(crate) fn verify_current_descriptor(&self) -> Result<(), SandboxError> {
        self.verify_current_identity()?;
        let current = Self::capture(&self.path)?;
        if current.descriptor != self.descriptor {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "AclSnapshot::verify_current_descriptor",
                "ACL target DACL differs from the persisted expected descriptor",
            ));
        }
        Ok(())
    }

    pub fn restore(&self) -> Result<(), SandboxError> {
        self.verify_current_identity()?;
        if let Some(expected) = &self.expected_descriptor {
            let current = Self::capture(&self.path)?;
            if &current.descriptor != expected {
                return Err(SandboxError::new(
                    ErrorStage::Acl,
                    "AclSnapshot::restore",
                    "ACL target DACL drifted while the mutation was active",
                ));
            }
        }
        let wide_path = wide(&self.path);
        let ok = unsafe {
            SetFileSecurityW(
                wide_path.as_ptr(),
                DACL_SECURITY_INFORMATION,
                self.descriptor.as_ptr() as *mut _,
            )
        };
        if ok == 0 {
            return Err(win32_error(ErrorStage::Acl, "SetFileSecurityW"));
        }
        Ok(())
    }
}

fn capture_acl_identity(path: &str) -> Result<AclObjectIdentity, SandboxError> {
    let wide_path = wide(path);
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    let handle = unsafe { OwnedHandle::from_raw(handle, "CreateFileW(ACL snapshot identity)")? };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle.raw(), &mut information) } == 0 {
        return Err(win32_error(
            ErrorStage::Acl,
            "GetFileInformationByHandle(ACL snapshot identity)",
        ));
    }
    if information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "AclSnapshot::capture",
            "ACL snapshot target is a reparse point",
        ));
    }
    if information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        && information.nNumberOfLinks > 1
    {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "AclSnapshot::capture",
            "ACL snapshot target is hard-linked",
        ));
    }
    Ok(AclObjectIdentity {
        volume_serial_number: information.dwVolumeSerialNumber,
        file_index: (u64::from(information.nFileIndexHigh) << 32)
            | u64::from(information.nFileIndexLow),
    })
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

/// Grant only directory traversal and attribute reads on a runtime parent.
/// Volume roots are allowed here deliberately: this ACL does not grant file
/// reads and is captured/restored transactionally by the caller.
pub(crate) fn apply_runtime_traverse_root(root: &str, read_sid: &str) -> Result<(), SandboxError> {
    let root = normalize_windows_path(root)?;
    validate_path_components(&root)?;
    let attributes = unsafe { GetFileAttributesW(wide(&root).as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(win32_error(
            ErrorStage::Acl,
            "GetFileAttributesW(runtime parent)",
        ));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetFileAttributesW(runtime parent)",
            "refusing to apply traversal ACL to a reparse-point object",
        ));
    }
    let sid = parse_sid(read_sid)?;
    let transaction = AclTransaction::capture(&[&root])?;
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: RUNTIME_TRAVERSE_PERMISSIONS,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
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
    let attributes = unsafe { GetFileAttributesW(wide(&path).as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(win32_error(ErrorStage::Acl, "GetFileAttributesW"));
    }
    let sid = parse_sid(account_sid)?;
    let wide_path = wide(&path);
    let mut old_dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetNamedSecurityInfoW",
            format!("failed to read {label} DACL"),
        )
        .with_win32_error(status));
    }
    let inheritance = if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
    } else {
        NO_INHERITANCE
    };
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: inheritance,
        Trustee: trustee(sid.as_ptr()),
    };
    let mut new_dacl: *mut ACL = null_mut();
    let status = unsafe { SetEntriesInAclW(1, &entry, old_dacl, &mut new_dacl) };
    if status != 0 {
        free_local(descriptor);
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SetEntriesInAclW",
            format!("failed to compose {label} DACL"),
        )
        .with_win32_error(status));
    }
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    free_local(new_dacl as _);
    free_local(descriptor);
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SetNamedSecurityInfoW",
            format!("failed to apply {label} DACL"),
        )
        .with_win32_error(status));
    }
    Ok(())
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
    let path = wide(path);
    let mut old_dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "GetNamedSecurityInfoW",
            "failed to read the existing DACL",
        )
        .with_win32_error(status));
    }

    let mut new_dacl: *mut ACL = null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            old_dacl,
            &mut new_dacl,
        )
    };
    if status != 0 {
        free_local(descriptor);
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SetEntriesInAclW",
            "failed to compose the new DACL",
        )
        .with_win32_error(status));
    }
    let status = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    free_local(new_dacl as _);
    free_local(descriptor);
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "SetNamedSecurityInfoW",
            "failed to apply the composed DACL",
        )
        .with_win32_error(status));
    }
    Ok(())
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

    #[test]
    fn refuses_host_roots() {
        assert!(is_volume_or_share_root(r"C:\"));
        assert!(is_volume_or_share_root(r"\\SERVER\SHARE"));
        assert!(!is_volume_or_share_root(r"C:\SANDBOX"));
    }

    #[test]
    fn computes_parent_without_crossing_drive_root() {
        assert_eq!(
            parent_path(r"C:\SANDBOX\WORK").as_deref(),
            Some(r"C:\SANDBOX")
        );
        assert_eq!(parent_path(r"C:\WORK").as_deref(), Some(r"C:\"));
        assert_eq!(parent_path(r"C:\").as_deref(), None);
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

    #[test]
    fn shared_writable_root_keeps_parent_delete_guard_until_last_owner() {
        let root = std::env::temp_dir().join(format!("sandbox-writable-ledger-{}", Uuid::new_v4()));
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let workspace = workspace.to_string_lossy().into_owned();
        let first = acquire_shared_writable_root(&workspace, Uuid::new_v4(), "S-1-5-21-1")
            .expect("first writable owner");
        let second = acquire_shared_writable_root(&workspace, Uuid::new_v4(), "S-1-5-21-2")
            .expect("second writable owner");
        release_shared_writable_root(&first).expect("first release");
        release_shared_writable_root(&second).expect("last release");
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
