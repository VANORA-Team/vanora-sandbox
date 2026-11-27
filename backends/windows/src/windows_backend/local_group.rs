use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    ERROR_ALIAS_EXISTS, ERROR_MEMBER_IN_ALIAS, ERROR_MORE_DATA, ERROR_NO_SUCH_ALIAS, GetLastError,
    LocalFree,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_INFO_1, LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH, NERR_GroupExists,
    NERR_GroupNotFound, NetApiBufferFree, NetLocalGroupAdd, NetLocalGroupAddMember,
    NetLocalGroupDel, NetLocalGroupEnum, NetLocalGroupGetInfo, NetUserGetLocalGroups,
};
use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};

use crate::api::SessionId;
use crate::capability::{CapabilityBindings, CapabilitySet};
use crate::capability_registry::CapabilityRegistry;
use crate::error::{ErrorStage, SandboxError};
use crate::workspace::MAX_OPENED_WORKSPACES;

use super::coordinator::CapabilityProvisioner;
use super::desktop::PrivateDesktop;
use super::token::parse_broker_sid;
use super::wide;

/// The prefix of every local group the broker creates.
const GROUP_PREFIX: &str = "AgentSandbox-";

/// The prefix of the standing workspace groups; see [`group_name`] and
/// [`crate::capability::stable_capability_key`].
const WORKSPACE_GROUP_PREFIX: &str = "AgentSandbox-workspace-";

/// The comment that marks a local group as the broker's. A group with one of
/// the broker's names but another comment was made by someone else, and the
/// broker neither joins nor deletes it.
const BROKER_GROUP_COMMENT: &str = "windows-agent-sandbox capability";

/// How many broker groups the sandbox account may belong to before the broker
/// refuses to add it to another workspace group.
///
/// Every group the account is in goes into each logon token, and LSA builds a
/// token of at most 1,024 SIDs (the user, the well-known and logon SIDs and
/// every group). Past that, `LogonUserW` fails with
/// `ERROR_TOO_MANY_CONTEXT_IDS` for every session, not only the new
/// workspace's, and logons slow down well before. The broker keeps at most
/// [`MAX_OPENED_WORKSPACES`] opened workspaces plus the few published ones and
/// deletes the groups of workspaces whose folder is gone, so twice that bound
/// is only reached when groups leaked, and it still leaves half the token for
/// the account's other groups.
pub const MAX_BROKER_GROUP_MEMBERSHIPS: usize = 2 * MAX_OPENED_WORKSPACES;

// Raising the bound of opened workspaces must not move this one close to the
// token limit, where the account's other groups would no longer fit.
const _: () = assert!(MAX_BROKER_GROUP_MEMBERSHIPS <= 1024 / 2);

#[derive(Debug)]
struct GroupLease {
    bindings: CapabilityBindings,
}

/// Maps a workspace to its standing local group and gives every session
/// random capability SIDs.
///
/// The workspace group is a real group the account belongs to, created once
/// per workspace. The session, temp and network SIDs are not groups: the
/// broker logs the account on once at service start, so groups created for a
/// session never reached the account's token and those SIDs only ever acted
/// as restricting SIDs and in the ACEs that grant them. A random SID does the
/// same without touching SAM, which removes the largest serial cost of
/// CreateSession (creating and deleting three local groups).
#[derive(Debug)]
pub struct LocalGroupCapabilityProvisioner {
    /// The account's SAM name, to list its group memberships.
    account_name: String,
    account_sid: String,
    registry_path: Option<PathBuf>,
    leases: Mutex<BTreeMap<SessionId, GroupLease>>,
    /// Standing workspace group SIDs already ensured, with the account as a
    /// member, by group name.
    workspace_sids: Mutex<BTreeMap<String, String>>,
    /// Serializes creating and deleting workspace groups, so a group being
    /// deleted is never cached by a concurrent first bind of its workspace.
    /// Binds whose group is cached do not take it.
    group_io: Mutex<()>,
    /// Serializes read-modify-write of the registry file by concurrent binds
    /// and revokes.
    registry_io: Mutex<()>,
}

impl LocalGroupCapabilityProvisioner {
    pub fn new(
        account_name: impl Into<String>,
        account_sid: impl Into<String>,
    ) -> Result<Self, SandboxError> {
        let account_name = account_name.into();
        let account_sid = account_sid.into();
        if account_name.is_empty() || account_name.contains('\0') {
            return Err(group_error("account name is invalid"));
        }
        if !account_sid.starts_with("S-") || account_sid.contains('\0') {
            return Err(group_error("account SID is invalid"));
        }
        Ok(Self {
            account_name,
            account_sid,
            registry_path: None,
            leases: Mutex::new(BTreeMap::new()),
            workspace_sids: Mutex::new(BTreeMap::new()),
            group_io: Mutex::new(()),
            registry_io: Mutex::new(()),
        })
    }

    pub fn with_registry(
        account_name: impl Into<String>,
        account_sid: impl Into<String>,
        registry_path: impl AsRef<Path>,
    ) -> Result<Self, SandboxError> {
        let mut provider = Self::new(account_name, account_sid)?;
        provider.registry_path = Some(registry_path.as_ref().to_owned());
        Ok(provider)
    }

    fn lock_registry(&self) -> Result<std::sync::MutexGuard<'_, ()>, SandboxError> {
        self.registry_io
            .lock()
            .map_err(|_| group_error("capability registry lock poisoned"))
    }

    fn lock_group_io(&self) -> Result<std::sync::MutexGuard<'_, ()>, SandboxError> {
        self.group_io
            .lock()
            .map_err(|_| group_error("workspace group lock poisoned"))
    }

    fn cached_workspace_sid(&self, name: &str) -> Result<Option<String>, SandboxError> {
        Ok(self
            .workspace_sids
            .lock()
            .map_err(|_| group_error("workspace group cache poisoned"))?
            .get(name)
            .cloned())
    }

    /// Forgets the cached SIDs of the groups `forget` names. Callers do this
    /// before deleting the groups, so no SID outlives its group in the cache
    /// even when a deletion fails; a group still present is simply looked up
    /// again by the next bind.
    fn forget_cached_sids(&self, forget: impl Fn(&str) -> bool) -> Result<(), SandboxError> {
        self.workspace_sids
            .lock()
            .map_err(|_| group_error("workspace group cache poisoned"))?
            .retain(|name, _| !forget(name.as_str()));
        Ok(())
    }

    /// Deletes the standing group of `workspace`, a folder no workspace grant
    /// uses any more (see
    /// [`crate::policy_catalog::AuthorizedPolicyCatalog::forget_workspaces`]),
    /// and forgets its SID, so a folder created again at that path gets a new
    /// group. Returns whether a group was deleted; a missing group is not an
    /// error. A group of that name the broker did not create is refused.
    ///
    /// A permission entry that still names the group, such as on a folder
    /// that was moved rather than deleted, then names a SID nobody has and
    /// grants nothing.
    pub fn delete_workspace_group(&self, workspace: &str) -> Result<bool, SandboxError> {
        let name = group_name(&CapabilitySet::for_workspace(workspace)?.workspace_key);
        let _io = self.lock_group_io()?;
        self.forget_cached_sids(|cached| cached == name)?;
        match broker_owned(&name)? {
            None => Ok(false),
            Some(false) => Err(group_error(format!(
                "{name} is not broker-owned; refusing to delete it"
            ))),
            Some(true) => delete_group(&name).map(|()| true),
        }
    }

    /// Deletes every broker-owned workspace group except those of
    /// `workspaces`, and returns the names deleted. For service start, before
    /// any session: pass every workspace the service still knows, the
    /// published and opened ones and every folder recorded in
    /// `workspaces.json`, so the groups of folders that went away while the
    /// service was stopped, or before the broker deleted groups at all, stop
    /// growing the account's logon token. Fails without deleting anything
    /// when a workspace path is invalid.
    pub fn retain_workspace_groups<'a>(
        &self,
        workspaces: impl IntoIterator<Item = &'a str>,
    ) -> Result<Vec<String>, SandboxError> {
        let keep = workspaces
            .into_iter()
            .map(|workspace| {
                CapabilitySet::for_workspace(workspace)
                    .map(|keys| group_name(&keys.workspace_key).to_ascii_lowercase())
            })
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
        let doomed = |name: &str| {
            starts_with_ignore_case(name, WORKSPACE_GROUP_PREFIX)
                && !keep.contains(&name.to_ascii_lowercase())
        };
        let _io = self.lock_group_io()?;
        self.forget_cached_sids(doomed)?;
        delete_broker_groups(doomed)
    }

    /// Deletes every local group the broker created: the workspace groups and
    /// any session groups an earlier version left behind. For uninstall,
    /// after the workspace grants are revoked (their removal looks the
    /// groups up by name) and before the account is deleted. Groups with a
    /// broker name but another comment stay. Returns the names deleted.
    pub fn delete_all_broker_groups() -> Result<Vec<String>, SandboxError> {
        delete_broker_groups(|_| true)
    }
}

impl CapabilityProvisioner for LocalGroupCapabilityProvisioner {
    fn bind(
        &self,
        session_id: SessionId,
        keys: &CapabilitySet,
    ) -> Result<CapabilityBindings, SandboxError> {
        let workspace_name = group_name(&keys.workspace_key);
        let workspace_sid = self.standing_workspace_sid(&workspace_name)?;
        let bindings = CapabilityBindings::new(
            workspace_sid,
            session_capability_sid(&self.account_sid),
            session_capability_sid(&self.account_sid),
            session_capability_sid(&self.account_sid),
        )?;
        // No registry record: the registry exists so that startup can delete
        // the temporary groups of sessions a crashed broker left behind, and
        // these SIDs have no group. Recovery of the session's other resources
        // comes from the recovery journal, which records these bindings, and
        // `confirm_stale_revoked` accepts them because they never resolve.
        self.leases
            .lock()
            .map_err(|_| group_error("capability lease store poisoned"))?
            .insert(
                session_id,
                GroupLease {
                    bindings: bindings.clone(),
                },
            );
        Ok(bindings)
    }

    fn revoke(&self, bindings: &CapabilityBindings) -> Result<(), SandboxError> {
        let mut leases = self
            .leases
            .lock()
            .map_err(|_| group_error("capability lease store poisoned"))?;
        let Some(lease) = leases
            .iter()
            .find(|(_, lease)| &lease.bindings == bindings)
            .map(|(id, _)| *id)
        else {
            return Err(group_error(
                "capability binding is not owned by this provisioner",
            ));
        };
        leases.remove(&lease);
        // Session SIDs have no SAM object or registry record to delete; the
        // workspace group intentionally remains as a standing grant.
        Ok(())
    }

    fn confirm_stale_revoked(
        &self,
        _session_id: SessionId,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError> {
        // Absence from the registry alone is not proof: the file may have been
        // lost. Check the recorded SIDs against Windows before accepting an
        // already-reconciled lease. Never delete an unowned group here.
        for value in [
            &bindings.session_sid,
            &bindings.temp_sid,
            &bindings.network_sid,
        ] {
            let sid = parse_broker_sid(value)?;
            let mut name_size = 0;
            let mut domain_size = 0;
            let mut kind = 0;
            let ok = unsafe {
                windows_sys::Win32::Security::LookupAccountSidW(
                    std::ptr::null(),
                    sid.as_ptr(),
                    std::ptr::null_mut(),
                    &mut name_size,
                    std::ptr::null_mut(),
                    &mut domain_size,
                    &mut kind,
                )
            };
            let code = unsafe { GetLastError() };
            if ok == 0 && code == windows_sys::Win32::Foundation::ERROR_NONE_MAPPED {
                continue;
            }
            if ok != 0 || code == windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER {
                return Err(group_error(
                    "stale capability SID still resolves; refusing to forget its recovery record",
                ));
            }
            return Err(net_error("LookupAccountSidW(recovery)", code));
        }
        Ok(())
    }

    fn grant_desktop(
        &self,
        desktop: &PrivateDesktop,
        normal_sid: &str,
        session_sid: &str,
    ) -> Result<(), SandboxError> {
        desktop.grant_participants(normal_sid, session_sid)
    }

    fn revoke_desktop(
        &self,
        desktop: &PrivateDesktop,
        _account_sid: &str,
        _session_sid: &str,
    ) -> Result<(), SandboxError> {
        desktop.restore_participants()
    }

    fn reconcile_stale(
        &self,
        active_sessions: &std::collections::BTreeSet<SessionId>,
    ) -> Result<std::collections::BTreeSet<SessionId>, SandboxError> {
        Ok(self
            .reconcile_registry(active_sessions)?
            .into_iter()
            .collect())
    }
}

impl LocalGroupCapabilityProvisioner {
    /// Ensures the standing workspace group once per broker, with the account
    /// as a member, and remembers its SID.
    ///
    /// Before the account joins a group it is not yet in, the broker counts
    /// the broker groups it is already in and refuses past
    /// [`MAX_BROKER_GROUP_MEMBERSHIPS`]: one more workspace then fails with an
    /// explanation, instead of every later logon of the account failing.
    fn standing_workspace_sid(&self, name: &str) -> Result<String, SandboxError> {
        if let Some(sid) = self.cached_workspace_sid(name)? {
            return Ok(sid);
        }
        let _io = self.lock_group_io()?;
        if let Some(sid) = self.cached_workspace_sid(name)? {
            return Ok(sid);
        }
        let memberships = account_local_groups(&self.account_name)?;
        let member = memberships
            .iter()
            .any(|group| group.eq_ignore_ascii_case(name));
        if !member {
            check_membership_headroom(&memberships)?;
        }
        let sid = ensure_group(name)?.0;
        if !member {
            let account_sid = parse_broker_sid(&self.account_sid)?;
            add_member(name, account_sid.as_ptr())?;
        }
        self.workspace_sids
            .lock()
            .map_err(|_| group_error("workspace group cache poisoned"))?
            .insert(name.to_owned(), sid.clone());
        Ok(sid)
    }

    /// Deletes the temporary groups that sessions of an earlier broker
    /// version recorded and did not release. Sessions of this version write
    /// no record.
    pub fn reconcile_registry(
        &self,
        active_sessions: &std::collections::BTreeSet<SessionId>,
    ) -> Result<Vec<SessionId>, SandboxError> {
        let Some(path) = &self.registry_path else {
            return Ok(Vec::new());
        };
        let registry_guard = self.lock_registry()?;
        let mut registry = CapabilityRegistry::load_trusted(path)?;
        let stale = registry.stale(active_sessions);
        let stale_ids = stale
            .iter()
            .map(|record| record.session_id)
            .collect::<Vec<_>>();
        for record in &stale {
            for group in &record.temporary_groups {
                delete_group(group)?;
            }
            registry.remove(record.session_id);
        }
        registry.write_atomic(path)?;
        // Never hold the registry lock while taking the lease store.
        drop(registry_guard);
        if !stale_ids.is_empty() {
            if let Ok(mut leases) = self.leases.lock() {
                for session_id in &stale_ids {
                    leases.remove(session_id);
                }
            }
        }
        Ok(stale_ids)
    }
}

fn group_name(key: &str) -> String {
    format!("AgentSandbox-{key}")
}

fn ensure_group(name: &str) -> Result<(String, bool), SandboxError> {
    let name_wide = wide(name);
    let comment_wide = wide(BROKER_GROUP_COMMENT);
    let info = LOCALGROUP_INFO_1 {
        lgrpi1_name: name_wide.as_ptr() as *mut u16,
        lgrpi1_comment: comment_wide.as_ptr() as *mut u16,
    };
    let mut parameter_error = 0u32;
    let status = unsafe {
        NetLocalGroupAdd(
            std::ptr::null(),
            1,
            &info as *const _ as *const u8,
            &mut parameter_error,
        )
    };
    if status != 0 && status != NERR_GroupExists && status != ERROR_ALIAS_EXISTS {
        return Err(net_error("NetLocalGroupAdd", status));
    }
    let result = (|| {
        if broker_owned(name)? != Some(true) {
            return Err(group_error("existing capability group is not broker-owned"));
        }
        lookup_account_sid(name)
    })();
    match result {
        Ok(sid) => Ok((sid, status == 0)),
        Err(error) => {
            if status == 0 {
                let _ = delete_group(name);
            }
            Err(error)
        }
    }
}

/// A random SID for one session's session, temp or network capability, in
/// the domain form Codex uses for its capability SIDs. Its domain part never
/// equals the account's, so it cannot name a local account or group.
fn session_capability_sid(account_sid: &str) -> String {
    loop {
        let bytes = uuid::Uuid::new_v4().into_bytes();
        let part = |index: usize| {
            u32::from_le_bytes([
                bytes[index],
                bytes[index + 1],
                bytes[index + 2],
                bytes[index + 3],
            ])
        };
        let domain = format!("S-1-5-21-{}-{}-{}", part(0), part(4), part(8));
        if !account_sid.starts_with(&format!("{domain}-")) {
            return format!("{domain}-{}", part(12));
        }
    }
}

fn add_member(group: &str, sid: windows_sys::Win32::Security::PSID) -> Result<(), SandboxError> {
    let group_wide = wide(group);
    let status = unsafe { NetLocalGroupAddMember(std::ptr::null(), group_wide.as_ptr(), sid) };
    // NERR_UserInGroup is idempotent success for an already-bound account.
    if status != 0 && status != member_in_group() && status != ERROR_MEMBER_IN_ALIAS {
        return Err(net_error("NetLocalGroupAddMember", status));
    }
    Ok(())
}

fn delete_group(group: &str) -> Result<(), SandboxError> {
    let group_wide = wide(group);
    let status = unsafe { NetLocalGroupDel(std::ptr::null(), group_wide.as_ptr()) };
    if status != 0 && status != NERR_GroupNotFound {
        return Err(net_error("NetLocalGroupDel", status));
    }
    Ok(())
}

/// Whether the local group `name` carries the broker's comment, or `None`
/// when there is no such group.
fn broker_owned(name: &str) -> Result<Option<bool>, SandboxError> {
    let name_wide = wide(name);
    let mut raw = std::ptr::null_mut();
    let code = unsafe { NetLocalGroupGetInfo(std::ptr::null(), name_wide.as_ptr(), 1, &mut raw) };
    if code == NERR_GroupNotFound || code == ERROR_NO_SUCH_ALIAS {
        return Ok(None);
    }
    if code != 0 {
        return Err(net_error("NetLocalGroupGetInfo(owner)", code));
    }
    let info = unsafe { &*raw.cast::<LOCALGROUP_INFO_1>() };
    let owned = is_broker_comment(info.lgrpi1_comment);
    unsafe {
        NetApiBufferFree(raw.cast());
    }
    Ok(Some(owned))
}

fn is_broker_comment(comment: *const u16) -> bool {
    // A comment longer than the broker's cannot be it; the bound also keeps a
    // missing terminator from running off the buffer.
    wide_text(comment, BROKER_GROUP_COMMENT.len() + 1).as_deref() == Some(BROKER_GROUP_COMMENT)
}

/// The NUL-terminated UTF-16 text at `text`, or `None` for a null pointer or
/// text of `limit` units or more.
fn wide_text(text: *const u16, limit: usize) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let mut length = 0;
    while length < limit && unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    (length < limit)
        .then(|| String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) }))
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// Deletes every local group with a broker name and the broker's comment for
/// which `selected` holds, and returns their names. A group that vanished in
/// between counts as deleted.
fn delete_broker_groups(selected: impl Fn(&str) -> bool) -> Result<Vec<String>, SandboxError> {
    let doomed = broker_groups()?
        .into_iter()
        .filter(|name| selected(name.as_str()))
        .collect::<Vec<_>>();
    for name in &doomed {
        delete_group(name)?;
    }
    Ok(doomed)
}

/// The names of the local groups with a broker name and the broker's comment.
fn broker_groups() -> Result<Vec<String>, SandboxError> {
    let mut names = Vec::new();
    let mut resume = 0usize;
    loop {
        let mut raw = std::ptr::null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        let status = unsafe {
            NetLocalGroupEnum(
                std::ptr::null(),
                1,
                &mut raw,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if status != 0 && status != ERROR_MORE_DATA {
            if !raw.is_null() {
                unsafe {
                    NetApiBufferFree(raw.cast());
                }
            }
            return Err(net_error("NetLocalGroupEnum", status));
        }
        if !raw.is_null() {
            let groups = unsafe {
                std::slice::from_raw_parts(raw.cast::<LOCALGROUP_INFO_1>(), read as usize)
            };
            for group in groups {
                // GNLEN: local group names are at most 256 characters.
                let Some(name) = wide_text(group.lgrpi1_name, 257) else {
                    continue;
                };
                if starts_with_ignore_case(&name, GROUP_PREFIX)
                    && is_broker_comment(group.lgrpi1_comment)
                {
                    names.push(name);
                }
            }
            unsafe {
                NetApiBufferFree(raw.cast());
            }
        }
        if status != ERROR_MORE_DATA {
            return Ok(names);
        }
    }
}

/// The names of the local groups `account` is a direct member of.
fn account_local_groups(account: &str) -> Result<Vec<String>, SandboxError> {
    let account_wide = wide(account);
    let mut raw = std::ptr::null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    let status = unsafe {
        NetUserGetLocalGroups(
            std::ptr::null(),
            account_wide.as_ptr(),
            0,
            0,
            &mut raw,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
        )
    };
    let mut names = Vec::new();
    if !raw.is_null() {
        if status == 0 {
            let groups = unsafe {
                std::slice::from_raw_parts(raw.cast::<LOCALGROUP_USERS_INFO_0>(), read as usize)
            };
            names.extend(
                groups
                    .iter()
                    .filter_map(|group| wide_text(group.lgrui0_name, 257)),
            );
        }
        unsafe {
            NetApiBufferFree(raw.cast());
        }
    }
    if status != 0 {
        return Err(net_error("NetUserGetLocalGroups", status));
    }
    Ok(names)
}

/// Refuses one more broker group for an account already in `memberships`
/// when it would pass [`MAX_BROKER_GROUP_MEMBERSHIPS`].
fn check_membership_headroom(memberships: &[String]) -> Result<(), SandboxError> {
    let count = memberships
        .iter()
        .filter(|group| starts_with_ignore_case(group, GROUP_PREFIX))
        .count();
    if count < MAX_BROKER_GROUP_MEMBERSHIPS {
        return Ok(());
    }
    Err(group_error(format!(
        "the sandbox account is already a member of {count} sandbox workspace groups, the most \
         it may join before Windows could refuse to log it on (a logon token holds at most \
         1,024 groups); no new workspace can be opened. Restart the sandbox service to delete \
         the groups of workspace folders that no longer exist, or reinstall the sandbox to \
         start over"
    )))
}

/// Resolves an account name to its SID string, or `None` when no account has
/// that name. Unlike the provisioning helpers, this needs no elevation.
pub fn lookup_local_account_sid(name: &str) -> Result<Option<String>, SandboxError> {
    // ERROR_NONE_MAPPED: no account with this name.
    match lookup_account_sid(name) {
        Err(error) if error.win32_error == Some(1332) => Ok(None),
        result => result.map(Some),
    }
}

fn lookup_account_sid(name: &str) -> Result<String, SandboxError> {
    let name_wide = wide(name);
    let mut sid_size = 0u32;
    let mut domain_size = 0u32;
    let mut use_type = SID_NAME_USE::default();
    unsafe {
        let _ = LookupAccountNameW(
            std::ptr::null(),
            name_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut sid_size,
            std::ptr::null_mut(),
            &mut domain_size,
            &mut use_type,
        );
    }
    if sid_size == 0 {
        return Err(group_error("LookupAccountNameW returned no SID size")
            .with_win32_error(unsafe { GetLastError() }));
    }
    let mut sid = vec![0u8; sid_size as usize];
    let mut domain = vec![0u16; domain_size as usize + 1];
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name_wide.as_ptr(),
            sid.as_mut_ptr() as *mut _,
            &mut sid_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut use_type,
        )
    };
    if ok == 0 {
        return Err(group_error(format!(
            "LookupAccountNameW failed: {}",
            unsafe { GetLastError() }
        )));
    }
    let mut output = std::ptr::null_mut();
    let ok = unsafe {
        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(
            sid.as_ptr() as *mut _,
            &mut output,
        )
    };
    if ok == 0 || output.is_null() {
        return Err(group_error("ConvertSidToStringSidW failed"));
    }
    let mut length = 0usize;
    unsafe {
        while *output.add(length) != 0 {
            length += 1;
        }
    }
    let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(output, length) });
    unsafe {
        let _ = LocalFree(output as _);
    }
    Ok(value)
}

fn member_in_group() -> u32 {
    // NERR_UserInGroup from lmerr.h. Keeping it local avoids exposing NetAPI
    // status constants through the generic capability interface.
    2236
}

fn net_error(api: &'static str, status: u32) -> SandboxError {
    SandboxError::new(ErrorStage::SessionCreate, api, "NetAPI operation failed")
        .with_win32_error(status)
}

fn group_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(
        ErrorStage::SessionCreate,
        "LocalGroupCapabilityProvisioner",
        message,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prior_group_cleanup_requires_sid_absence_not_missing_registry() {
        let provider = LocalGroupCapabilityProvisioner::new("test", "S-1-5-18").unwrap();
        let absent = CapabilityBindings::new(
            "S-1-5-32-545",
            "S-1-5-32-4294967295",
            "S-1-5-32-4294967294",
            "S-1-5-32-4294967293",
        )
        .unwrap();
        provider
            .confirm_stale_revoked(SessionId::new_v4(), &absent)
            .unwrap();
        let existing = CapabilityBindings::new(
            "S-1-5-32-545",
            "S-1-5-32-545",
            "S-1-5-32-544",
            "S-1-5-32-546",
        )
        .unwrap();
        assert!(
            provider
                .confirm_stale_revoked(SessionId::new_v4(), &existing)
                .is_err()
        );
    }

    #[test]
    fn session_capability_sids_are_fresh_valid_and_outside_the_account_domain() {
        let account = "S-1-5-21-2732479409-2244360485-707816874-3877";
        let first = session_capability_sid(account);
        let second = session_capability_sid(account);
        assert_ne!(first, second);
        for sid in [&first, &second] {
            assert!(sid.starts_with("S-1-5-21-"));
            assert_eq!(sid.split('-').count(), 8);
            assert!(!sid.starts_with("S-1-5-21-2732479409-2244360485-707816874-"));
            parse_broker_sid(sid).expect("a valid SID");
        }
    }

    #[test]
    fn sessions_write_no_registry_record_and_recover_without_one() {
        let dir = std::env::temp_dir().join(format!("cap-provider-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let registry = dir.join("capabilities.json");
        let provider = LocalGroupCapabilityProvisioner::with_registry(
            "test",
            "S-1-5-21-1-2-3-1001",
            &registry,
        )
        .unwrap();
        let keys = CapabilitySet::for_workspace(r"C:\Repo").unwrap();
        // The standing workspace group is already ensured; this test needs no SAM access.
        provider
            .workspace_sids
            .lock()
            .unwrap()
            .insert(group_name(&keys.workspace_key), "S-1-5-32-545".into());
        let session = SessionId::new_v4();
        let bindings = provider.bind(session, &keys).unwrap();
        assert!(!registry.exists(), "bind writes nothing to disk");

        // The broker crashes here. The next one finds no registry record for
        // the session, so recovery confirms the journal's bindings directly.
        let restarted = LocalGroupCapabilityProvisioner::with_registry(
            "test",
            "S-1-5-21-1-2-3-1001",
            &registry,
        )
        .unwrap();
        assert!(
            restarted
                .reconcile_stale(&Default::default())
                .unwrap()
                .is_empty()
        );
        restarted.confirm_stale_revoked(session, &bindings).unwrap();

        provider.revoke(&bindings).unwrap();
        assert!(
            provider.revoke(&bindings).is_err(),
            "a binding is revoked once"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn group_names_are_broker_scoped() {
        assert!(group_name("workspace-a").starts_with("AgentSandbox-workspace-a"));
        assert!(!group_name("bad\\name").contains(' '));
        let keys = CapabilitySet::for_workspace(r"C:\Repo").unwrap();
        assert!(group_name(&keys.workspace_key).starts_with(WORKSPACE_GROUP_PREFIX));
    }

    #[test]
    fn a_new_workspace_group_is_refused_near_the_token_limit() {
        let groups = |sandbox: usize| {
            (0..sandbox)
                .map(|index| format!("agentsandbox-workspace-{index}"))
                .chain(["Users".to_owned(), "Remote Desktop Users".to_owned()])
                .collect::<Vec<_>>()
        };
        assert!(check_membership_headroom(&groups(0)).is_ok());
        assert!(check_membership_headroom(&groups(MAX_BROKER_GROUP_MEMBERSHIPS - 1)).is_ok());
        let error = check_membership_headroom(&groups(MAX_BROKER_GROUP_MEMBERSHIPS)).unwrap_err();
        assert!(error.message.contains("Restart the sandbox service"));
    }

    #[test]
    fn only_the_exact_broker_comment_marks_a_group() {
        assert!(is_broker_comment(wide(BROKER_GROUP_COMMENT).as_ptr()));
        assert!(!is_broker_comment(std::ptr::null()));
        for other in [
            "",
            "windows-agent-sandbox",
            "windows-agent-sandbox capability!",
            "Windows-Agent-Sandbox capability",
        ] {
            assert!(!is_broker_comment(wide(other).as_ptr()), "{other}");
        }
        assert_eq!(wide_text(wide("abc").as_ptr(), 4).as_deref(), Some("abc"));
        assert_eq!(wide_text(wide("abcd").as_ptr(), 4), None);
        assert!(starts_with_ignore_case("agentsandbox-x", GROUP_PREFIX));
        assert!(!starts_with_ignore_case("Agent", GROUP_PREFIX));
    }

    #[test]
    fn deleting_a_missing_workspace_group_forgets_its_sid() {
        let provider = LocalGroupCapabilityProvisioner::new("test", "S-1-5-18").unwrap();
        let workspace = format!(r"C:\NoSuchFolder\{}", uuid::Uuid::new_v4());
        let keys = CapabilitySet::for_workspace(&workspace).unwrap();
        let name = group_name(&keys.workspace_key);
        provider
            .workspace_sids
            .lock()
            .unwrap()
            .insert(name.clone(), "S-1-5-32-545".into());
        assert!(!provider.delete_workspace_group(&workspace).unwrap());
        assert!(provider.cached_workspace_sid(&name).unwrap().is_none());
        assert!(!provider.delete_workspace_group(&workspace).unwrap());
    }

    #[test]
    fn retaining_groups_fails_closed_on_an_invalid_workspace() {
        let provider = LocalGroupCapabilityProvisioner::new("test", "S-1-5-18").unwrap();
        provider
            .workspace_sids
            .lock()
            .unwrap()
            .insert("AgentSandbox-workspace-x".into(), "S-1-5-32-545".into());
        assert!(provider.retain_workspace_groups(["relative"]).is_err());
        assert!(
            provider
                .cached_workspace_sid("AgentSandbox-workspace-x")
                .unwrap()
                .is_some(),
            "nothing is forgotten or deleted before every path is valid"
        );
    }
}
