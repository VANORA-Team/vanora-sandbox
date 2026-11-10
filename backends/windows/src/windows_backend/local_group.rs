use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    ERROR_ALIAS_EXISTS, ERROR_MEMBER_IN_ALIAS, GetLastError, LocalFree,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_INFO_1, NERR_GroupExists, NetApiBufferFree, NetLocalGroupAdd,
    NetLocalGroupAddMember, NetLocalGroupDel, NetLocalGroupGetInfo,
};
use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};

use crate::api::SessionId;
use crate::capability::{CapabilityBindings, CapabilitySet};
use crate::capability_registry::{CapabilityLeaseRecord, CapabilityRegistry};
use crate::error::{ErrorStage, SandboxError};

use super::coordinator::CapabilityProvisioner;
use super::desktop::PrivateDesktop;
use super::token::parse_broker_sid;
use super::wide;

#[derive(Debug)]
struct GroupLease {
    bindings: CapabilityBindings,
    session_name: String,
    session_created: bool,
    temp_name: String,
    temp_created: bool,
    network_name: String,
    network_created: bool,
}

#[derive(Debug)]
pub struct LocalGroupCapabilityProvisioner {
    account_sid: String,
    registry_path: Option<PathBuf>,
    leases: Mutex<BTreeMap<SessionId, GroupLease>>,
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
            account_sid,
            registry_path: None,
            leases: Mutex::new(BTreeMap::new()),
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
}

impl CapabilityProvisioner for LocalGroupCapabilityProvisioner {
    fn bind(
        &self,
        session_id: SessionId,
        keys: &CapabilitySet,
    ) -> Result<CapabilityBindings, SandboxError> {
        let workspace_name = group_name(&keys.workspace_key);
        let session_name = group_name(&keys.session_key);
        let temp_name = group_name(&keys.temp_key);
        let network_name = group_name(&keys.network_key);

        let mut created = Vec::new();
        // The workspace group is a standing grant shared by every session of
        // the workspace: a failed bind never deletes it, even if this call
        // created it, because a concurrent bind may already be using it.
        let workspace_sid = ensure_group(&workspace_name)?.0;
        let session_sid = match ensure_group(&session_name) {
            Ok((sid, was_created)) => {
                created.push((session_name.clone(), was_created));
                sid
            }
            Err(error) => {
                rollback_created(&created);
                return Err(error);
            }
        };
        let temp_sid = match ensure_group(&temp_name) {
            Ok((sid, was_created)) => {
                created.push((temp_name.clone(), was_created));
                sid
            }
            Err(error) => {
                rollback_created(&created);
                return Err(error);
            }
        };
        let network_sid = match ensure_group(&network_name) {
            Ok((sid, was_created)) => {
                created.push((network_name.clone(), was_created));
                sid
            }
            Err(error) => {
                rollback_created(&created);
                return Err(error);
            }
        };
        let bindings =
            match CapabilityBindings::new(workspace_sid, session_sid, temp_sid, network_sid) {
                Ok(bindings) => bindings,
                Err(error) => {
                    rollback_created(&created);
                    return Err(error);
                }
            };
        let account_sid = match parse_broker_sid(&self.account_sid) {
            Ok(sid) => sid,
            Err(error) => {
                rollback_created(&created);
                return Err(error);
            }
        };
        for name in [&workspace_name, &session_name, &temp_name, &network_name] {
            if let Err(error) = add_member(name, account_sid.as_ptr()) {
                rollback_created(&created);
                return Err(error);
            }
        }
        self.leases
            .lock()
            .map_err(|_| group_error("capability lease store poisoned"))?
            .insert(
                session_id,
                GroupLease {
                    bindings: bindings.clone(),
                    session_created: was_created(&created, &session_name),
                    temp_created: was_created(&created, &temp_name),
                    network_created: was_created(&created, &network_name),
                    session_name: session_name.clone(),
                    temp_name: temp_name.clone(),
                    network_name: network_name.clone(),
                },
            );
        if let Err(error) = self.persist_registry_record(
            session_id,
            keys,
            &workspace_name,
            [&session_name, &temp_name, &network_name],
        ) {
            let _ = self
                .leases
                .lock()
                .ok()
                .map(|mut leases| leases.remove(&session_id));
            rollback_created(&created);
            return Err(error);
        }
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
        let lease = leases.remove(&lease).expect("lease exists");
        for (name, was_created) in [
            (&lease.session_name, lease.session_created),
            (&lease.temp_name, lease.temp_created),
            (&lease.network_name, lease.network_created),
        ] {
            if was_created {
                delete_group(name)?;
            }
        }
        self.remove_registry_record(bindings)?;
        // workspace_name intentionally remains as a standing grant.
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
        account_sid: &str,
        session_sid: &str,
    ) -> Result<(), SandboxError> {
        desktop.grant_participants(account_sid, session_sid)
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

    fn persist_registry_record<I>(
        &self,
        session_id: SessionId,
        keys: &CapabilitySet,
        workspace_group: &str,
        temporary_groups: I,
    ) -> Result<(), SandboxError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let Some(path) = &self.registry_path else {
            return Ok(());
        };
        // Read the lease before taking the registry lock: `revoke` holds the
        // lease store while it takes the registry lock.
        let bindings = self
            .leases
            .lock()
            .map_err(|_| group_error("capability lease store poisoned"))?
            .get(&session_id)
            .map(|lease| lease.bindings.clone())
            .ok_or_else(|| group_error("capability lease missing while persisting registry"))?;
        let _registry = self.lock_registry()?;
        let mut registry = CapabilityRegistry::load_trusted(path)?;
        let created_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| group_error("system clock is before UNIX epoch"))?
            .as_millis();
        registry.upsert(CapabilityLeaseRecord {
            session_id,
            keys: keys.clone(),
            bindings,
            workspace_group: workspace_group.to_owned(),
            temporary_groups: temporary_groups
                .into_iter()
                .map(|group| group.as_ref().to_owned())
                .collect(),
            created_unix_ms,
        })?;
        registry.write_atomic(path)
    }

    fn remove_registry_record(&self, bindings: &CapabilityBindings) -> Result<(), SandboxError> {
        let Some(path) = &self.registry_path else {
            return Ok(());
        };
        let _registry = self.lock_registry()?;
        let mut registry = CapabilityRegistry::load_trusted(path)?;
        if let Some(record) = registry
            .leases
            .iter()
            .find(|record| &record.bindings == bindings)
            .map(|record| record.session_id)
        {
            registry.remove(record);
            registry.write_atomic(path)?;
        }
        Ok(())
    }
}

fn group_name(key: &str) -> String {
    format!("AgentSandbox-{key}")
}

fn ensure_group(name: &str) -> Result<(String, bool), SandboxError> {
    let name_wide = wide(name);
    let comment_wide = wide("windows-agent-sandbox capability");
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
        let mut raw = std::ptr::null_mut();
        let code =
            unsafe { NetLocalGroupGetInfo(std::ptr::null(), name_wide.as_ptr(), 1, &mut raw) };
        if code != 0 {
            return Err(net_error("NetLocalGroupGetInfo(owner)", code));
        }
        let info = unsafe { &*raw.cast::<LOCALGROUP_INFO_1>() };
        let expected = wide("windows-agent-sandbox capability");
        let owned = if info.lgrpi1_comment.is_null() {
            false
        } else {
            let mut length = 0;
            while length < 256 && unsafe { *info.lgrpi1_comment.add(length) } != 0 {
                length += 1;
            }
            length < 256
                && unsafe { std::slice::from_raw_parts(info.lgrpi1_comment, length) }
                    == &expected[..expected.len() - 1]
        };
        unsafe {
            NetApiBufferFree(raw.cast());
        }
        if !owned {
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

fn rollback_created(groups: &[(String, bool)]) {
    for (name, was_created) in groups.iter().rev() {
        if *was_created {
            let _ = delete_group(name);
        }
    }
}

fn was_created(groups: &[(String, bool)], name: &str) -> bool {
    groups
        .iter()
        .find(|(group, _)| group == name)
        .is_some_and(|(_, created)| *created)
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
    if status != 0 && status != 2220 {
        return Err(net_error("NetLocalGroupDel", status));
    }
    Ok(())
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
    fn group_names_are_broker_scoped() {
        assert!(group_name("workspace-a").starts_with("AgentSandbox-workspace-a"));
        assert!(!group_name("bad\\name").contains(' '));
    }
}
