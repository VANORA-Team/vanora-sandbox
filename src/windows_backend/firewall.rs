use std::collections::BTreeSet;
use windows::Win32::Foundation::VARIANT_TRUE;

use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_IP_PROTOCOL_ANY, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH, VT_UNKNOWN, VariantClear};
use windows::core::{BSTR, Interface};

use crate::error::{ErrorStage, SandboxError};
use crate::firewall::{
    FirewallAction, FirewallBackend, FirewallDirection, FirewallPlan, FirewallReconcileReport,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRuleInventory {
    pub enumerated_rules: usize,
    pub owned_rule_names: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NetFwBackend {
    group: String,
}

impl NetFwBackend {
    pub fn new(group: impl Into<String>) -> Result<Self, SandboxError> {
        let group = group.into();
        if group.trim().is_empty() || group.contains('\0') {
            return Err(firewall_error(
                "Firewall rule group is empty or contains NUL",
            ));
        }
        Ok(Self { group })
    }

    fn policy(&self) -> Result<INetFwPolicy2, SandboxError> {
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|error| com_error("CoCreateInstance(NetFwPolicy2)", error))
    }

    /// Read only: enumerate this broker group's managed rule names. This does
    /// not change rules or require enabled profiles merely to inspect them.
    pub fn owned_rule_names(&self) -> Result<Vec<String>, SandboxError> {
        self.rule_inventory()
            .map(|inventory| inventory.owned_rule_names)
    }

    pub fn rule_inventory(&self) -> Result<FirewallRuleInventory, SandboxError> {
        with_com(|| {
            let rules = unsafe { self.policy()?.Rules() }
                .map_err(|error| com_error("INetFwPolicy2::Rules", error))?;
            enumerate_owned_rules(&rules, &self.group)
        })
    }

    pub fn verify_host_profiles(&self) -> Result<(), SandboxError> {
        with_com(|| {
            let policy = self.policy()?;
            for profile in [
                NET_FW_PROFILE2_DOMAIN,
                NET_FW_PROFILE2_PRIVATE,
                NET_FW_PROFILE2_PUBLIC,
            ] {
                let enabled = unsafe { policy.get_FirewallEnabled(profile) }
                    .map_err(|error| com_error("INetFwPolicy2::FirewallEnabled", error))?;
                if enabled != VARIANT_TRUE {
                    return Err(firewall_error("Windows Firewall profile is disabled"));
                }
            }
            Ok(())
        })
    }
}

impl FirewallBackend for NetFwBackend {
    fn apply(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        with_com(|| {
            let policy = self.policy()?;
            let rules = unsafe { policy.Rules() }
                .map_err(|error| com_error("INetFwPolicy2::Rules", error))?;
            for spec in &plan.rules {
                let name = BSTR::from(spec.name.as_str());
                remove_rule_if_present(&rules, &name)?;
                let rule: INetFwRule =
                    unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
                        .map_err(|error| com_error("CoCreateInstance(NetFwRule)", error))?;
                configure_rule(&rule, &self.group, spec)?;
                unsafe { rules.Add(&rule) }
                    .map_err(|error| com_error("INetFwRules::Add", error))?;
            }
            Ok(())
        })
    }

    fn verify(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        with_com(|| {
            let policy = self.policy()?;
            let rules = unsafe { policy.Rules() }
                .map_err(|error| com_error("INetFwPolicy2::Rules", error))?;
            for spec in &plan.rules {
                let name = BSTR::from(spec.name.as_str());
                let rule = unsafe { rules.Item(&name) }
                    .map_err(|error| com_error("INetFwRules::Item", error))?;
                let enabled = unsafe { rule.Enabled() }
                    .map_err(|error| com_error("INetFwRule::Enabled", error))?;
                if enabled != VARIANT_TRUE {
                    return Err(firewall_error(format!(
                        "firewall rule is disabled: {}",
                        spec.name
                    )));
                }
                let grouping = unsafe { rule.Grouping() }
                    .map_err(|error| com_error("INetFwRule::Grouping", error))?;
                let grouping = String::try_from(&grouping).map_err(|error| {
                    firewall_error(format!("invalid firewall grouping: {error}"))
                })?;
                if grouping != self.group {
                    return Err(firewall_error(format!(
                        "firewall rule group mismatch: {}",
                        spec.name
                    )));
                }
                let direction = unsafe { rule.Direction() }
                    .map_err(|error| com_error("INetFwRule::Direction", error))?;
                let expected_direction = match spec.direction {
                    FirewallDirection::Inbound => NET_FW_RULE_DIR_IN,
                    FirewallDirection::Outbound => NET_FW_RULE_DIR_OUT,
                };
                if direction != expected_direction {
                    return Err(firewall_error(format!(
                        "firewall rule direction mismatch: {}",
                        spec.name
                    )));
                }
                let action = unsafe { rule.Action() }
                    .map_err(|error| com_error("INetFwRule::Action", error))?;
                let expected_action = match spec.action {
                    FirewallAction::Allow => NET_FW_ACTION_ALLOW,
                    FirewallAction::Block => NET_FW_ACTION_BLOCK,
                };
                if action != expected_action {
                    return Err(firewall_error(format!(
                        "firewall rule action mismatch: {}",
                        spec.name
                    )));
                }
                let profiles = unsafe { rule.Profiles() }
                    .map_err(|error| com_error("INetFwRule::Profiles", error))?;
                if profiles != NET_FW_PROFILE2_ALL.0 {
                    return Err(firewall_error(format!(
                        "firewall rule profile mismatch: {}",
                        spec.name
                    )));
                }
                let protocol = unsafe { rule.Protocol() }
                    .map_err(|error| com_error("INetFwRule::Protocol", error))?;
                if protocol != NET_FW_IP_PROTOCOL_ANY.0 {
                    return Err(firewall_error(format!(
                        "firewall rule protocol mismatch: {}",
                        spec.name
                    )));
                }
                let local_addresses = unsafe { rule.LocalAddresses() }
                    .map_err(|error| com_error("INetFwRule::LocalAddresses", error))?;
                let local_addresses = String::try_from(&local_addresses).map_err(|error| {
                    firewall_error(format!("invalid local address list: {error}"))
                })?;
                if local_addresses != spec.local_addresses {
                    return Err(firewall_error(format!(
                        "firewall rule local address mismatch: {}",
                        spec.name
                    )));
                }
                let remote_addresses = unsafe { rule.RemoteAddresses() }
                    .map_err(|error| com_error("INetFwRule::RemoteAddresses", error))?;
                let remote_addresses = String::try_from(&remote_addresses).map_err(|error| {
                    firewall_error(format!("invalid remote address list: {error}"))
                })?;
                if remote_addresses != spec.remote_addresses {
                    return Err(firewall_error(format!(
                        "firewall rule remote address mismatch: {}",
                        spec.name
                    )));
                }
                let local_ports = unsafe { rule.LocalPorts() }
                    .map_err(|error| com_error("INetFwRule::LocalPorts", error))?;
                let local_ports = String::try_from(&local_ports)
                    .map_err(|error| firewall_error(format!("invalid local port list: {error}")))?;
                let expected_ports = spec
                    .local_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                if !expected_ports.is_empty() && local_ports != expected_ports {
                    return Err(firewall_error(format!(
                        "firewall rule local port mismatch: {}",
                        spec.name
                    )));
                }
                let user_rule: INetFwRule3 = rule
                    .cast()
                    .map_err(|error| com_error("INetFwRule3::cast", error))?;
                let users = unsafe { user_rule.LocalUserAuthorizedList() }
                    .map_err(|error| com_error("INetFwRule3::LocalUserAuthorizedList", error))?;
                let users = String::try_from(&users).map_err(|error| {
                    firewall_error(format!("invalid firewall SID list: {error}"))
                })?;
                if users != spec.account_sid {
                    return Err(firewall_error(format!(
                        "firewall rule SID mismatch: {}",
                        spec.name
                    )));
                }
            }
            Ok(())
        })
    }

    fn remove(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        with_com(|| {
            let policy = self.policy()?;
            let rules = unsafe { policy.Rules() }
                .map_err(|error| com_error("INetFwPolicy2::Rules", error))?;
            for spec in &plan.rules {
                let name = BSTR::from(spec.name.as_str());
                remove_rule_if_present(&rules, &name)?;
            }
            Ok(())
        })
    }

    fn reconcile_stale(
        &self,
        active_rule_prefixes: &BTreeSet<String>,
    ) -> Result<FirewallReconcileReport, SandboxError> {
        with_com(|| {
            // Profile state is part of the firewall boundary. A service
            // restart must not silently clean rules while the host firewall
            // is disabled or the query itself is unavailable.
            self.verify_host_profiles()?;
            let policy = self.policy()?;
            let rules = unsafe { policy.Rules() }
                .map_err(|error| com_error("INetFwPolicy2::Rules", error))?;
            let stale_names = enumerate_owned_rules(&rules, &self.group)?
                .owned_rule_names
                .into_iter()
                .filter(|name| {
                    !active_rule_prefixes
                        .iter()
                        .any(|prefix| *name == *prefix || name.starts_with(&format!("{prefix}-")))
                })
                .collect::<Vec<_>>();
            for name in &stale_names {
                let name = BSTR::from(name.as_str());
                remove_rule_if_present(&rules, &name)?;
            }
            Ok(FirewallReconcileReport {
                removed_rule_names: stale_names,
                preserved_rule_prefixes: active_rule_prefixes.iter().cloned().collect(),
            })
        })
    }
}

fn enumerate_owned_rules(
    rules: &windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules,
    group: &str,
) -> Result<FirewallRuleInventory, SandboxError> {
    // INetFwRules::_NewEnum is an Automation enumerator, not IEnumUnknown.
    let enumerator = unsafe { rules._NewEnum() }
        .map_err(|error| com_error("INetFwRules::_NewEnum", error))?
        .cast::<IEnumVARIANT>()
        .map_err(|error| com_error("INetFwRules::_NewEnum::cast(IEnumVARIANT)", error))?;
    struct OwnedVariant(VARIANT);
    impl Drop for OwnedVariant {
        fn drop(&mut self) {
            unsafe {
                let _ = VariantClear(&mut self.0);
            }
        }
    }
    let mut stale_names = Vec::new();
    let mut enumerated_rules = 0;
    loop {
        let mut value = OwnedVariant(VARIANT::default());
        let mut fetched = 0;
        let status = unsafe { enumerator.Next(std::slice::from_mut(&mut value.0), &mut fetched) };
        // A failure must not be mistaken for end-of-enumeration when fetched=0.
        if status.is_err() {
            return Err(com_error("IEnumVARIANT::Next", status.into()));
        }
        if fetched == 0 {
            if status.0 == 1 {
                break;
            }
            return Err(firewall_error(
                "firewall enumerator returned no item without S_FALSE",
            ));
        }
        if fetched != 1 {
            return Err(firewall_error("invalid firewall enumeration count"));
        }
        let inner = unsafe { &value.0.Anonymous.Anonymous };
        let rule: INetFwRule = unsafe {
            match inner.vt {
                VT_DISPATCH => inner
                    .Anonymous
                    .pdispVal
                    .as_ref()
                    .ok_or_else(|| firewall_error("empty firewall dispatch"))?
                    .cast()
                    .map_err(|error| com_error("IDispatch::cast(INetFwRule)", error))?,
                VT_UNKNOWN => inner
                    .Anonymous
                    .punkVal
                    .as_ref()
                    .ok_or_else(|| firewall_error("empty firewall unknown"))?
                    .cast()
                    .map_err(|error| com_error("IUnknown::cast(INetFwRule)", error))?,
                _ => return Err(firewall_error("unexpected firewall VARIANT type")),
            }
        };
        enumerated_rules += 1;
        let grouping =
            unsafe { rule.Grouping() }.map_err(|error| com_error("INetFwRule::Grouping", error))?;
        let grouping = String::try_from(&grouping)
            .map_err(|error| firewall_error(format!("invalid firewall grouping: {error}")))?;
        if grouping != group {
            continue;
        }
        let name = unsafe { rule.Name() }.map_err(|error| com_error("INetFwRule::Name", error))?;
        let name = String::try_from(&name)
            .map_err(|error| firewall_error(format!("invalid firewall rule name: {error}")))?;
        if name.starts_with("AgentSandbox-") {
            stale_names.push(name);
        }
    }
    stale_names.sort_unstable();
    stale_names.dedup();
    Ok(FirewallRuleInventory {
        enumerated_rules,
        owned_rule_names: stale_names,
    })
}

fn remove_rule_if_present(
    rules: &windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules,
    name: &BSTR,
) -> Result<(), SandboxError> {
    if let Err(error) = unsafe { rules.Remove(name) } {
        let code = error.code().0 as u32;
        // INetFwRules::Remove reports one of these HRESULT_FROM_WIN32 values
        // when the named rule is already gone. All other failures, including
        // access denied and COM transport errors, must abort cleanup.
        if code != 0x8007_0002 && code != 0x8007_0490 {
            return Err(com_error("INetFwRules::Remove", error));
        }
    }
    Ok(())
}

fn configure_rule(
    rule: &INetFwRule,
    group: &str,
    spec: &crate::firewall::FirewallRuleSpec,
) -> Result<(), SandboxError> {
    let name = BSTR::from(spec.name.as_str());
    let group = BSTR::from(group);
    let description = BSTR::from("windows-agent-sandbox managed rule");
    let local_addresses = BSTR::from(spec.local_addresses.as_str());
    let remote_addresses = BSTR::from(spec.remote_addresses.as_str());
    let ports = spec
        .local_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let ports = BSTR::from(ports.as_str());
    let sid = BSTR::from(spec.account_sid.as_str());
    unsafe { rule.SetName(&name) }.map_err(|error| com_error("INetFwRule::SetName", error))?;
    unsafe { rule.SetDescription(&description) }
        .map_err(|error| com_error("INetFwRule::SetDescription", error))?;
    unsafe { rule.SetGrouping(&group) }
        .map_err(|error| com_error("INetFwRule::SetGrouping", error))?;
    unsafe {
        rule.SetDirection(match spec.direction {
            FirewallDirection::Inbound => NET_FW_RULE_DIR_IN,
            FirewallDirection::Outbound => NET_FW_RULE_DIR_OUT,
        })
    }
    .map_err(|error| com_error("INetFwRule::SetDirection", error))?;
    unsafe {
        rule.SetAction(match spec.action {
            FirewallAction::Allow => NET_FW_ACTION_ALLOW,
            FirewallAction::Block => NET_FW_ACTION_BLOCK,
        })
    }
    .map_err(|error| com_error("INetFwRule::SetAction", error))?;
    unsafe { rule.SetEnabled(VARIANT_TRUE) }
        .map_err(|error| com_error("INetFwRule::SetEnabled", error))?;
    unsafe { rule.SetProfiles(NET_FW_PROFILE2_ALL.0) }
        .map_err(|error| com_error("INetFwRule::SetProfiles", error))?;
    unsafe { rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0) }
        .map_err(|error| com_error("INetFwRule::SetProtocol", error))?;
    unsafe { rule.SetLocalAddresses(&local_addresses) }
        .map_err(|error| com_error("INetFwRule::SetLocalAddresses", error))?;
    unsafe { rule.SetRemoteAddresses(&remote_addresses) }
        .map_err(|error| com_error("INetFwRule::SetRemoteAddresses", error))?;
    if !spec.local_ports.is_empty() {
        unsafe { rule.SetLocalPorts(&ports) }
            .map_err(|error| com_error("INetFwRule::SetLocalPorts", error))?;
    }
    let user_rule: INetFwRule3 = rule
        .cast()
        .map_err(|error| com_error("INetFwRule3::cast", error))?;
    unsafe { user_rule.SetLocalUserAuthorizedList(&sid) }
        .map_err(|error| com_error("INetFwRule3::SetLocalUserAuthorizedList", error))?;
    Ok(())
}

fn with_com<T>(operation: impl FnOnce() -> Result<T, SandboxError>) -> Result<T, SandboxError> {
    let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if result.0 < 0 {
        return Err(SandboxError::new(
            ErrorStage::Firewall,
            "CoInitializeEx",
            "COM initialization failed",
        )
        .with_win32_error(result.0 as u32));
    }
    let value = operation();
    unsafe { CoUninitialize() };
    value
}

fn com_error(api: &'static str, error: windows::core::Error) -> SandboxError {
    SandboxError::new(ErrorStage::Firewall, api, error.to_string())
        .with_win32_error(error.code().0 as u32)
}

fn firewall_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Firewall, "NetFwBackend", message)
}
