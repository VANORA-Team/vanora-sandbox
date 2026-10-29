use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_IP_PROTOCOL_ANY, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::core::{BSTR, Interface};

use crate::error::{ErrorStage, SandboxError};
use crate::firewall::{FirewallAction, FirewallBackend, FirewallDirection, FirewallPlan};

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
                let _ = unsafe { rules.Remove(&name) };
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
                let _ = unsafe { rules.Remove(&name) };
            }
            Ok(())
        })
    }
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
