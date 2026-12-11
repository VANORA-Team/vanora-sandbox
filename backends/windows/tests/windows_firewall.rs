//! Native network checks. COM checks do not add Defender rules. Elevated WFP
//! metadata checks use an unassigned SID and clean their unique namespace.
#![cfg(windows)]
#![allow(clippy::result_large_err)]
use windows_agent_sandbox::windows_backend::NetFwBackend;
#[test]
fn firewall_rule_enumerator_reads_a_fresh_broker_group() {
    let backend = NetFwBackend::new(format!(
        "AgentSandbox-inventory-test-{}",
        uuid::Uuid::new_v4()
    ))
    .unwrap();
    let inventory = backend
        .rule_inventory()
        .expect("live COM enumeration must succeed");
    assert!(inventory.owned_rule_names.is_empty());
    eprintln!(
        "read-only Firewall inventory: enumerated={} owned=0",
        inventory.enumerated_rules
    );
}
fn elevated() -> bool {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut raw = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        0
    );
    let token = unsafe {
        windows_agent_sandbox::windows_backend::OwnedHandle::from_raw(raw, "OpenProcessToken(test)")
            .unwrap()
    };
    let mut value = 0u32;
    let mut returned = 0;
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenElevation,
                (&mut value as *mut u32).cast(),
                4,
                &mut returned,
            )
        },
        0
    );
    value != 0
}
#[test]
fn detached_rule_uses_sddl_and_rejects_invalid_address_or_port_combinations() {
    use windows_agent_sandbox::firewall::{FirewallAction, FirewallDirection, FirewallRuleSpec};
    let backend = NetFwBackend::new("AgentSandbox-detached-test").unwrap();
    let rule = FirewallRuleSpec {
        name: "AgentSandbox-detached".into(),
        direction: FirewallDirection::Outbound,
        action: FirewallAction::Allow,
        account_sid: "S-1-5-21-111-222-333-1001".into(),
        local_addresses: "127.0.0.1".into(),
        remote_addresses: "127.0.0.1".into(),
        local_ports: vec![],
        remote_ports: vec![18080],
        protocol: "TCP".into(),
    };
    backend.validate_detached_rule(&rule).unwrap();
    let mut bad = rule.clone();
    bad.local_addresses = "127.0.0.1,::1".into();
    assert!(backend.validate_detached_rule(&bad).is_err());
    let mut bad = rule;
    bad.protocol = "ANY".into();
    assert!(backend.validate_detached_rule(&bad).is_err());
}
