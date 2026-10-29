//! Read-only live Windows Firewall COM checks. No rule/profile mutations.
#![cfg(windows)]
use agent_sandbox::windows_backend::NetFwBackend;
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
