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
fn wfp_layer_schema_or_explicit_privilege_gate_is_recorded() {
    let result =
        windows_agent_sandbox::windows_backend::WfpBackend::new("AgentSandbox-schema-test")
            .unwrap()
            .inspect_layers();
    let report = match result {
        Ok(facts) => {
            assert_eq!(facts.len(), 6);
            assert!(facts.iter().all(|layer| layer.condition_fields > 0));
            serde_json::json!({"status":"schema-verified","layers":facts.len()})
        }
        Err(error) if !elevated() && error.win32_error == Some(5) => {
            serde_json::json!({"status":"requires-elevation","api":error.api,"code":5})
        }
        Err(error) => panic!("{error:?}"),
    };
    std::fs::write(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root")
            .join("target/windows-wfp-schema.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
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
#[test]
fn wfp_persistent_metadata_roundtrip_uses_an_unassigned_sid() {
    use windows_agent_sandbox::firewall::{FirewallBackend, FirewallPlan};
    use windows_agent_sandbox::policy::{
        EnvironmentPolicy, NetworkMode, NetworkPolicy, Policy, ProcessPolicy,
    };
    let random = uuid::Uuid::new_v4().as_u128();
    // A fresh random, unassigned domain SID: these filters target no host user.
    let sid = format!(
        "S-1-5-21-{}-{}-{}-2147483647",
        random as u32,
        (random >> 32) as u32,
        (random >> 64) as u32
    );
    let policy = Policy {
        workspace: r"C:\Owned".into(),
        read_roots: vec![r"C:\Owned".into()],
        write_roots: vec![],
        deny_read: vec![],
        deny_write: vec![],
        read_only: false,
        network: NetworkPolicy {
            mode: NetworkMode::ProxyOnly,
            proxy_ports: vec![18080],
            allow_local_binding: true,
        },
        process: ProcessPolicy {
            tty: false,
            preserve_descendants: false,
            max_processes: 4,
            max_output_bytes: 1024,
            timeout_ms: 1000,
        },
        environment: EnvironmentPolicy { allow: vec![] },
    };
    let plan = FirewallPlan::from_policy(&policy, &sid).unwrap();
    let stale_sid = format!("{}-2147483646", sid.rsplit_once('-').unwrap().0);
    let stale_plan = FirewallPlan::from_policy(&policy, &stale_sid).unwrap();
    let group = format!("AgentSandbox-native-test-{}", uuid::Uuid::new_v4());
    let backend = windows_agent_sandbox::windows_backend::WfpBackend::new(&group).unwrap();
    let foreign_group = format!("{group}-foreign");
    let foreign = windows_agent_sandbox::windows_backend::WfpBackend::new(&foreign_group).unwrap();
    let report_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root")
        .join("target/windows-wfp-metadata.json");
    // Preserve the preceding manifest until its exact test namespace is clean.
    // Never use a report to select a production namespace or a different group.
    if elevated() {
        if let Ok(bytes) = std::fs::read(&report_path) {
            let previous: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if previous["cleanup_ok"] == false {
                let namespace = previous["namespace"].as_str().unwrap();
                let suffix = namespace.strip_prefix("AgentSandbox-native-test-").unwrap();
                uuid::Uuid::parse_str(suffix).unwrap();
                let old =
                    windows_agent_sandbox::windows_backend::WfpBackend::new(namespace).unwrap();
                old.reconcile_stale(&Default::default()).unwrap();
                old.cleanup_empty_namespace().unwrap();
                if let Some(other) = previous["foreign_namespace"].as_str() {
                    assert_eq!(other, format!("{namespace}-foreign"));
                    let old_foreign =
                        windows_agent_sandbox::windows_backend::WfpBackend::new(other).unwrap();
                    old_foreign.reconcile_stale(&Default::default()).unwrap();
                    old_foreign.cleanup_empty_namespace().unwrap();
                }
            }
        }
    }
    std::fs::write(&report_path,serde_json::to_vec_pretty(&serde_json::json!({"status":"starting","namespace":group,"foreign_namespace":foreign_group,"traffic_enforcement_verified":false})).unwrap()).unwrap();
    let result = backend.apply(&plan);
    let report = if elevated() {
        let verified = result.and_then(|_| {
            backend.verify(&plan)?;
            backend.apply(&plan)?;
            backend.apply(&stale_plan)?;
            foreign.apply(&plan)?;
            // Closing the original engine/backend is not a revocation. A new
            // backend must observe both persistent policies and preserve the
            // independent provider's objects during stale reconciliation.
            let restarted = windows_agent_sandbox::windows_backend::WfpBackend::new(&group)?;
            restarted.verify(&plan)?;
            restarted.verify(&stale_plan)?;
            let report = restarted.reconcile_stale(&std::collections::BTreeSet::from([plan
                .rule_prefix
                .clone()]))?;
            if report.removed_rule_names.len() != stale_plan.filters()?.len() + 1
                || restarted.verify(&stale_plan).is_ok()
            {
                return Err(windows_agent_sandbox::error::SandboxError::new(
                    windows_agent_sandbox::error::ErrorStage::Firewall,
                    "WFP metadata test",
                    "stale policy was not fully removed",
                ));
            }
            restarted.verify(&plan)?;
            foreign.verify(&plan)
        });
        let cleanup = backend
            .reconcile_stale(&Default::default())
            .and_then(|_| backend.cleanup_empty_namespace());
        let foreign_cleanup = foreign
            .reconcile_stale(&Default::default())
            .and_then(|_| foreign.cleanup_empty_namespace());
        if verified.is_err() || cleanup.is_err() || foreign_cleanup.is_err() {
            let error = verified
                .as_ref()
                .err()
                .or_else(|| cleanup.as_ref().err())
                .or_else(|| foreign_cleanup.as_ref().err())
                .unwrap();
            std::fs::write(&report_path,serde_json::to_vec_pretty(&serde_json::json!({"status":"failed","namespace":group,"foreign_namespace":foreign_group,"api":error.api,"code":error.win32_error,"detail":error.message,"cleanup_ok":cleanup.is_ok() && foreign_cleanup.is_ok(),"traffic_enforcement_verified":false})).unwrap()).unwrap();
            panic!("{error:?}");
        }
        serde_json::json!({"status":"persistent-metadata-verified","namespace":group,"foreign_namespace":foreign_group,"cleanup_ok":true,"persistence_reopen":true,"stale_reconcile":true,"foreign_namespace_preserved":true,"traffic_enforcement_verified":false})
    } else {
        let error = result.unwrap_err();
        assert_eq!(error.win32_error, Some(5));
        serde_json::json!({"status":"requires-elevation","api":error.api,"code":5,"traffic_enforcement_verified":false})
    };
    std::fs::write(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root")
            .join("target/windows-wfp-metadata.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}
