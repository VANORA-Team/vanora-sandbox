//! Account-scoped firewall intent.
//!
//! The plan is deliberately separate from the Windows firewall API. A broker
//! must apply and then verify every rule through a privileged backend before a
//! session can start. Proxy environment variables are never used as a control.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use crate::error::{ErrorStage, SandboxError};
use crate::policy::{NetworkMode, Policy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Allow,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSpec {
    pub name: String,
    pub direction: FirewallDirection,
    pub action: FirewallAction,
    pub account_sid: String,
    pub local_addresses: String,
    pub remote_addresses: String,
    pub local_ports: Vec<u16>,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPlan {
    pub rule_prefix: String,
    pub account_sid: String,
    pub mode: NetworkMode,
    pub allow_local_binding: bool,
    pub rules: Vec<FirewallRuleSpec>,
}

/// Result of reconciling rules owned by the broker's firewall group.
///
/// Rule names are returned so startup logs can explain exactly which stale
/// objects were removed without exposing policy contents or command lines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallReconcileReport {
    pub removed_rule_names: Vec<String>,
    pub preserved_rule_prefixes: Vec<String>,
}

impl FirewallPlan {
    pub fn from_policy(policy: &Policy, account_sid: &str) -> Result<Self, SandboxError> {
        validate_sid(account_sid)?;
        let network = &policy.network;
        if matches!(network.mode, NetworkMode::ProxyOnly) && network.proxy_ports.is_empty() {
            return Err(firewall_error("proxy-only mode requires proxy ports"));
        }
        let rule_prefix = format!(
            "AgentSandbox-{}",
            hex_digest(&Sha256::digest(
                format!(
                    "{}|{:?}|{:?}",
                    account_sid, network.mode, network.proxy_ports
                )
                .as_bytes(),
            ))[..16]
                .to_owned()
        );
        let mut rules = Vec::new();
        let all_ports = Vec::new();
        rules.push(rule(
            &rule_prefix,
            0,
            FirewallDirection::Outbound,
            FirewallAction::Block,
            account_sid,
            "*",
            "*",
            all_ports.clone(),
        ));
        rules.push(rule(
            &rule_prefix,
            1,
            FirewallDirection::Inbound,
            FirewallAction::Block,
            account_sid,
            "*",
            "*",
            all_ports,
        ));
        let loopback_ports = network.proxy_ports.clone();
        rules.push(rule(
            &rule_prefix,
            2,
            FirewallDirection::Outbound,
            FirewallAction::Allow,
            account_sid,
            "127.0.0.1,::1",
            "127.0.0.1,::1",
            loopback_ports.clone(),
        ));
        if network.allow_local_binding {
            rules.push(rule(
                &rule_prefix,
                3,
                FirewallDirection::Inbound,
                FirewallAction::Allow,
                account_sid,
                "127.0.0.1,::1",
                "127.0.0.1,::1",
                loopback_ports,
            ));
        }
        if matches!(network.mode, NetworkMode::Offline) {
            // Offline mode has no legitimate remote exception. The explicit
            // block rules remain in the plan so verification can detect a
            // globally permissive profile or a conflicting policy.
        }
        Ok(Self {
            rule_prefix,
            account_sid: account_sid.to_owned(),
            mode: network.mode.clone(),
            allow_local_binding: network.allow_local_binding,
            rules,
        })
    }

    pub fn verify_shape(&self) -> Result<(), SandboxError> {
        validate_sid(&self.account_sid)?;
        if self.rules.len() < 3 {
            return Err(firewall_error(
                "firewall plan is missing mandatory block/loopback rules",
            ));
        }
        for rule in &self.rules {
            if rule.account_sid != self.account_sid || !rule.name.starts_with(&self.rule_prefix) {
                return Err(firewall_error(
                    "firewall rule is not bound to this account and plan",
                ));
            }
            if rule.protocol != "ANY" {
                return Err(firewall_error("unexpected protocol in firewall plan"));
            }
        }
        Ok(())
    }
}

/// Privileged firewall implementation boundary. `apply` and `verify` must be
/// treated as one transaction by the broker; a failed verification rejects the
/// session and must trigger `remove` best-effort cleanup.
pub trait FirewallBackend: Send + Sync {
    fn apply(&self, plan: &FirewallPlan) -> Result<(), SandboxError>;
    fn verify(&self, plan: &FirewallPlan) -> Result<(), SandboxError>;
    fn remove(&self, plan: &FirewallPlan) -> Result<(), SandboxError>;

    /// Remove broker-owned rules that do not belong to one of the currently
    /// active rule prefixes. Implementations must leave rules outside their
    /// configured broker group untouched. The default is intentionally a
    /// no-op so test and future backends remain fail-closed until they opt in.
    fn reconcile_stale(
        &self,
        active_rule_prefixes: &BTreeSet<String>,
    ) -> Result<FirewallReconcileReport, SandboxError> {
        Ok(FirewallReconcileReport {
            preserved_rule_prefixes: active_rule_prefixes.iter().cloned().collect(),
            ..FirewallReconcileReport::default()
        })
    }
}

#[derive(Clone, Default)]
pub struct InMemoryFirewall {
    plans: Arc<Mutex<BTreeMap<String, FirewallPlan>>>,
}

impl FirewallBackend for InMemoryFirewall {
    fn apply(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        let mut plans = self
            .plans
            .lock()
            .map_err(|_| firewall_error("firewall plan store poisoned"))?;
        // Account-scoped plans are deliberately shareable by sequential or
        // concurrent sessions. Re-applying the same prefix replaces the
        // broker-owned desired state after verification instead of treating a
        // second session as a provisioning conflict.
        plans.insert(plan.rule_prefix.clone(), plan.clone());
        Ok(())
    }

    fn verify(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        let plans = self
            .plans
            .lock()
            .map_err(|_| firewall_error("firewall plan store poisoned"))?;
        if plans.get(&plan.rule_prefix) == Some(plan) {
            Ok(())
        } else {
            Err(firewall_error(
                "firewall rules do not match the requested plan",
            ))
        }
    }

    fn remove(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        self.plans
            .lock()
            .map_err(|_| firewall_error("firewall plan store poisoned"))?
            .remove(&plan.rule_prefix);
        Ok(())
    }

    fn reconcile_stale(
        &self,
        active_rule_prefixes: &BTreeSet<String>,
    ) -> Result<FirewallReconcileReport, SandboxError> {
        let mut plans = self
            .plans
            .lock()
            .map_err(|_| firewall_error("firewall plan store poisoned"))?;
        let stale = plans
            .keys()
            .filter(|prefix| !active_rule_prefixes.contains(*prefix))
            .cloned()
            .collect::<Vec<_>>();
        for prefix in &stale {
            plans.remove(prefix);
        }
        Ok(FirewallReconcileReport {
            removed_rule_names: stale,
            preserved_rule_prefixes: active_rule_prefixes.iter().cloned().collect(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn rule(
    prefix: &str,
    index: usize,
    direction: FirewallDirection,
    action: FirewallAction,
    account_sid: &str,
    local_addresses: &str,
    remote_addresses: &str,
    local_ports: Vec<u16>,
) -> FirewallRuleSpec {
    FirewallRuleSpec {
        name: format!("{prefix}-{index}"),
        direction,
        action,
        account_sid: account_sid.to_owned(),
        local_addresses: local_addresses.to_owned(),
        remote_addresses: remote_addresses.to_owned(),
        local_ports,
        protocol: "ANY".to_owned(),
    }
}

fn validate_sid(value: &str) -> Result<(), SandboxError> {
    if value.is_empty() || !value.starts_with("S-") || value.contains('\0') {
        return Err(firewall_error(
            "firewall account identity must be a broker SID",
        ));
    }
    Ok(())
}

fn firewall_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Firewall, "FirewallPlan", message)
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EnvironmentPolicy, NetworkPolicy, ProcessPolicy};

    fn policy(mode: NetworkMode, allow_local_binding: bool) -> Policy {
        Policy {
            workspace: r"C:\Repo".into(),
            read_roots: vec![r"C:\Repo".into()],
            write_roots: vec![r"C:\Repo".into()],
            deny_read: vec![],
            deny_write: vec![],
            network: NetworkPolicy {
                mode,
                proxy_ports: vec![18080],
                allow_local_binding,
            },
            process: ProcessPolicy {
                tty: false,
                preserve_descendants: false,
                max_processes: 4,
                max_output_bytes: 64 * 1024 * 1024,
                timeout_ms: 30 * 60 * 1000,
            },
            environment: EnvironmentPolicy { allow: vec![] },
        }
    }

    #[test]
    fn creates_account_scoped_proxy_plan() {
        let plan = FirewallPlan::from_policy(&policy(NetworkMode::ProxyOnly, false), "S-1-5-21-1")
            .expect("plan");
        plan.verify_shape().expect("shape");
        assert_eq!(plan.rules.len(), 3);
        assert!(
            plan.rules
                .iter()
                .all(|rule| rule.account_sid == "S-1-5-21-1")
        );
        assert!(
            plan.rules
                .iter()
                .all(|rule| rule.name.starts_with(&plan.rule_prefix))
        );
    }

    #[test]
    fn local_binding_adds_explicit_inbound_loopback_rule() {
        let plan = FirewallPlan::from_policy(&policy(NetworkMode::Offline, true), "S-1-5-21-1")
            .expect("plan");
        assert_eq!(plan.rules.len(), 4);
        assert_eq!(
            plan.rules.last().unwrap().direction,
            FirewallDirection::Inbound
        );
    }

    #[test]
    fn apply_requires_verification_and_remove_is_idempotence_checked() {
        let firewall = InMemoryFirewall::default();
        let plan = FirewallPlan::from_policy(&policy(NetworkMode::Offline, false), "S-1-5-21-1")
            .expect("plan");
        firewall.apply(&plan).expect("apply");
        firewall.verify(&plan).expect("verify");
        firewall.remove(&plan).expect("remove");
        assert!(firewall.verify(&plan).is_err());
        firewall.remove(&plan).expect("idempotent remove");
    }

    #[test]
    fn account_scoped_plan_can_be_shared_and_reconciled() {
        let firewall = InMemoryFirewall::default();
        let plan = FirewallPlan::from_policy(&policy(NetworkMode::Offline, false), "S-1-5-21-1")
            .expect("plan");
        firewall.apply(&plan).expect("first apply");
        firewall.apply(&plan).expect("shared apply");
        let active = BTreeSet::from([plan.rule_prefix.clone()]);
        let report = firewall.reconcile_stale(&active).expect("reconcile");
        assert!(report.removed_rule_names.is_empty());
        firewall
            .reconcile_stale(&BTreeSet::new())
            .expect("stale reconcile");
        assert!(firewall.verify(&plan).is_err());
    }
}
