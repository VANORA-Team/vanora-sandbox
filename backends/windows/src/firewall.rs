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
    #[serde(default)]
    pub remote_ports: Vec<u16>,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPlan {
    #[serde(default = "legacy_plan_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub loopback_ports: Vec<u16>,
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

fn legacy_plan_version() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkOperation {
    Connect,
    Receive,
    Listen,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkFamily {
    V4,
    V6,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFilter {
    pub operation: NetworkOperation,
    pub family: NetworkFamily,
    pub permit_port: Option<u16>,
}
impl NetworkFilter {
    pub fn suffix(&self) -> String {
        format!(
            "{:?}-{:?}-{}",
            self.operation,
            self.family,
            self.permit_port
                .map_or_else(|| "block".into(), |port| format!("tcp-{port}"))
        )
        .to_ascii_lowercase()
    }
}

impl FirewallPlan {
    pub fn from_policy(policy: &Policy, account_sid: &str) -> Result<Self, SandboxError> {
        Self::network(
            account_sid,
            policy.network.mode.clone(),
            policy.network.proxy_ports.clone(),
            policy.network.allow_local_binding,
        )
    }
    fn network(
        account_sid: &str,
        mode: NetworkMode,
        mut ports: Vec<u16>,
        binding: bool,
    ) -> Result<Self, SandboxError> {
        validate_sid(account_sid)?;
        ports.sort_unstable();
        ports.dedup();
        if ports.contains(&0) || ports.len() > 256 {
            return Err(firewall_error("invalid or excessive loopback ports"));
        }
        if (mode == NetworkMode::ProxyOnly || binding) && ports.is_empty() {
            return Err(firewall_error(
                "proxy or local binding requires explicit loopback ports",
            ));
        }
        let material = serde_json::to_vec(&(2u32, account_sid, &mode, &ports, binding))
            .map_err(|_| firewall_error("network policy encoding failed"))?;
        Ok(Self {
            schema_version: 2,
            loopback_ports: ports,
            rule_prefix: format!(
                "AgentSandbox-wfp-{}",
                &hex_digest(&Sha256::digest(material))[..16]
            ),
            account_sid: account_sid.into(),
            mode,
            allow_local_binding: binding,
            rules: Vec::new(),
        })
    }
    /// Current plans contain canonical WFP intent, never overlapping Defender
    /// block/allow rules. Legacy rule vectors remain readable only for cleanup.
    pub fn verify_shape(&self) -> Result<(), SandboxError> {
        if self.schema_version != 2 {
            return Err(firewall_error("legacy network plan cannot be activated"));
        }
        if Self::network(
            &self.account_sid,
            self.mode.clone(),
            self.loopback_ports.clone(),
            self.allow_local_binding,
        )? != *self
        {
            return Err(firewall_error("network plan is not canonical"));
        }
        Ok(())
    }
    pub fn filters(&self) -> Result<Vec<NetworkFilter>, SandboxError> {
        self.verify_shape()?;
        let mut filters = Vec::new();
        for family in [NetworkFamily::V4, NetworkFamily::V6] {
            for operation in [
                NetworkOperation::Connect,
                NetworkOperation::Receive,
                NetworkOperation::Listen,
            ] {
                filters.push(NetworkFilter {
                    operation,
                    family,
                    permit_port: None,
                });
                if operation == NetworkOperation::Connect || self.allow_local_binding {
                    for port in &self.loopback_ports {
                        filters.push(NetworkFilter {
                            operation,
                            family,
                            permit_port: Some(*port),
                        });
                    }
                }
            }
        }
        Ok(filters)
    }
    pub fn verify_legacy_cleanup_scope(&self) -> Result<(), SandboxError> {
        validate_sid(&self.account_sid)?;
        if !self.rule_prefix.starts_with("AgentSandbox-")
            || self.rule_prefix.len() > 160
            || !self
                .rule_prefix
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(firewall_error("unowned legacy rule prefix"));
        }
        if self.rules.iter().any(|rule| {
            rule.account_sid != self.account_sid
                || !rule.name.starts_with(&format!("{}-", self.rule_prefix))
        }) {
            return Err(firewall_error("legacy cleanup is not account/prefix bound"));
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

pub(crate) fn validate_sid(value: &str) -> Result<(), SandboxError> {
    let parts = value.split('-').collect::<Vec<_>>();
    if parts.len() < 4
        || parts.len() > 18
        || parts[0] != "S"
        || parts[1] != "1"
        || parts[2..]
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
        || parts[2]
            .parse::<u64>()
            .map_or(true, |v| v > 0x0000_ffff_ffff_ffff)
        || parts[3..].iter().any(|part| part.parse::<u32>().is_err())
    {
        return Err(firewall_error(
            "network account identity is not a canonical SID",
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
            read_only: false,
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
    fn network_intent_has_no_implicit_all_port_or_binding_allowance() {
        for binding in [false, true] {
            let plan =
                FirewallPlan::from_policy(&policy(NetworkMode::ProxyOnly, binding), "S-1-5-21-1")
                    .unwrap();
            for family in [NetworkFamily::V4, NetworkFamily::V6] {
                for operation in [
                    NetworkOperation::Connect,
                    NetworkOperation::Receive,
                    NetworkOperation::Listen,
                ] {
                    let filters = plan
                        .filters()
                        .unwrap()
                        .into_iter()
                        .filter(|filter| filter.family == family && filter.operation == operation)
                        .collect::<Vec<_>>();
                    assert_eq!(
                        filters
                            .iter()
                            .filter(|filter| filter.permit_port.is_none())
                            .count(),
                        1
                    );
                    for port in [1, 53, 445, 18079, 18080, 18081, 65535] {
                        let allowed = filters
                            .iter()
                            .any(|filter| filter.permit_port == Some(port));
                        assert_eq!(
                            allowed,
                            port == 18080 && (operation == NetworkOperation::Connect || binding)
                        );
                    }
                }
            }
        }
        let mut offline = policy(NetworkMode::Offline, false);
        offline.network.proxy_ports.clear();
        assert!(
            FirewallPlan::from_policy(&offline, "S-1-5-21-1")
                .unwrap()
                .filters()
                .unwrap()
                .iter()
                .all(|filter| filter.permit_port.is_none())
        );
    }
    #[test]
    fn plan_hash_covers_binding_and_tampered_intents_are_rejected() {
        let plan = FirewallPlan::from_policy(&policy(NetworkMode::ProxyOnly, false), "S-1-5-21-1")
            .unwrap();
        let binding =
            FirewallPlan::from_policy(&policy(NetworkMode::ProxyOnly, true), "S-1-5-21-1").unwrap();
        assert_ne!(plan.rule_prefix, binding.rule_prefix);
        let mut bad = plan.clone();
        bad.allow_local_binding = true;
        assert!(bad.verify_shape().is_err());
        let mut bad = plan;
        bad.loopback_ports.push(53);
        assert!(bad.verify_shape().is_err());
        assert!(validate_sid("S-1-5-18)(A;;CC;;;WD)").is_err());
    }

    #[test]
    fn creates_account_scoped_proxy_plan() {
        let plan = FirewallPlan::from_policy(&policy(NetworkMode::ProxyOnly, false), "S-1-5-21-1")
            .expect("plan");
        plan.verify_shape().expect("shape");
        assert_eq!(plan.filters().unwrap().len(), 8);
        assert!(plan.rules.is_empty());
        assert_eq!(plan.account_sid, "S-1-5-21-1");
        assert_eq!(plan.loopback_ports, [18080]);
        assert!(plan.rule_prefix.starts_with("AgentSandbox-wfp-"));
    }

    #[test]
    fn local_binding_adds_explicit_inbound_loopback_rule() {
        let plan = FirewallPlan::from_policy(&policy(NetworkMode::Offline, true), "S-1-5-21-1")
            .expect("plan");
        assert_eq!(plan.filters().unwrap().len(), 12);
        assert!(
            plan.filters()
                .unwrap()
                .iter()
                .any(|filter| filter.operation == NetworkOperation::Listen
                    && filter.permit_port == Some(18080))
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
