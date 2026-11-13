//! Persistent, SID-scoped ALE filters. No environment variable is authority.
use super::{NetFwBackend, wide};
use crate::error::{ErrorStage, SandboxError};
use crate::firewall::{
    FirewallBackend, FirewallPlan, FirewallReconcileReport, NetworkFamily, NetworkFilter,
    NetworkOperation,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::GetSecurityDescriptorLength;
use windows_sys::core::GUID;

const NOT_FOUND: u32 = 0x80320003;
const PROVIDER_NOT_FOUND: u32 = 0x80320005;
const SUBLAYER_NOT_FOUND: u32 = 0x80320007;
const ALREADY_EXISTS: u32 = 0x80320009;
// BFE normalizes duplicate/reserved weights. Allocate from the highest band,
// then durably bind the realized weight to this plan before committing. An
// exhausted band fails provisioning; subsequent priority drift is rejected.
const MIN_SUBLAYER_WEIGHT: u16 = 0xe000;
fn sublayer_metadata(plan: &FirewallPlan, weight: u16) -> Vec<u8> {
    let mut bytes = weight.to_le_bytes().to_vec();
    bytes.extend_from_slice(b"WindowsAgentSandbox/WFP/sublayer/v2\0");
    bytes.extend_from_slice(plan.rule_prefix.as_bytes());
    bytes
}
#[derive(Debug)]
struct Engine(HANDLE);
impl Engine {
    fn open() -> Result<Self, SandboxError> {
        let mut handle = null_mut();
        // Non-dynamic: closing/crashing the broker must not remove deny filters
        // before its jobs are quiescent. Startup owns explicit stale cleanup.
        check(
            unsafe { FwpmEngineOpen0(null(), 10, null(), null(), &mut handle) },
            "FwpmEngineOpen0",
        )?;
        Ok(Self(handle))
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
struct Bfe<T>(*mut T);
impl<T> Drop for Bfe<T> {
    fn drop(&mut self) {
        unsafe {
            FwpmFreeMemory0((&mut self.0 as *mut *mut T).cast());
        }
    }
}
struct Sd(*mut std::ffi::c_void);
impl Drop for Sd {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn user_sd(sid: &str) -> Result<Sd, SandboxError> {
    crate::firewall::validate_sid(sid)?;
    let mut sd = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(&format!("D:(A;;CC;;;{sid})")).as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(super::win32_error(
            ErrorStage::Firewall,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW(WFP user)",
        ));
    }
    Ok(Sd(sd))
}
fn key(label: &str) -> GUID {
    let hash = Sha256::digest(label.as_bytes());
    GUID::from_u128(u128::from_be_bytes(hash[..16].try_into().unwrap()))
}
fn guid_id(g: GUID) -> u128 {
    (u128::from(g.data1) << 96)
        | (u128::from(g.data2) << 80)
        | (u128::from(g.data3) << 64)
        | u128::from(u64::from_be_bytes(g.data4))
}
fn guid_eq(a: GUID, b: GUID) -> bool {
    guid_id(a) == guid_id(b)
}
fn layer(filter: &NetworkFilter) -> GUID {
    match (filter.operation, filter.family) {
        (NetworkOperation::Connect, NetworkFamily::V4) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (NetworkOperation::Connect, NetworkFamily::V6) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        (NetworkOperation::Receive, NetworkFamily::V4) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (NetworkOperation::Receive, NetworkFamily::V6) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        (NetworkOperation::Listen, NetworkFamily::V4) => FWPM_LAYER_ALE_AUTH_LISTEN_V4,
        (NetworkOperation::Listen, NetworkFamily::V6) => FWPM_LAYER_ALE_AUTH_LISTEN_V6,
    }
}
fn condition(field: GUID, value: FWP_CONDITION_VALUE0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}
fn native_filter<T>(
    mut provider: GUID,
    plan: &FirewallPlan,
    intent: &NetworkFilter,
    fun: impl FnOnce(&FWPM_FILTER0) -> Result<T, SandboxError>,
) -> Result<T, SandboxError> {
    let sd = user_sd(&plan.account_sid)?;
    let mut blob = FWP_BYTE_BLOB {
        size: unsafe { GetSecurityDescriptorLength(sd.0) },
        data: sd.0.cast(),
    };
    let mut address6 = FWP_BYTE_ARRAY16 {
        byteArray16: [0; 16],
    };
    address6.byteArray16[15] = 1;
    let address = match intent.family {
        NetworkFamily::V4 => FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint32: 0x7f000001 },
        },
        NetworkFamily::V6 => FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_ARRAY16_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                byteArray16: &mut address6,
            },
        },
    };
    let mut conditions = vec![condition(
        FWPM_CONDITION_ALE_USER_ID,
        FWP_CONDITION_VALUE0 {
            r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut blob },
        },
    )];
    if let Some(port) = intent.permit_port {
        if intent.operation != NetworkOperation::Listen {
            conditions.push(condition(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 6 },
                },
            ));
        }
        let outbound = intent.operation == NetworkOperation::Connect;
        conditions.push(condition(
            if outbound {
                FWPM_CONDITION_IP_REMOTE_ADDRESS
            } else {
                FWPM_CONDITION_IP_LOCAL_ADDRESS
            },
            address,
        ));
        conditions.push(condition(
            if outbound {
                FWPM_CONDITION_IP_REMOTE_PORT
            } else {
                FWPM_CONDITION_IP_LOCAL_PORT
            },
            FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
            },
        ));
        if intent.operation == NetworkOperation::Receive {
            conditions.push(condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, address));
        }
    }
    let mut weight = if intent.permit_port.is_some() {
        100u64
    } else {
        1
    };
    let mut name = wide(&format!("{}-{}", plan.rule_prefix, intent.suffix()));
    let filter = FWPM_FILTER0 {
        filterKey: key(&format!(
            "{:032x}/{}/{}",
            guid_id(provider),
            plan.rule_prefix,
            intent.suffix()
        )),
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        },
        flags: FWPM_FILTER_FLAG_PERSISTENT,
        providerKey: &mut provider,
        layerKey: layer(intent),
        subLayerKey: key(&format!("{:032x}/{}", guid_id(provider), plan.rule_prefix)),
        weight: FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: if intent.permit_port.is_some() {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            ..Default::default()
        },
        ..Default::default()
    };
    fun(&filter)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpLayerFacts {
    pub operation: NetworkOperation,
    pub family: NetworkFamily,
    pub condition_fields: usize,
}
pub struct WfpBackend {
    legacy: NetFwBackend,
    provider: GUID,
    group: String,
    active: Mutex<BTreeMap<String, FirewallPlan>>,
}
impl WfpBackend {
    pub fn new(group: impl Into<String>) -> Result<Self, SandboxError> {
        let group = group.into();
        if group.len() > 128 {
            return Err(error("invalid WFP namespace"));
        }
        Ok(Self {
            legacy: NetFwBackend::new(group.clone())?,
            provider: key(&format!("WindowsAgentSandbox/WFP/v1/{group}")),
            group,
            active: Mutex::new(BTreeMap::new()),
        })
    }
    /// Read-only engine/layer schema check. No providers, sublayers or filters added.
    pub fn inspect_layers(&self) -> Result<Vec<WfpLayerFacts>, SandboxError> {
        let engine = Engine::open()?;
        let mut facts = Vec::new();
        for family in [NetworkFamily::V4, NetworkFamily::V6] {
            for operation in [
                NetworkOperation::Connect,
                NetworkOperation::Receive,
                NetworkOperation::Listen,
            ] {
                let intent = NetworkFilter {
                    operation,
                    family,
                    permit_port: Some(18080),
                };
                let mut raw = null_mut();
                check(
                    unsafe { FwpmLayerGetByKey0(engine.0, &layer(&intent), &mut raw) },
                    "FwpmLayerGetByKey0",
                )?;
                let info = Bfe(raw);
                let info = unsafe { &*info.0 };
                let dummy = FirewallPlan {
                    schema_version: 2,
                    loopback_ports: vec![18080],
                    rule_prefix: "schema-check".into(),
                    account_sid: "S-1-5-21-111-222-333-1001".into(),
                    mode: crate::policy::NetworkMode::ProxyOnly,
                    allow_local_binding: true,
                    rules: vec![],
                };
                native_filter(self.provider, &dummy, &intent, |filter| {
                    let needed = unsafe {
                        std::slice::from_raw_parts(
                            filter.filterCondition,
                            filter.numFilterConditions as usize,
                        )
                    };
                    let fields =
                        unsafe { std::slice::from_raw_parts(info.field, info.numFields as usize) };
                    if needed.iter().any(|condition| {
                        !fields.iter().any(|field| {
                            !field.fieldKey.is_null()
                                && unsafe { guid_eq(*field.fieldKey, condition.fieldKey) }
                        })
                    }) {
                        return Err(error("WFP layer lacks a required condition"));
                    }
                    Ok(())
                })?;
                facts.push(WfpLayerFacts {
                    operation,
                    family,
                    condition_fields: info.numFields as usize,
                });
            }
        }
        Ok(facts)
    }
    pub fn verify_host_profiles(&self) -> Result<(), SandboxError> {
        self.legacy.verify_host_profiles()?;
        self.inspect_layers().map(|_| ())
    }
}

fn check(status: u32, api: &'static str) -> Result<(), SandboxError> {
    if status == 0 {
        Ok(())
    } else {
        Err(SandboxError::new(
            ErrorStage::Firewall,
            api,
            "Windows Filtering Platform operation failed",
        )
        .with_win32_error(status))
    }
}
fn error(message: &str) -> SandboxError {
    SandboxError::new(ErrorStage::Firewall, "WfpBackend", message)
}

fn transaction<T>(
    engine: &Engine,
    work: impl FnOnce() -> Result<T, SandboxError>,
) -> Result<T, SandboxError> {
    check(
        unsafe { FwpmTransactionBegin0(engine.0, 0) },
        "FwpmTransactionBegin0",
    )?;
    match work() {
        Ok(value) => {
            if let Err(error) = check(
                unsafe { FwpmTransactionCommit0(engine.0) },
                "FwpmTransactionCommit0",
            ) {
                unsafe {
                    FwpmTransactionAbort0(engine.0);
                }
                return Err(error);
            }
            Ok(value)
        }
        Err(error) => {
            unsafe {
                FwpmTransactionAbort0(engine.0);
            }
            Err(error)
        }
    }
}
unsafe fn text(pointer: *const u16) -> Result<String, SandboxError> {
    if pointer.is_null() {
        return Ok(String::new());
    }
    let mut length = 0;
    while length < 1024 && unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    if length == 1024 {
        return Err(error("invalid WFP object name"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(pointer, length) })
        .map_err(|_| error("invalid WFP object name"))
}
fn same_condition(a: &FWPM_FILTER_CONDITION0, b: &FWPM_FILTER_CONDITION0) -> bool {
    if !guid_eq(a.fieldKey, b.fieldKey)
        || a.matchType != b.matchType
        || a.conditionValue.r#type != b.conditionValue.r#type
    {
        return false;
    }
    unsafe {
        match a.conditionValue.r#type {
            FWP_UINT8 => a.conditionValue.Anonymous.uint8 == b.conditionValue.Anonymous.uint8,
            FWP_UINT16 => a.conditionValue.Anonymous.uint16 == b.conditionValue.Anonymous.uint16,
            FWP_UINT32 => a.conditionValue.Anonymous.uint32 == b.conditionValue.Anonymous.uint32,
            FWP_BYTE_ARRAY16_TYPE => {
                !a.conditionValue.Anonymous.byteArray16.is_null()
                    && !b.conditionValue.Anonymous.byteArray16.is_null()
                    && (*a.conditionValue.Anonymous.byteArray16).byteArray16
                        == (*b.conditionValue.Anonymous.byteArray16).byteArray16
            }
            FWP_SECURITY_DESCRIPTOR_TYPE => {
                let ap = a.conditionValue.Anonymous.sd;
                let bp = b.conditionValue.Anonymous.sd;
                if ap.is_null() || bp.is_null() {
                    return false;
                }
                let a = &*ap;
                let b = &*bp;
                a.size == b.size
                    && !a.data.is_null()
                    && !b.data.is_null()
                    && std::slice::from_raw_parts(a.data, a.size as usize)
                        == std::slice::from_raw_parts(b.data, b.size as usize)
            }
            _ => false,
        }
    }
}
fn verify_filter(engine: &Engine, expected: &FWPM_FILTER0) -> Result<(), SandboxError> {
    let mut raw = null_mut();
    check(
        unsafe { FwpmFilterGetByKey0(engine.0, &expected.filterKey, &mut raw) },
        "FwpmFilterGetByKey0",
    )?;
    let actual = Bfe(raw);
    let a = unsafe { &*actual.0 };
    if a.providerKey.is_null()
        || !guid_eq(unsafe { *a.providerKey }, unsafe { *expected.providerKey })
        || !guid_eq(a.layerKey, expected.layerKey)
        || !guid_eq(a.subLayerKey, expected.subLayerKey)
        || a.action.r#type != expected.action.r#type
        // BFE adds INDEXED for eligible filters. All behavioral flags,
        // including CLEAR_ACTION_RIGHT (hard permit), must match exactly.
        || a.flags & !FWPM_FILTER_FLAG_INDEXED != expected.flags & !FWPM_FILTER_FLAG_INDEXED
        || unsafe { text(a.displayData.name) }? != unsafe { text(expected.displayData.name) }?
        || a.weight.r#type != FWP_UINT64
        || unsafe {
            a.weight.Anonymous.uint64.is_null()
                || *a.weight.Anonymous.uint64 != *expected.weight.Anonymous.uint64
        }
        || a.numFilterConditions != expected.numFilterConditions
    {
        return Err(error(&format!(
            "WFP filter shape drifted: flags={:#x}/{:#x} weight_type={} conditions={}/{} name_matches={}",
            a.flags,
            expected.flags,
            a.weight.r#type,
            a.numFilterConditions,
            expected.numFilterConditions,
            unsafe { text(a.displayData.name) }? == unsafe { text(expected.displayData.name) }?
        )));
    }
    let ac =
        unsafe { std::slice::from_raw_parts(a.filterCondition, a.numFilterConditions as usize) };
    let ec = unsafe {
        std::slice::from_raw_parts(
            expected.filterCondition,
            expected.numFilterConditions as usize,
        )
    };
    if ec
        .iter()
        .any(|entry| !ac.iter().any(|actual| same_condition(entry, actual)))
    {
        return Err(error("WFP filter conditions drifted"));
    }
    Ok(())
}
impl WfpBackend {
    /// Checks the sublayer and every filter `plan` relies on, each by key:
    /// a deleted or altered filter or sublayer fails. Unlike
    /// [`FirewallBackend::verify`] it does not enumerate the machine's
    /// filters (about 115 ms here; BFE has no all-layer query by provider),
    /// so it cannot see extra filters under this provider, which only an
    /// administrator could add. Session creation and the periodic health
    /// check run the full verification, so each spawn can use this one.
    pub fn verify_filters(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        let engine = Engine::open()?;
        self.verify_sublayer(&engine, plan)?;
        for intent in plan.filters()? {
            native_filter(self.provider, plan, &intent, |filter| {
                verify_filter(&engine, filter)
            })?;
        }
        Ok(())
    }

    /// Explicit administrative cleanup, only for a namespace with no filters,
    /// sublayers or active policies. Never remove foreign/provider children.
    pub fn cleanup_empty_namespace(&self) -> Result<(), SandboxError> {
        if !self
            .active
            .lock()
            .map_err(|_| error("WFP policy lock poisoned"))?
            .is_empty()
        {
            return Err(error("network policies are still active"));
        }
        let engine = Engine::open()?;
        let inventory = self.inventory(&engine)?;
        if !inventory.filters.is_empty() || !inventory.sublayers.is_empty() {
            return Err(error("WFP namespace is not empty"));
        }
        let status = unsafe { FwpmProviderDeleteByKey0(engine.0, &self.provider) };
        if status != PROVIDER_NOT_FOUND {
            check(status, "FwpmProviderDeleteByKey0")?;
        }
        Ok(())
    }

    fn ensure_provider(&self, engine: &Engine) -> Result<(), SandboxError> {
        let mut name = wide(&format!("WindowsAgentSandbox-WFP:{}", self.group));
        let provider = FWPM_PROVIDER0 {
            providerKey: self.provider,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        let status = unsafe { FwpmProviderAdd0(engine.0, &provider, null_mut()) };
        if status != ALREADY_EXISTS {
            check(status, "FwpmProviderAdd0")?;
        }
        let mut raw = null_mut();
        check(
            unsafe { FwpmProviderGetByKey0(engine.0, &self.provider, &mut raw) },
            "FwpmProviderGetByKey0",
        )?;
        let saved = Bfe(raw);
        let saved = unsafe { &*saved.0 };
        if saved.flags & FWPM_PROVIDER_FLAG_PERSISTENT == 0
            || unsafe { text(saved.displayData.name) }?
                != format!("WindowsAgentSandbox-WFP:{}", self.group)
        {
            return Err(error("unowned WFP provider collision"));
        }
        Ok(())
    }
    fn sublayer(&self, plan: &FirewallPlan) -> GUID {
        key(&format!(
            "{:032x}/{}",
            guid_id(self.provider),
            plan.rule_prefix
        ))
    }
    fn ensure_sublayer(&self, engine: &Engine, plan: &FirewallPlan) -> Result<(), SandboxError> {
        let mut provider = self.provider;
        let mut name = wide(&plan.rule_prefix);
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: self.sublayer(plan),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            weight: u16::MAX,
            ..Default::default()
        };
        let status = unsafe { FwpmSubLayerAdd0(engine.0, &sub, null_mut()) };
        if status == ALREADY_EXISTS {
            return self.verify_sublayer(engine, plan);
        }
        check(status, "FwpmSubLayerAdd0")?;
        let mut raw = null_mut();
        check(
            unsafe { FwpmSubLayerGetByKey0(engine.0, &sub.subLayerKey, &mut raw) },
            "FwpmSubLayerGetByKey0(allocate)",
        )?;
        let provisional = Bfe(raw);
        let allocated_weight = unsafe { (*provisional.0).weight };
        if allocated_weight < MIN_SUBLAYER_WEIGHT {
            return Err(error("WFP high-priority sublayer band is exhausted"));
        }
        // This is our just-created empty object, inside the same write
        // transaction. Re-add at the allocated slot with its durable binding;
        // any failure aborts both operations and exposes no provisional state.
        check(
            unsafe { FwpmSubLayerDeleteByKey0(engine.0, &sub.subLayerKey) },
            "FwpmSubLayerDeleteByKey0(allocate)",
        )?;
        let mut metadata = sublayer_metadata(plan, allocated_weight);
        let bound = FWPM_SUBLAYER0 {
            weight: allocated_weight,
            providerData: FWP_BYTE_BLOB {
                size: metadata.len() as u32,
                data: metadata.as_mut_ptr(),
            },
            ..sub
        };
        check(
            unsafe { FwpmSubLayerAdd0(engine.0, &bound, null_mut()) },
            "FwpmSubLayerAdd0(bound)",
        )?;
        self.verify_sublayer(engine, plan)
    }
    fn verify_sublayer(&self, engine: &Engine, plan: &FirewallPlan) -> Result<(), SandboxError> {
        let mut raw = null_mut();
        check(
            unsafe { FwpmSubLayerGetByKey0(engine.0, &self.sublayer(plan), &mut raw) },
            "FwpmSubLayerGetByKey0",
        )?;
        let info = Bfe(raw);
        let info = unsafe { &*info.0 };
        let metadata = if info.providerData.data.is_null() || info.providerData.size < 2 {
            return Err(error("WFP sublayer lacks its durable priority binding"));
        } else {
            unsafe {
                std::slice::from_raw_parts(info.providerData.data, info.providerData.size as usize)
            }
        };
        let recorded_weight = u16::from_le_bytes(metadata[..2].try_into().unwrap());
        if info.providerKey.is_null()
            || !guid_eq(unsafe { *info.providerKey }, self.provider)
            || recorded_weight < MIN_SUBLAYER_WEIGHT
            || info.weight != recorded_weight
            || metadata != sublayer_metadata(plan, recorded_weight)
            || info.flags != FWPM_SUBLAYER_FLAG_PERSISTENT
            || unsafe { text(info.displayData.name) }? != plan.rule_prefix
        {
            return Err(error(&format!(
                "WFP sublayer ownership/priority drifted: owner={} weight={}/{} flags={:#x} name_matches={}",
                !info.providerKey.is_null() && guid_eq(unsafe { *info.providerKey }, self.provider),
                info.weight,
                recorded_weight,
                info.flags,
                unsafe { text(info.displayData.name) }? == plan.rule_prefix
            )));
        }
        Ok(())
    }
    fn delete_prefix(&self, engine: &Engine, prefix: &str) -> Result<Vec<String>, SandboxError> {
        let inventory = self.inventory(engine)?;
        let mut removed = Vec::new();
        for (name, filter, _) in inventory
            .filters
            .into_iter()
            .filter(|(name, _, _)| name.starts_with(&format!("{prefix}-")))
        {
            let status = unsafe { FwpmFilterDeleteByKey0(engine.0, &filter) };
            if status != NOT_FOUND {
                check(status, "FwpmFilterDeleteByKey0")?;
            }
            removed.push(name);
        }
        for (name, sub) in inventory
            .sublayers
            .into_iter()
            .filter(|(name, _)| name == prefix)
        {
            let status = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &sub) };
            if status != SUBLAYER_NOT_FOUND {
                check(status, "FwpmSubLayerDeleteByKey0")?;
            }
            removed.push(name);
        }
        Ok(removed)
    }
    fn inventory(&self, engine: &Engine) -> Result<Inventory, SandboxError> {
        let mut raw = null_mut();
        let status = unsafe { FwpmProviderGetByKey0(engine.0, &self.provider, &mut raw) };
        if status == PROVIDER_NOT_FOUND {
            return Ok(Inventory::default());
        }
        check(status, "FwpmProviderGetByKey0")?;
        let provider_info = Bfe(raw);
        if unsafe { text((*provider_info.0).displayData.name) }?
            != format!("WindowsAgentSandbox-WFP:{}", self.group)
        {
            return Err(error("foreign WFP provider namespace"));
        }
        struct EnumHandle<'a>(&'a Engine, HANDLE, bool);
        impl Drop for EnumHandle<'_> {
            fn drop(&mut self) {
                unsafe {
                    if self.2 {
                        FwpmFilterDestroyEnumHandle0(self.0.0, self.1);
                    } else {
                        FwpmSubLayerDestroyEnumHandle0(self.0.0, self.1);
                    }
                }
            }
        }
        let mut provider = self.provider;
        let mut result = Inventory::default();
        let mut enum_raw = null_mut();
        // A template with a zero layerKey is not an all-layer query: BFE
        // returns FWP_E_LAYER_NOT_FOUND. A null template enumerates all layers;
        // select the exact provider before interpreting names or deleting.
        check(
            unsafe { FwpmFilterCreateEnumHandle0(engine.0, null(), &mut enum_raw) },
            "FwpmFilterCreateEnumHandle0",
        )?;
        let filters = EnumHandle(engine, enum_raw, true);
        loop {
            let mut entries = null_mut();
            let mut count = 0;
            check(
                unsafe { FwpmFilterEnum0(engine.0, filters.1, 128, &mut entries, &mut count) },
                "FwpmFilterEnum0",
            )?;
            let values = Bfe(entries);
            if count == 0 {
                break;
            }
            for pointer in unsafe { std::slice::from_raw_parts(values.0, count as usize) } {
                let value = unsafe { &**pointer };
                if value.providerKey.is_null()
                    || !guid_eq(unsafe { *value.providerKey }, self.provider)
                {
                    continue;
                }
                let name = unsafe { text(value.displayData.name) }?;
                if !name.starts_with("AgentSandbox-wfp-") {
                    return Err(error("unrecognized owned WFP filter"));
                }
                result
                    .filters
                    .push((name, value.filterKey, value.subLayerKey));
            }
        }
        drop(filters);
        let template = FWPM_SUBLAYER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
        };
        let mut enum_raw = null_mut();
        check(
            unsafe { FwpmSubLayerCreateEnumHandle0(engine.0, &template, &mut enum_raw) },
            "FwpmSubLayerCreateEnumHandle0",
        )?;
        let sublayers = EnumHandle(engine, enum_raw, false);
        loop {
            let mut entries = null_mut();
            let mut count = 0;
            check(
                unsafe { FwpmSubLayerEnum0(engine.0, sublayers.1, 128, &mut entries, &mut count) },
                "FwpmSubLayerEnum0",
            )?;
            let values = Bfe(entries);
            if count == 0 {
                break;
            }
            for pointer in unsafe { std::slice::from_raw_parts(values.0, count as usize) } {
                let value = unsafe { &**pointer };
                let name = unsafe { text(value.displayData.name) }?;
                if value.providerKey.is_null()
                    || !guid_eq(unsafe { *value.providerKey }, self.provider)
                    || !name.starts_with("AgentSandbox-wfp-")
                {
                    return Err(error("unrecognized owned WFP sublayer"));
                }
                result.sublayers.push((name, value.subLayerKey));
            }
        }
        Ok(result)
    }
}
#[derive(Default)]
struct Inventory {
    filters: Vec<(String, GUID, GUID)>,
    sublayers: Vec<(String, GUID)>,
}
impl FirewallBackend for WfpBackend {
    fn apply(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        let mut active = self
            .active
            .lock()
            .map_err(|_| error("WFP policy lock poisoned"))?;
        if let Some(existing) = active.get(&plan.rule_prefix) {
            if existing != plan {
                return Err(error("WFP policy prefix collision"));
            }
            return self.verify(plan);
        }
        if active
            .values()
            .any(|other| other.account_sid == plan.account_sid && other != plan)
        {
            return Err(error("one account cannot run conflicting network policies"));
        }
        let engine = Engine::open()?;
        transaction(&engine, || {
            self.ensure_provider(&engine)?;
            self.ensure_sublayer(&engine, plan)?;
            for intent in plan.filters()? {
                native_filter(self.provider, plan, &intent, |filter| {
                    let mut id = 0;
                    let status = unsafe { FwpmFilterAdd0(engine.0, filter, null_mut(), &mut id) };
                    if status != ALREADY_EXISTS {
                        check(status, "FwpmFilterAdd0")?;
                    }
                    verify_filter(&engine, filter)
                })?;
            }
            Ok(())
        })?;
        self.verify(plan)?;
        active.insert(plan.rule_prefix.clone(), plan.clone());
        Ok(())
    }
    fn verify(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        plan.verify_shape()?;
        let engine = Engine::open()?;
        self.verify_sublayer(&engine, plan)?;
        let inventory = self.inventory(&engine)?;
        let actual = inventory
            .filters
            .iter()
            .filter(|(name, _, sub)| {
                guid_eq(*sub, self.sublayer(plan))
                    || name.starts_with(&format!("{}-", plan.rule_prefix))
            })
            .map(|(_, key, _)| guid_id(*key))
            .collect::<BTreeSet<_>>();
        let mut expected = BTreeSet::new();
        for intent in plan.filters()? {
            native_filter(self.provider, plan, &intent, |filter| {
                expected.insert(guid_id(filter.filterKey));
                Ok(())
            })?;
        }
        if actual != expected {
            return Err(error("unexpected or missing owned network filters"));
        }
        for intent in plan.filters()? {
            native_filter(self.provider, plan, &intent, |filter| {
                verify_filter(&engine, filter)
            })?;
        }
        Ok(())
    }
    fn remove(&self, plan: &FirewallPlan) -> Result<(), SandboxError> {
        if plan.schema_version != 2 {
            return self.legacy.remove(plan);
        }
        plan.verify_shape()?;
        let mut active = self
            .active
            .lock()
            .map_err(|_| error("WFP policy lock poisoned"))?;
        let engine = Engine::open()?;
        transaction(&engine, || self.delete_prefix(&engine, &plan.rule_prefix))?;
        active.remove(&plan.rule_prefix);
        Ok(())
    }
    fn reconcile_stale(
        &self,
        active_prefixes: &BTreeSet<String>,
    ) -> Result<FirewallReconcileReport, SandboxError> {
        // Coordinator quiesces recorded jobs before invoking this operation.
        let mut active = self
            .active
            .lock()
            .map_err(|_| error("WFP policy lock poisoned"))?;
        let engine = Engine::open()?;
        let inventory = self.inventory(&engine)?;
        let mut stale = inventory
            .sublayers
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| !active_prefixes.contains(name))
            .collect::<BTreeSet<_>>();
        // A crash can leave a provider-owned filter after its persistent
        // sublayer was deleted. Derive the exact broker prefix from the
        // bounded filter name so that orphan filters are reconciled too.
        for (name, _, _) in inventory.filters {
            if let Some(prefix) = filter_prefix(&name) {
                if !active_prefixes.contains(&prefix) {
                    stale.insert(prefix);
                }
            }
        }
        let mut removed = Vec::new();
        transaction(&engine, || {
            for prefix in stale {
                removed.extend(self.delete_prefix(&engine, &prefix)?);
            }
            Ok(())
        })?;
        removed.extend(
            self.legacy
                .reconcile_stale(active_prefixes)?
                .removed_rule_names,
        );
        active.retain(|prefix, _| active_prefixes.contains(prefix));
        Ok(FirewallReconcileReport {
            removed_rule_names: removed,
            preserved_rule_prefixes: active_prefixes.iter().cloned().collect(),
        })
    }
}

fn filter_prefix(name: &str) -> Option<String> {
    const PREFIX: &str = "AgentSandbox-wfp-";
    let suffix = name.strip_prefix(PREFIX)?;
    let digest = suffix.get(..16)?;
    if !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        || suffix.as_bytes().get(16) != Some(&b'-')
    {
        return None;
    }
    Some(format!("{PREFIX}{digest}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EnvironmentPolicy, NetworkMode, NetworkPolicy, Policy, ProcessPolicy};
    fn plan(binding: bool) -> FirewallPlan {
        FirewallPlan::from_policy(
            &Policy {
                workspace: r"C:\Owned".into(),
                read_roots: vec![r"C:\Owned".into()],
                write_roots: vec![],
                deny_read: vec![],
                deny_write: vec![],
                read_only: false,
                network: NetworkPolicy {
                    mode: NetworkMode::ProxyOnly,
                    proxy_ports: vec![18080],
                    allow_local_binding: binding,
                },
                process: ProcessPolicy {
                    tty: false,
                    preserve_descendants: false,
                    max_processes: 4,
                    max_output_bytes: 1024,
                    timeout_ms: 1000,
                },
                environment: EnvironmentPolicy { allow: vec![] },
            },
            "S-1-5-21-111-222-333-1001",
        )
        .unwrap()
    }
    #[test]
    fn native_permits_scope_client_remote_port_and_server_local_port() {
        let plan = plan(true);
        let backend = WfpBackend::new("native-shape-test").unwrap();
        for intent in plan.filters().unwrap() {
            native_filter(backend.provider, &plan, &intent, |filter| {
                assert!(guid_eq(filter.layerKey, layer(&intent)));
                assert_eq!(filter.flags, FWPM_FILTER_FLAG_PERSISTENT);
                let conditions = unsafe {
                    std::slice::from_raw_parts(
                        filter.filterCondition,
                        filter.numFilterConditions as usize,
                    )
                };
                assert!(
                    conditions
                        .iter()
                        .any(|c| guid_eq(c.fieldKey, FWPM_CONDITION_ALE_USER_ID)
                            && c.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE)
                );
                if intent.permit_port.is_some() {
                    assert_eq!(unsafe { *filter.weight.Anonymous.uint64 }, 100);
                    let expected_port = if intent.operation == NetworkOperation::Connect {
                        FWPM_CONDITION_IP_REMOTE_PORT
                    } else {
                        FWPM_CONDITION_IP_LOCAL_PORT
                    };
                    let wrong_port = if intent.operation == NetworkOperation::Connect {
                        FWPM_CONDITION_IP_LOCAL_PORT
                    } else {
                        FWPM_CONDITION_IP_REMOTE_PORT
                    };
                    assert!(conditions.iter().any(|c| guid_eq(c.fieldKey, expected_port)
                        && unsafe { c.conditionValue.Anonymous.uint16 } == 18080));
                    assert!(!conditions.iter().any(|c| guid_eq(c.fieldKey, wrong_port)));
                    if intent.family == NetworkFamily::V4 {
                        assert!(
                            conditions
                                .iter()
                                .any(|c| c.conditionValue.r#type == FWP_UINT32
                                    && unsafe { c.conditionValue.Anonymous.uint32 } == 0x7f000001)
                        );
                    } else {
                        assert!(conditions.iter().any(|c| c.conditionValue.r#type
                            == FWP_BYTE_ARRAY16_TYPE
                            && unsafe {
                                (*c.conditionValue.Anonymous.byteArray16).byteArray16[15]
                            } == 1));
                    }
                } else {
                    assert_eq!(conditions.len(), 1);
                    assert_eq!(filter.action.r#type, FWP_ACTION_BLOCK);
                }
                Ok(())
            })
            .unwrap();
        }
    }
    #[test]
    fn user_descriptor_has_one_exact_match_filter_ace() {
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, EqualSid, GetAce, GetSecurityDescriptorDacl,
        };
        let descriptor = user_sd("S-1-5-21-111-222-333-1001").unwrap();
        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        assert_eq!(unsafe { (*dacl).AceCount }, 1);
        let mut ace = null_mut();
        assert_ne!(unsafe { GetAce(dacl, 0, &mut ace) }, 0);
        let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        assert_eq!(ace.Mask, 1);
        let expected = super::super::token::parse_broker_sid("S-1-5-21-111-222-333-1001").unwrap();
        assert_ne!(
            unsafe { EqualSid((&ace.SidStart as *const u32) as *mut _, expected.as_ptr()) },
            0
        );
    }
}
