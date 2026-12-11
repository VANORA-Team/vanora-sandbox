//! Opt-in administrator test. Creates one owned temporary standard account and
//! persistent WFP namespace. All packets remain on loopback/the host itself.
#![cfg(windows)]
#![allow(clippy::result_large_err)]
use serde_json::{Value, json};
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_agent_sandbox::firewall::{FirewallBackend, FirewallPlan};
use windows_agent_sandbox::policy::{
    EnvironmentPolicy, NetworkMode, NetworkPolicy, Policy, ProcessPolicy,
};
use windows_agent_sandbox::windows_backend::{
    JobLimits, JobObject, OwnedHandle, WfpBackend, apply_read_root,
};
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NERR_UserNotFound, NetApiBufferFree, NetUserAdd, NetUserDel, NetUserGetInfo, UF_NORMAL_ACCOUNT,
    UF_SCRIPT, USER_INFO_1, USER_INFO_23, USER_PRIV_USER,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, PSID, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW,
    GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, PROCESS_INFORMATION, ResumeThread,
    STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
unsafe fn string(pointer: *const u16) -> String {
    let mut len = 0;
    while unsafe { *pointer.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, len) })
}
fn sid_string(sid: PSID) -> String {
    let mut output = null_mut();
    assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut output) }, 0);
    let result = unsafe { string(output) };
    unsafe {
        LocalFree(output.cast());
    }
    result
}
fn token(process: windows_sys::Win32::Foundation::HANDLE) -> OwnedHandle {
    let mut raw = null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) },
        0
    );
    unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(network test)").unwrap() }
}
fn process_sid(process: windows_sys::Win32::Foundation::HANDLE) -> String {
    let token = token(process);
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(token.raw(), TokenUser, null_mut(), 0, &mut bytes);
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenUser,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        },
        0
    );
    sid_string(unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}
fn elevated() -> bool {
    let token = token(unsafe { GetCurrentProcess() });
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
struct Account {
    name: String,
    owner: String,
    password: Vec<u16>,
    sid: String,
    created: bool,
}
impl Account {
    fn new(name: String, owner: String) -> Self {
        // Strong random test credential: memory only, never argv/report/log.
        let mut random = [0u8; 32];
        uuid::Uuid::new_v4().simple().encode_lower(&mut random);
        let mut password = wide("Aa9!");
        password.pop();
        password.extend(random.iter().map(|byte| u16::from(*byte)));
        password.push(0);
        random.fill(0);
        Self {
            name,
            owner,
            password,
            sid: String::new(),
            created: false,
        }
    }
    fn create(&mut self) {
        let mut name = wide(&self.name);
        let mut comment = wide(&self.owner);
        let info = USER_INFO_1 {
            usri1_name: name.as_mut_ptr(),
            usri1_password: self.password.as_mut_ptr(),
            usri1_priv: USER_PRIV_USER,
            usri1_comment: comment.as_mut_ptr(),
            usri1_flags: UF_SCRIPT | UF_NORMAL_ACCOUNT,
            ..Default::default()
        };
        let mut field = 0;
        let code =
            unsafe { NetUserAdd(null(), 1, (&info as *const USER_INFO_1).cast(), &mut field) };
        assert_eq!(code, 0, "NetUserAdd code={code} field={field}");
        self.created = true;
        let (sid, owner) = self.identity().expect("query newly created account");
        assert_eq!(owner, self.owner);
        self.sid = sid;
    }
    fn identity(&self) -> Result<(String, String), u32> {
        let mut raw = null_mut();
        let code = unsafe { NetUserGetInfo(null(), wide(&self.name).as_ptr(), 23, &mut raw) };
        if code != 0 {
            return Err(code);
        }
        let info = unsafe { &*raw.cast::<USER_INFO_23>() };
        let result = (sid_string(info.usri23_user_sid), unsafe {
            string(info.usri23_comment)
        });
        unsafe {
            NetApiBufferFree(raw.cast());
        }
        Ok(result)
    }
    fn cleanup(&mut self) -> Result<(), String> {
        if !self.created {
            return Ok(());
        }
        let (sid, owner) = match self.identity() {
            Ok(identity) => identity,
            Err(code) if code == NERR_UserNotFound => {
                self.created = false;
                return Ok(());
            }
            Err(code) => return Err(format!("NetUserGetInfo cleanup: {code}")),
        };
        if owner != self.owner || (!self.sid.is_empty() && sid != self.sid) {
            return Err("account cleanup ownership mismatch".into());
        }
        let code = unsafe { NetUserDel(null(), wide(&self.name).as_ptr()) };
        if code != 0 {
            return Err(format!("NetUserDel: {code}"));
        }
        match self.identity() {
            Err(code) if code == NERR_UserNotFound => {}
            _ => return Err("account still resolves after deletion".into()),
        }
        self.created = false;
        Ok(())
    }
}
impl Drop for Account {
    fn drop(&mut self) {
        let _ = self.cleanup();
        for value in &mut self.password {
            unsafe {
                std::ptr::write_volatile(value, 0);
            }
        }
    }
}
struct Probe {
    process: OwnedHandle,
    _thread: OwnedHandle,
    job: JobObject,
}
impl Probe {
    fn launch(account: &Account, image: &Path, operation: &str, address: SocketAddr) -> Self {
        let image_path = image.to_string_lossy();
        let mut command = wide(&format!("\"{image_path}\" {operation} {address}"));
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        let environment = wide(&format!(
            "SystemRoot={}\0",
            std::env::var("SystemRoot").unwrap()
        ));
        let ok = unsafe {
            CreateProcessWithLogonW(
                wide(&account.name).as_ptr(),
                wide(".").as_ptr(),
                account.password.as_ptr(),
                0,
                wide(&image_path).as_ptr(),
                command.as_mut_ptr(),
                CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                environment.as_ptr().cast(),
                wide(&image.parent().unwrap().to_string_lossy()).as_ptr(),
                &startup,
                &mut info,
            )
        };
        assert_ne!(ok, 0, "CreateProcessWithLogonW: {}", unsafe {
            GetLastError()
        });
        let process = unsafe { OwnedHandle::from_raw(info.hProcess, "network probe").unwrap() };
        let thread =
            unsafe { OwnedHandle::from_raw(info.hThread, "network probe thread").unwrap() };
        let job = JobObject::create(JobLimits {
            max_processes: Some(1),
            ..Default::default()
        })
        .unwrap();
        if let Err(error) = job.assign(&process) {
            unsafe {
                TerminateProcess(process.raw(), 1);
                WaitForSingleObject(process.raw(), 5000);
            }
            panic!("{error:?}");
        }
        let probe = Self {
            process,
            _thread: thread,
            job,
        };
        assert_eq!(
            process_sid(probe.process.raw()),
            account.sid,
            "probe SID before Resume"
        );
        assert_ne!(unsafe { ResumeThread(probe._thread.raw()) }, u32::MAX);
        probe
    }
    fn wait(&self) -> u32 {
        assert_eq!(
            unsafe { WaitForSingleObject(self.process.raw(), 5000) },
            0,
            "probe timeout"
        );
        let mut code = 0;
        assert_ne!(
            unsafe { GetExitCodeProcess(self.process.raw(), &mut code) },
            0
        );
        code
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.job.terminate_and_wait(1, 5000);
    }
}
fn plan(sid: &str, ports: Vec<u16>, binding: bool, mode: NetworkMode) -> FirewallPlan {
    FirewallPlan::from_policy(
        &Policy {
            workspace: r"C:\NetworkTest".into(),
            read_roots: vec![r"C:\NetworkTest".into()],
            write_roots: vec![],
            deny_read: vec![],
            deny_write: vec![],
            read_only: false,
            network: NetworkPolicy {
                mode,
                proxy_ports: ports,
                allow_local_binding: binding,
            },
            process: ProcessPolicy {
                tty: false,
                preserve_descendants: false,
                max_processes: 1,
                max_output_bytes: 1024,
                timeout_ms: 5000,
            },
            environment: EnvironmentPolicy { allow: vec![] },
        },
        sid,
    )
    .unwrap()
}
fn record(
    results: &mut Vec<Value>,
    account: &Account,
    image: &Path,
    label: &str,
    operation: &str,
    address: SocketAddr,
    expected: u32,
) {
    let code = Probe::launch(account, image, operation, address).wait();
    results.push(json!({"case":label,"operation":operation,"address":address.to_string(),"exit_code":code,"expected":expected}));
    assert_eq!(code, expected, "{label}");
}
fn write_report(report: &Value) {
    std::fs::write(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .join("target/windows-wfp-traffic.json"),
        serde_json::to_vec_pretty(report).unwrap(),
    )
    .unwrap();
}
fn record_udp(
    results: &mut Vec<Value>,
    account: &Account,
    image: &Path,
    socket: &UdpSocket,
    label: &str,
    permitted: bool,
) {
    // WSASend can report success before ALE completes asynchronously. Verify
    // delivery at a real host receiver; send's return value alone is no proof.
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let code = Probe::launch(account, image, "udp", address).wait();
    let mut bytes = [0u8; 128];
    let delivered = match socket.recv_from(&mut bytes) {
        Ok((length, _)) => {
            assert_eq!(&bytes[..length], b"sandbox-network-probe");
            true
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            false
        }
        Err(error) => panic!("UDP receiver: {error}"),
    };
    results.push(json!({"case":label,"address":address.to_string(),"send_exit_code":code,"delivered":delivered,"expected_delivery":permitted}));
    assert!(
        code == 0 || (!permitted && code == 10013),
        "unexpected UDP fixture failure {code}"
    );
    assert_eq!(delivered, permitted, "{label}");
}
