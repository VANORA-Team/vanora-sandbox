//! A listener and authentication secret belong to one workload. Only the host
//! resolves destinations. The command can dial this TCP port and no other.

use super::{Result, denied, unavailable};
use agent_sandbox_core::{
    NetworkTarget,
    managed_proxy::{ProxyPolicy, serve},
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, TcpListener},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

pub fn policy(targets: &[NetworkTarget]) -> ProxyPolicy {
    ProxyPolicy {
        domains: targets
            .iter()
            .map(|t| (t.host.clone(), "allow".into()))
            .collect(),
        targets: targets.to_vec(),
        allow_local_binding: false,
        authorization: None,
    }
}

pub struct Proxy {
    pub port: u16,
    url: String,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
    // Keep both address families reserved until the workload has stopped,
    // even if an error causes the accept loop to return early.
    _ipv4: TcpListener,
    _ipv6: TcpListener,
}

impl Proxy {
    pub fn start(targets: &[NetworkTarget], probe: bool) -> Result<Self> {
        if targets.is_empty() && !probe {
            return Err(denied("no managed proxy targets were approved"));
        }
        let mut policy = policy(targets);
        let key = uuid::Uuid::new_v4().simple().to_string();
        policy.authorization = Some(key.clone());
        policy.validate().map_err(denied)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(unavailable)?;
        let port = listener.local_addr().map_err(unavailable)?.port();
        let ipv4 = listener.try_clone().map_err(unavailable)?;
        let ipv6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).map_err(unavailable)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&shutdown);
        let worker = thread::Builder::new()
            .name("seatbelt-proxy".into())
            .spawn(move || serve(listener, policy, signal))
            .map_err(unavailable)?;
        Ok(Self {
            port,
            url: format!("http://sandbox:{key}@127.0.0.1:{port}"),
            shutdown,
            worker: Some(worker),
            _ipv4: ipv4,
            _ipv6: ipv6,
        })
    }

    pub fn configure(&self, command: &mut Command) {
        for name in [
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "all_proxy",
        ] {
            command.env(name, &self.url);
        }
    }

    pub fn failed(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn stop(&mut self) -> io::Result<()> {
        self.shutdown.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("proxy worker failed"))??;
        }
        Ok(())
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
