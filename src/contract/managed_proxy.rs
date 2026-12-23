//! Host side of the managed HTTP proxy. Rules authorize the requested
//! authority and the socket address, not TLS SNI or protocols inside a CONNECT
//! tunnel. This is not a filter for virtual hosts on the same upstream socket.
//! Address checks classify IP prefixes; routing and DNS configuration remain
//! trusted host configuration.

use crate::contract::NetworkTarget;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 32;
const MAX_RESOLVERS: usize = 8;
const MAX_ADDRESSES: usize = 32;
const MAX_RULES: usize = 4096;
const MAX_HEAD: usize = 16 * 1024;
const TICK: Duration = Duration::from_millis(10);
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ADDRESS_TIMEOUT: Duration = Duration::from_millis(750);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Default)]
pub struct ProxyPolicy {
    /// Exact hosts, single-label `*.suffix`, `**.suffix` for the apex and all
    /// descendants, and global `*` (allow only). A deny wins over any allow.
    pub domains: BTreeMap<String, String>,
    /// Enables host loopback only, with an exact allow for `localhost` or a
    /// loopback IP literal. It never permits other private or special ranges.
    pub allow_local_binding: bool,
    /// An optional further restriction to exact, approved host and port pairs.
    pub targets: Vec<NetworkTarget>,
    /// A per-workload password for listeners outside a private namespace.
    /// The client uses HTTP Basic with the fixed username `sandbox`.
    pub authorization: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Pattern {
    Any,
    Exact(String),
    Subdomain { suffix: String, recursive: bool },
}

impl Pattern {
    fn parse(pattern: &str) -> Option<Self> {
        if pattern == "*" {
            return Some(Self::Any);
        }
        let (recursive, suffix) = if let Some(suffix) = pattern.strip_prefix("**.") {
            (true, suffix)
        } else if let Some(suffix) = pattern.strip_prefix("*.") {
            (false, suffix)
        } else {
            // Allow bracketed IPv6 literals as well as the bare policy spelling.
            let name = pattern
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .filter(|name| name.parse::<Ipv6Addr>().is_ok())
                .unwrap_or(pattern);
            return Some(Self::Exact(canonical_host(name)?));
        };
        let suffix = canonical_host(suffix)?;
        (suffix.parse::<IpAddr>().is_err()).then_some(Self::Subdomain { suffix, recursive })
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(name) => name == host,
            Self::Subdomain { suffix, recursive } => {
                (*recursive && host == suffix.as_str())
                    || host
                        .strip_suffix(suffix.as_str())
                        .and_then(|prefix| prefix.strip_suffix('.'))
                        .is_some_and(|label| {
                            !label.is_empty() && (*recursive || !label.contains('.'))
                        })
            }
        }
    }
}

struct Rules {
    domains: Vec<(Pattern, bool)>,
    allow_local_binding: bool,
    targets: BTreeSet<(String, u16)>,
    authorization: Option<String>,
}

impl ProxyPolicy {
    pub fn validate(&self) -> Result<(), String> {
        self.compile().map(|_| ())
    }

    fn compile(&self) -> Result<Rules, String> {
        if self.domains.len() > MAX_RULES || self.targets.len() > MAX_RULES {
            return Err("too many managed proxy domain rules".into());
        }
        let mut domains = Vec::with_capacity(self.domains.len());
        for (pattern, action) in &self.domains {
            let pattern = Pattern::parse(pattern)
                .ok_or_else(|| "invalid managed proxy domain pattern".to_owned())?;
            let allow = match action.as_str() {
                "allow" => true,
                "deny" if pattern != Pattern::Any => false,
                _ => return Err("invalid managed proxy domain action".into()),
            };
            domains.push((pattern, allow));
        }
        let mut rules = Rules {
            domains,
            allow_local_binding: self.allow_local_binding,
            targets: BTreeSet::new(),
            authorization: self
                .authorization
                .as_ref()
                .map(|key| format!("Basic {}", STANDARD.encode(format!("sandbox:{key}")))),
        };
        if self.authorization.as_ref().is_some_and(String::is_empty) {
            return Err("empty managed proxy password".into());
        }
        for target in &self.targets {
            let host = canonical_host(&target.host)
                .ok_or_else(|| "invalid managed proxy target".to_string())?;
            let permission = rules
                .permission(&host)
                .ok_or_else(|| "managed proxy target denied by host policy".to_string())?;
            if target.port == 0
                || host.parse().is_ok_and(|ip| {
                    !address_allowed(&SocketAddr::new(ip, target.port), &permission)
                })
            {
                return Err("invalid or private managed proxy target".into());
            }
            rules.targets.insert((host, target.port));
        }
        Ok(rules)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Permission {
    Public,
    LoopbackOnly,
}

impl Rules {
    fn permission(&self, host: &str) -> Option<Permission> {
        let mut allowed = false;
        let mut exact = false;
        for (pattern, allow) in &self.domains {
            if pattern.matches(host) {
                if !*allow {
                    return None;
                }
                allowed = true;
                exact |= matches!(pattern, Pattern::Exact(_));
            }
        }
        if !allowed {
            return None;
        }
        if host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
            return (exact && self.allow_local_binding).then_some(Permission::LoopbackOnly);
        }
        Some(Permission::Public)
    }
}

fn canonical_host(host: &str) -> Option<String> {
    if host.len() > 254 || !host.is_ascii() {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        // Reject IPv4-mapped literals rather than admitting a second spelling
        // that could disagree with an IPv4 exact rule.
        if matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()) {
            return None;
        }
        return Some(ip.to_string());
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    // Require a letter at the start of the final label so legacy numeric
    // address spellings cannot be treated as DNS names.
    if name.len() > 253
        || !name
            .rsplit('.')
            .next()?
            .as_bytes()
            .first()?
            .is_ascii_alphabetic()
    {
        return None;
    }
    name.split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .then(|| name.to_ascii_lowercase())
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
                | [224..=255, ..]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x01ff | 0x0db8, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x004f, 0x8000, ..]
                        | [0x3fff, 0..=0x0fff, ..]
                )
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Authority {
    host: String,
    port: u16,
}

impl Authority {
    fn parse(text: &str, default_port: Option<u16>) -> Option<Self> {
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (host, tail) = rest.split_once(']')?;
            host.parse::<Ipv6Addr>().ok()?;
            let port = if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':')?)
            };
            (host, port)
        } else {
            match text.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (text, None),
            }
        };
        let port = match port {
            Some(port) if port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) => {
                port.parse::<u16>().ok().filter(|port| *port != 0)?
            }
            Some(_) => return None,
            None => default_port?,
        };
        Some(Self {
            host: canonical_host(host)?,
            port,
        })
    }

    fn http_host(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 80 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

struct Request<'a> {
    authority: Authority,
    // Only a single bodyless HTTP request is forwarded. CONNECT is opaque
    // after the complete request head has been checked.
    forward: Option<String>,
    authorization: Option<&'a str>,
}

fn parse_request(head: &[u8]) -> Option<Request<'_>> {
    let head = std::str::from_utf8(head).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let default_port = (method != "CONNECT").then_some(80);
    let (authority, path) = match method {
        "CONNECT" => (Authority::parse(target, None)?, None),
        "GET" | "HEAD" => {
            let url = target.strip_prefix("http://")?;
            let (authority, path) = url.split_at(url.find(['/', '?']).unwrap_or(url.len()));
            if !valid_path(path) {
                return None;
            }
            (Authority::parse(authority, default_port)?, Some(path))
        }
        _ => return None,
    };
    let mut saw_host = false;
    let mut saw_length = false;
    let mut authorization = None;
    let mut headers = String::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value
                .bytes()
                .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
        {
            return None;
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        match name.as_str() {
            "proxy-authorization" => {
                if authorization.replace(value).is_some() {
                    return None;
                }
            }
            "host" if !saw_host && Authority::parse(value, default_port)? == authority => {
                saw_host = true;
            }
            "content-length" if !saw_length && value == "0" => saw_length = true,
            "host" | "content-length" | "transfer-encoding" | "trailer" | "te" | "upgrade"
            | "expect" => return None,
            "connection" | "proxy-connection" => {
                if !value.split(',').all(|word| {
                    let word = word.trim_matches([' ', '\t']);
                    word.eq_ignore_ascii_case("close") || word.eq_ignore_ascii_case("keep-alive")
                }) {
                    return None;
                }
            }
            // No forwarding/proxy metadata or unrecognized upstream routing
            // headers. Regenerate the one authoritative Host from the target.
            // The conditions that can accompany a range stay with it: without
            // them a resumed download could continue with another file's bytes.
            "accept"
            | "accept-encoding"
            | "accept-language"
            | "authorization"
            | "cookie"
            | "if-match"
            | "if-modified-since"
            | "if-none-match"
            | "if-range"
            | "if-unmodified-since"
            | "range"
            | "user-agent"
                if path.is_some() =>
            {
                headers.push_str(&name);
                headers.push_str(": ");
                headers.push_str(value);
                headers.push_str("\r\n");
            }
            _ => {}
        }
    }
    if !saw_host && version == "HTTP/1.1" {
        return None;
    }
    let forward = path.map(|path| {
        let prefix = if path.starts_with('/') { "" } else { "/" };
        format!(
            "{method} {prefix}{path} HTTP/1.1\r\nHost: {}\r\n{headers}Connection: close\r\n\r\n",
            authority.http_host()
        )
    });
    Some(Request {
        authority,
        forward,
        authorization,
    })
}

fn valid_path(path: &str) -> bool {
    if path.starts_with("//") {
        return false;
    }
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next().is_some_and(|digit| digit.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|digit| digit.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b) {
            return false;
        }
    }
    true
}

fn check_deadline(shutdown: &AtomicBool, deadline: Instant) -> io::Result<()> {
    if shutdown.load(Ordering::Relaxed) {
        Err(io::ErrorKind::Interrupted.into())
    } else if Instant::now() >= deadline {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(())
    }
}

fn read_head(client: &mut TcpStream, shutdown: &AtomicBool) -> io::Result<(Vec<u8>, usize)> {
    let deadline = Instant::now() + HEAD_TIMEOUT;
    let mut head = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        check_deadline(shutdown, deadline)?;
        let limit = chunk.len().min(MAX_HEAD - head.len());
        match client.read(&mut chunk[..limit]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                let from = head.len().saturating_sub(3);
                head.extend_from_slice(&chunk[..n]);
                if let Some(end) = head[from..].windows(4).position(|line| line == b"\r\n\r\n") {
                    return Ok((head, from + end + 4));
                }
                if head.len() == MAX_HEAD {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

// libc's resolver may outlive the request timeout. Reserve a process-wide slot
// *until it really exits*, including across listener restarts, so slow NSS/DNS
// cannot cause unbounded detached work. DNS failure/exhaustion fails closed.
static RESOLVERS: AtomicUsize = AtomicUsize::new(0);
struct ResolverSlot;

impl ResolverSlot {
    /// Waits for a free slot as long as one lookup may take: a package manager
    /// opens more connections at once than there are slots.
    fn acquire(shutdown: &AtomicBool) -> io::Result<Self> {
        let deadline = Instant::now() + DNS_TIMEOUT;
        loop {
            check_deadline(shutdown, deadline)?;
            let mut active = RESOLVERS.load(Ordering::Relaxed);
            while active < MAX_RESOLVERS {
                match RESOLVERS.compare_exchange_weak(
                    active,
                    active + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return Ok(Self),
                    Err(current) => active = current,
                }
            }
            thread::sleep(TICK);
        }
    }
}

impl Drop for ResolverSlot {
    fn drop(&mut self) {
        RESOLVERS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn resolve(authority: &Authority, shutdown: &AtomicBool) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = authority.host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, authority.port)]);
    }
    if authority.host == "localhost" {
        return Ok(vec![
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), authority.port),
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), authority.port),
        ]);
    }
    let name = format!("{}.", authority.host); // absolute DNS name; no search suffix expansion
    let port = authority.port;
    let slot = ResolverSlot::acquire(shutdown)?;
    let deadline = Instant::now() + DNS_TIMEOUT;
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("managed-proxy-dns".into())
        .spawn(move || {
            let _slot = slot;
            let result = (name.as_str(), port)
                .to_socket_addrs()
                .map(|addrs| addrs.take(MAX_ADDRESSES + 1).collect());
            let _ = tx.send(result);
        })?;
    loop {
        check_deadline(shutdown, deadline)?;
        match rx.recv_timeout(TICK) {
            Ok(result) => {
                check_deadline(shutdown, deadline)?;
                return result;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
    }
}

fn address_allowed(addr: &SocketAddr, permission: &Permission) -> bool {
    if matches!(addr, SocketAddr::V6(addr) if addr.scope_id() != 0) {
        return false;
    }
    match permission {
        Permission::Public => is_public(addr.ip()),
        Permission::LoopbackOnly => addr.ip().is_loopback(),
    }
}

fn connect(addrs: &[SocketAddr], shutdown: &AtomicBool) -> io::Result<TcpStream> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut last_error = io::ErrorKind::AddrNotAvailable.into();
    for addr in addrs {
        check_deadline(shutdown, deadline)?;
        let timeout = ADDRESS_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
        if timeout.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                check_deadline(shutdown, deadline)?;
                stream.set_nonblocking(true)?;
                return Ok(stream);
            }
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

fn send(stream: &mut TcpStream, mut bytes: &[u8], shutdown: &AtomicBool) -> io::Result<()> {
    let deadline = Instant::now() + HEAD_TIMEOUT;
    while !bytes.is_empty() {
        check_deadline(shutdown, deadline)?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn reject(client: &mut TcpStream, status: &str, shutdown: &AtomicBool) -> io::Result<()> {
    send(
        client,
        format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        shutdown,
    )
}

struct Pipe {
    bytes: [u8; MAX_HEAD],
    start: usize,
    end: usize,
    eof: bool,
}

impl Pipe {
    fn new(initial: &[u8], eof: bool) -> Self {
        let mut bytes = [0; MAX_HEAD];
        bytes[..initial.len()].copy_from_slice(initial);
        Self {
            bytes,
            start: 0,
            end: initial.len(),
            eof,
        }
    }

    fn step(&mut self, source: &mut TcpStream, dest: &mut TcpStream) -> io::Result<bool> {
        let mut progress = false;
        if self.start == self.end && !self.eof {
            match source.read(&mut self.bytes) {
                Ok(0) => {
                    self.eof = true;
                    dest.shutdown(Shutdown::Write)?;
                    return Ok(true);
                }
                Ok(n) => {
                    self.start = 0;
                    self.end = n;
                    progress = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        if self.start < self.end {
            match dest.write(&self.bytes[self.start..self.end]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.start += n;
                    progress = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(progress)
    }
}

fn relay(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    tunnel: Option<&[u8]>,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    // A large download can take any time while data flows. Only silence ends
    // it, or the shutdown signal when the workload is over.
    let mut idle = Instant::now() + IDLE_TIMEOUT;
    let mut outgoing = Pipe::new(tunnel.unwrap_or_default(), tunnel.is_none());
    let mut incoming = Pipe::new(&[], false);
    while !incoming.eof || !outgoing.eof {
        check_deadline(shutdown, idle)?;
        let read = incoming.step(upstream, client)?;
        let wrote = outgoing.step(client, upstream)?;
        if read || wrote {
            idle = Instant::now() + IDLE_TIMEOUT;
        } else {
            thread::sleep(TICK);
        }
    }
    Ok(())
}

fn handle(mut client: TcpStream, rules: &Rules, shutdown: &AtomicBool) -> io::Result<()> {
    client.set_nonblocking(true)?;
    let (bytes, end) = match read_head(&mut client, shutdown) {
        Ok(head) => head,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            return reject(&mut client, "408 Request Timeout", shutdown);
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return reject(&mut client, "431 Request Header Fields Too Large", shutdown);
        }
        Err(e) => return Err(e),
    };
    let Some(request) = parse_request(&bytes[..end]) else {
        return reject(&mut client, "400 Bad Request", shutdown);
    };
    if rules.authorization.is_some() && request.authorization != rules.authorization.as_deref() {
        return reject(
            &mut client,
            "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"sandbox\"",
            shutdown,
        );
    }
    if !rules.targets.is_empty()
        && !rules
            .targets
            .contains(&(request.authority.host.clone(), request.authority.port))
    {
        return reject(&mut client, "403 Forbidden", shutdown);
    }
    let Some(permission) = rules.permission(&request.authority.host) else {
        return reject(&mut client, "403 Forbidden", shutdown);
    };
    let addrs = match resolve(&request.authority, shutdown) {
        Ok(addrs) if !addrs.is_empty() && addrs.len() <= MAX_ADDRESSES => addrs,
        _ => return reject(&mut client, "502 Bad Gateway", shutdown),
    };
    // Reject the whole answer on a forbidden address, including mixed answers.
    // The actual dial uses this same vetted list, never a second DNS lookup.
    if !addrs.iter().all(|addr| address_allowed(addr, &permission)) {
        return reject(&mut client, "403 Forbidden", shutdown);
    }
    let mut upstream = match connect(&addrs, shutdown) {
        Ok(upstream) => upstream,
        Err(_) => return reject(&mut client, "502 Bad Gateway", shutdown),
    };
    if let Some(forward) = request.forward {
        send(&mut upstream, forward.as_bytes(), shutdown)?;
        relay(&mut client, &mut upstream, None, shutdown)
    } else {
        send(
            &mut client,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            shutdown,
        )?;
        relay(&mut client, &mut upstream, Some(&bytes[end..]), shutdown)
    }
}

/// Serve on an already-bound listener until signalled or
/// the listener fails. Client failures stay local to their connection.
pub fn serve(
    listener: TcpListener,
    policy: ProxyPolicy,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    let rules = Arc::new(
        policy
            .compile()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
    );
    listener.set_nonblocking(true)?;
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    let result = loop {
        if shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        workers.retain(|worker| !worker.is_finished());
        if workers.len() == MAX_CONNECTIONS {
            thread::sleep(TICK);
            continue;
        }
        match listener.accept() {
            Ok((client, _)) => {
                let rules = Arc::clone(&rules);
                let shutdown = Arc::clone(&shutdown);
                match thread::Builder::new()
                    .name("managed-proxy-client".into())
                    .spawn(move || {
                        let _ = handle(client, &rules, &shutdown);
                    }) {
                    Ok(worker) => workers.push(worker),
                    Err(e) => break Err(e),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    drop(listener);
    shutdown.store(true, Ordering::Relaxed);
    for worker in workers {
        let _ = worker.join();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(rules: &[(&str, &str)], allow_local_binding: bool) -> ProxyPolicy {
        ProxyPolicy {
            domains: rules
                .iter()
                .map(|(name, action)| (name.to_string(), action.to_string()))
                .collect(),
            allow_local_binding,
            ..ProxyPolicy::default()
        }
    }

    #[test]
    fn single_label_and_recursive_wildcards_differ_at_apex_and_depth() {
        let single = Pattern::parse("*.example.com").unwrap();
        let recursive = Pattern::parse("**.example.com").unwrap();
        for (host, matches_single, matches_recursive) in [
            ("example.com", false, true),
            ("a.example.com", true, true),
            ("a.b.example.com", false, true),
            ("notexample.com", false, false),
            ("example.com.net", false, false),
        ] {
            assert_eq!(single.matches(host), matches_single, "{host}");
            assert_eq!(recursive.matches(host), matches_recursive, "{host}");
        }
    }

    #[test]
    fn patterns_and_deny_precedence() {
        let rules = policy(
            &[
                ("EXACT.example.", "allow"),
                ("*.single.example", "allow"),
                ("**.recursive.example", "allow"),
                ("blocked.recursive.example", "deny"),
            ],
            false,
        )
        .compile()
        .unwrap();
        for host in [
            "exact.example",
            "a.single.example",
            "recursive.example",
            "a.recursive.example",
            "a.b.recursive.example",
        ] {
            assert_eq!(rules.permission(host), Some(Permission::Public), "{host}");
        }
        for host in [
            "more.exact.example",
            "single.example",
            "a.b.single.example",
            "blocked.recursive.example",
            "notrecursive.example",
            "unlisted.example",
        ] {
            assert_eq!(rules.permission(host), None, "{host}");
        }
        let rules = policy(
            &[
                ("*", "allow"),
                ("**.blocked.example", "deny"),
                ("a.blocked.example", "allow"),
            ],
            true,
        )
        .compile()
        .unwrap();
        assert_eq!(rules.permission("other.example"), Some(Permission::Public));
        assert_eq!(rules.permission("blocked.example"), None);
        assert_eq!(rules.permission("a.blocked.example"), None);
        assert_eq!(rules.permission("localhost"), None);
        assert_eq!(rules.permission("127.0.0.1"), None);
        let rules = policy(&[("one.example", "deny")], false).compile().unwrap();
        assert_eq!(rules.permission("other.example"), None);
    }

    #[test]
    fn invalid_policy_is_rejected() {
        assert!(policy(&[], false).validate().is_ok());
        for (pattern, action) in [
            ("*", "deny"),
            ("example.test", "unknown"),
            ("*example.test", "allow"),
            ("*.127.0.0.1", "allow"),
            ("example.test:80", "allow"),
            ("https://example.test", "allow"),
        ] {
            assert!(
                policy(&[(pattern, action)], false).validate().is_err(),
                "{pattern} {action}"
            );
        }
    }

    #[test]
    fn address_classification() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.42.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.9",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::1",
            "100::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "2606:4700::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        let loopback: SocketAddr = "127.0.0.1:80".parse().unwrap();
        assert!(address_allowed(&loopback, &Permission::LoopbackOnly));
        assert!(!address_allowed(&loopback, &Permission::Public));
        let private: SocketAddr = "10.0.0.1:80".parse().unwrap();
        assert!(!address_allowed(&private, &Permission::LoopbackOnly));
        let rules = policy(
            &[
                ("LOCALHOST.", "allow"),
                ("[::1]", "allow"),
                ("10.0.0.1", "allow"),
            ],
            true,
        )
        .compile()
        .unwrap();
        assert_eq!(
            rules.permission("localhost"),
            Some(Permission::LoopbackOnly)
        );
        assert_eq!(rules.permission("::1"), Some(Permission::LoopbackOnly));
        assert!(!address_allowed(
            &private,
            &rules.permission("10.0.0.1").unwrap()
        ));
    }

    #[test]
    fn parses_one_unambiguous_bodyless_request() {
        let req = parse_request(b"HEAD http://EXAMPLE.test.?v=1 HTTP/1.1\r\nHost: example.test:80\r\nProxy-Connection: keep-alive\r\n\r\n").unwrap();
        assert_eq!(
            req.forward.as_deref(),
            Some("HEAD /?v=1 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
        );
        let req =
            parse_request(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [0:0:0:0:0:0:0:1]:443\r\n\r\n")
                .unwrap();
        assert_eq!(req.authority.host, "::1");
        assert!(req.forward.is_none());
        for input in [
            "GET http://example.test/ HTTP/1.1\r\n\r\n",
            "GET http://example.test/ HTTP/1.1\r\nHost: other.test\r\n\r\n",
            "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nHost: example.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\n",
        ] {
            assert!(parse_request(input.as_bytes()).is_none(), "{input:?}");
        }
    }

    struct Fixture {
        addr: SocketAddr,
        shutdown: Arc<AtomicBool>,
        server: Option<thread::JoinHandle<io::Result<()>>>,
    }

    impl Fixture {
        fn start(policy: ProxyPolicy) -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let shutdown = Arc::new(AtomicBool::new(false));
            let signal = Arc::clone(&shutdown);
            let server = Some(thread::spawn(move || serve(listener, policy, signal)));
            Self {
                addr,
                shutdown,
                server,
            }
        }

        fn dial(&self) -> TcpStream {
            let stream = TcpStream::connect_timeout(&self.addr, HEAD_TIMEOUT).unwrap();
            stream.set_read_timeout(Some(HEAD_TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(HEAD_TIMEOUT)).unwrap();
            stream
        }

        fn stop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            if let Some(server) = self.server.take() {
                server.join().unwrap().unwrap();
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn fixture_accept(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + HEAD_TIMEOUT;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(HEAD_TIMEOUT)).unwrap();
                    stream.set_write_timeout(Some(HEAD_TIMEOUT)).unwrap();
                    return stream;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(TICK)
                }
                Err(e) => panic!("fixture accept: {e}"),
            }
        }
    }

    #[test]
    fn forwards_http_and_passes_redirect_without_following() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = origin.local_addr().unwrap();
        let proxy = Fixture::start(policy(&[("127.0.0.1", "allow")], true));
        let mut client = proxy.dial();
        write!(client, "GET http://{addr}/fixture?q=1 HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: fixture\r\nRange: bytes=4-\r\nIf-Range: \"v1\"\r\nProxy-Authorization: Basic fixture\r\n\r\n").unwrap();
        let mut upstream = fixture_accept(&origin);
        let expected = format!(
            "GET /fixture?q=1 HTTP/1.1\r\nHost: {addr}\r\nuser-agent: fixture\r\nrange: bytes=4-\r\nif-range: \"v1\"\r\nConnection: close\r\n\r\n"
        );
        let mut request = vec![0; expected.len()];
        upstream.read_exact(&mut request).unwrap();
        assert_eq!(request, expected.as_bytes());
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        upstream.write_all(response.as_bytes()).unwrap();
        drop(upstream);
        let mut received = String::new();
        client.read_to_string(&mut received).unwrap();
        assert_eq!(received, response);
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn relays_connect_in_both_directions_and_stops_with_active_tunnel() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = origin.local_addr().unwrap();
        let mut restricted = policy(&[("127.0.0.1", "allow")], true);
        restricted.authorization = Some("fixture".into());
        restricted.targets.push(NetworkTarget {
            host: addr.ip().to_string(),
            port: addr.port(),
        });
        let mut proxy = Fixture::start(restricted);
        let authorization = format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode("sandbox:fixture")
        );
        let mut other = addr;
        other.set_port(if addr.port() == 443 { 80 } else { 443 });
        for (target, header, status) in [(addr, "", "407"), (other, authorization.as_str(), "403")]
        {
            let mut client = proxy.dial();
            write!(
                client,
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{header}\r\n"
            )
            .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{response}"
            );
        }
        let mut client = proxy.dial();
        // The first tunnel bytes may arrive in the same read as the head.
        write!(
            client,
            "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n{authorization}\r\nping"
        )
        .unwrap();
        let mut upstream = fixture_accept(&origin);
        let expected = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut response = vec![0; expected.len()];
        client.read_exact(&mut response).unwrap();
        assert_eq!(response, expected.as_slice());
        let mut word = [0; 4];
        upstream.read_exact(&mut word).unwrap();
        assert_eq!(&word, b"ping");
        upstream.write_all(b"pong").unwrap();
        client.read_exact(&mut word).unwrap();
        assert_eq!(&word, b"pong");
        proxy.stop();
        assert_eq!(client.read(&mut word).unwrap(), 0);
    }

    #[test]
    fn refuses_loopback_without_an_exact_rule_and_local_opt_in() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        origin.set_nonblocking(true).unwrap();
        let addr = origin.local_addr().unwrap();
        for policy in [
            policy(&[], true),
            policy(&[("*", "allow")], true),
            policy(&[("127.0.0.1", "allow")], false),
            policy(&[("*", "allow"), ("127.0.0.1", "deny")], true),
        ] {
            let proxy = Fixture::start(policy);
            let mut client = proxy.dial();
            write!(client, "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "{response:?}"
            );
            assert_eq!(
                origin.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }
}
