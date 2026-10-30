//! Trusted, standalone network fixture. It never accepts credentials or spawns.
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;
fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let address: SocketAddr = args[2].parse().unwrap();
    let result = match args[1].as_str() {
        "connect" => TcpStream::connect_timeout(&address, Duration::from_millis(800)).map(|_| ()),
        "udp" => UdpSocket::bind(if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
            .and_then(|socket| { socket.connect(address)?; socket.send(b"sandbox-network-probe").map(|_| ()) }),
        "listen" => TcpListener::bind(address).map(|_| ()),
        "accept" => TcpListener::bind(address).and_then(|listener| listener.accept().map(|_| ())),
        _ => panic!("invalid probe operation"),
    };
    std::process::exit(match result { Ok(()) => 0, Err(error) => error.raw_os_error().unwrap_or(60001) });
}
