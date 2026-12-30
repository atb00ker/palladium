use std::os::fd::AsFd;
use std::time::Duration;

use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{RecvFlags, SendFlags, recv, send};

pub const HELPER: &str = "/usr/lib/palladium/netns-diagnostic-presenter";
pub const ROLE: &str = "--qemu-netns-presentation";

pub fn token_name(nonce: [u8; 16]) -> String {
    nonce.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn target(uid: u32, nonce: [u8; 16]) -> String {
    format!(
        "/run/palladium-rootless/netns/{uid}/{}/net",
        token_name(nonce)
    )
}

pub fn deadline(socket: impl AsFd) {
    for direction in [Timeout::Recv, Timeout::Send] {
        set_socket_timeout(&socket, direction, Some(Duration::from_secs(10))).unwrap();
    }
}

pub fn signal(socket: impl AsFd, bytes: &[u8]) {
    assert_eq!(
        send(socket, bytes, SendFlags::NOSIGNAL).unwrap(),
        bytes.len()
    );
}

pub fn receive<const N: usize>(socket: impl AsFd) -> [u8; N] {
    let mut bytes = [0; N];
    let (_, received) = recv(socket, &mut bytes, RecvFlags::TRUNC).unwrap();
    assert_eq!(received, N);
    bytes
}
