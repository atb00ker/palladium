//! The connected on-link networks and Tailscale's accepted subnet routes.

use std::io;
use std::net::IpAddr;
use std::ptr::null_mut;

use palladium_firewall::rules::Network;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetUnicastIpAddressTable, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

use crate::wfp::check;

pub(crate) fn networks() -> io::Result<Vec<Network>> {
    let addresses = local_addresses()?;
    let mut table = null_mut();
    // SAFETY: the out pointer is valid. GetIpForwardTable2 allocates the table on success.
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) }.0)?;
    // SAFETY: the returned table has NumEntries contiguous rows, including any alignment padding.
    let mut routes: Vec<_> = unsafe {
        let first = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        let rows = std::slice::from_raw_parts(first, (*table).NumEntries as usize);
        let routes = rows
            .iter()
            .filter_map(|row| network(row, &addresses))
            .collect();
        FreeMibTable(table.cast());
        routes
    };
    routes.sort_by_key(|network| (network.address, network.prefix));
    routes.dedup();
    routes.truncate(256);
    Ok(routes)
}

fn local_addresses() -> io::Result<Vec<(u64, Network)>> {
    let mut table = null_mut();
    // SAFETY: the out pointer is valid. Windows allocates the result table.
    check(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) }.0)?;
    // SAFETY: the returned table carries NumEntries rows. InterfaceLuid.Value is its full bitfield.
    let addresses = unsafe {
        let first = (&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
        let rows = std::slice::from_raw_parts(first, (*table).NumEntries as usize);
        let addresses = rows
            .iter()
            .filter_map(|row| {
                let network = prefix(address(&row.Address)?, row.OnLinkPrefixLength)?;
                Some((row.InterfaceLuid.Value, network))
            })
            .collect();
        FreeMibTable(table.cast());
        addresses
    };
    Ok(addresses)
}

fn network(row: &MIB_IPFORWARD_ROW2, addresses: &[(u64, Network)]) -> Option<Network> {
    let network = prefix(
        address(&row.DestinationPrefix.Prefix)?,
        row.DestinationPrefix.PrefixLength,
    )?;
    if row.Loopback || network.address.is_multicast() {
        return None;
    }
    let mut interface = MIB_IF_ROW2 {
        InterfaceLuid: row.InterfaceLuid,
        ..Default::default()
    };
    // SAFETY: the row carries the interface LUID returned by Windows.
    check(unsafe { GetIfEntry2(&mut interface) }.0).ok()?;
    let end = interface.Alias.iter().position(|unit| *unit == 0)?;
    let alias = String::from_utf16_lossy(&interface.Alias[..end]);
    if alias.eq_ignore_ascii_case("Tailscale") {
        // Exit node routes are wider than permitted subnet routes.
        let minimum = if network.is_ipv4() { 8 } else { 16 };
        return (network.prefix >= minimum).then_some(network);
    }
    let minimum = if network.is_ipv4() { 8 } else { 48 };
    let hardware = interface.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
    // SAFETY: Value is the complete identifier stored in the LUID union.
    let same_interface = addresses.contains(&(unsafe { row.InterfaceLuid.Value }, network));
    (network.prefix >= minimum
        && hardware
        && same_interface
        && address(&row.NextHop)?.is_unspecified())
    .then_some(network)
}

fn prefix(address: IpAddr, length: u8) -> Option<Network> {
    let bits = if address.is_ipv4() { 32 } else { 128 };
    (length <= bits).then(|| Network::new(address, length))
}

fn address(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the address family at the start of the union determines the initialized member.
    unsafe {
        match address.si_family {
            AF_INET => Some(IpAddr::from(
                address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            )),
            AF_INET6 => Some(IpAddr::from(address.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}
