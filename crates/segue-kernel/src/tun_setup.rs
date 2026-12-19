//! macOS utun address, split default routes and exit exclusions.
//!
//! Routes are written to a `PF_ROUTE` socket (`RTM_ADD` / `RTM_DELETE`), not
//! `/sbin/route`. The message is the same one sing-tun's `execRoute` writes
//! (`golang.org/x/net/route` on Darwin): a version-5 `rt_msghdr` plus
//! destination, netmask and gateway sockaddrs, each padded to 4 bytes. Doing
//! it in-process keeps removal on the same path as install, including `Drop`,
//! and the bytes are testable without root. Shelling out would only hide that
//! layout behind `route(8)`'s parser.
//!
//! Split defaults are `0.0.0.0/1`, `128.0.0.0/1`, `::/1` and `8000::/1` via
//! the utun peer, which is more specific than the system's default and leaves
//! that default in place. Exit addresses are host routes via the physical
//! gateway, scoped to that interface (`RTF_IFSCOPE`), installed *before* the
//! split defaults so the carrier is never captured. Loopback, and an address
//! assigned to a local interface, are not given that route: they are reached
//! without the default route, and adding one fails (`EEXIST`) for an alias
//! on the physical NIC. `RTM_ADD` reporting that the route is already
//! installed is success; the route is left as it is. Direct and domestic
//! sockets are also bound with `IP_BOUND_IF` / `IPV6_BOUND_IF`, except a dial
//! whose next hop is loopback: the physical NIC cannot reach `127.0.0.0/8`
//! or `::1`.
//!
//! Nothing in the pure half opens a socket. The syscalls are
//! `cfg(target_os = "macos")`.
//!
//! Windows uses the same route plan through a WinTun adapter
//! (`tun_windows.rs`): exit host routes on the physical interface, then the
//! four halves on-link through the adapter, each written as a
//! `CreateIpForwardEntry2` row ([`forward_row`]). Dials are pinned with
//! `IP_UNICAST_IF` / `IPV6_UNICAST_IF` instead of `IP_BOUND_IF`.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use segue_transport::{SocketHandle, SocketProtector};
use serde_json::Value;

#[cfg(unix)]
use std::os::fd::RawFd;

/// Default utun MTU. The 4-byte Darwin address-family header is not part of it.
pub const DEFAULT_MTU: u32 = 1500;
pub const DEFAULT_IPV4: &str = "172.19.0.1/30";
pub const DEFAULT_IPV4_PEER: &str = "172.19.0.2";
pub const DEFAULT_IPV6: &str = "fd00:5e9e::1/64";
pub const DEFAULT_IPV6_PEER: &str = "fd00:5e9e::2";

const MIN_MTU: u32 = 1280;
const MAX_MTU: u32 = 16_384;

/// Darwin `rt_msghdr` (92 bytes: 36 of header, 56 of `rt_metrics`).
const HEADER_LEN: usize = 92;
const RTM_VERSION: u8 = 5;
const RTM_ADD: u8 = 0x1;
const RTM_DELETE: u8 = 0x2;
const RTM_CHANGE: u8 = 0x3;
const RTM_GET: u8 = 0x4;
const RTM_REDIRECT: u8 = 0x6;
const RTM_NEWADDR: u8 = 0xc;
const RTM_DELADDR: u8 = 0xd;
const RTM_IFINFO: u8 = 0xe;
const RTM_IFINFO2: u8 = 0x12;
const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_REJECT: i32 = 0x8;
const RTF_LLINFO: i32 = 0x400;
const RTF_STATIC: i32 = 0x800;
const RTF_BLACKHOLE: i32 = 0x1000;
const RTF_WASCLONED: i32 = 0x2_0000;
const RTF_MULTICAST: i32 = 0x0080_0000;
const RTF_IFSCOPE: i32 = 0x0100_0000;
const RTF_CONDEMNED: i32 = 0x0200_0000;
const RTF_DEAD: i32 = 0x2000_0000;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;
/// Darwin `AF_INET`. Not Linux's.
const AF_INET: u8 = 2;
/// Darwin `AF_INET6` is 30, not 10.
const AF_INET6: u8 = 30;
const AF_LINK: u8 = 18;

/// Address and peer programmed on the utun. The peer is the gateway of the
/// split default routes; it must sit on the utun or those routes cannot resolve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunAddress {
    pub mtu: u32,
    pub v4: Ipv4Addr,
    pub v4_prefix: u8,
    pub v4_peer: Ipv4Addr,
    pub v6: Option<V6Address>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V6Address {
    pub addr: Ipv6Addr,
    pub prefix: u8,
    pub peer: Ipv6Addr,
}

impl Default for TunAddress {
    fn default() -> Self {
        Self::from_parts(
            DEFAULT_MTU,
            DEFAULT_IPV4,
            DEFAULT_IPV4_PEER,
            true,
            None,
            None,
        )
        .expect("built-in utun address")
    }
}

impl TunAddress {
    pub fn from_parts(
        mtu: u32,
        ipv4: &str,
        ipv4_peer: &str,
        ipv6: bool,
        ipv6_address: Option<&str>,
        ipv6_peer: Option<&str>,
    ) -> Result<Self, String> {
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(format!("tun.mtu must be {MIN_MTU}..={MAX_MTU}, got {mtu}"));
        }
        let (v4, v4_prefix) = parse_v4_cidr(ipv4)?;
        let v4_peer: Ipv4Addr = ipv4_peer
            .parse()
            .map_err(|_| format!("tun.ipv4_peer {ipv4_peer:?} is not an IPv4 address"))?;
        check_v4(v4, v4_prefix, v4_peer)?;
        let v6 = if !ipv6 {
            None
        } else {
            let addr_s = ipv6_address.unwrap_or(DEFAULT_IPV6);
            let peer_s = ipv6_peer.unwrap_or(DEFAULT_IPV6_PEER);
            if ipv6_address.is_some() && ipv6_peer.is_none() {
                return Err("tun.ipv6_peer is required when tun.ipv6_address is set".into());
            }
            let (addr, prefix) = parse_v6_cidr(addr_s)?;
            let peer: Ipv6Addr = peer_s
                .parse()
                .map_err(|_| format!("tun.ipv6_peer {peer_s:?} is not an IPv6 address"))?;
            check_v6(addr, prefix, peer)?;
            Some(V6Address { addr, prefix, peer })
        };
        Ok(Self {
            mtu,
            v4,
            v4_prefix,
            v4_peer,
            v6,
        })
    }

    /// The interface address must not be one the fake-IP pool can hand out.
    pub fn overlaps_fake(&self, base: Ipv4Addr, prefix: u8) -> bool {
        in_v4(self.v4, base, prefix) || in_v4(self.v4_peer, base, prefix)
    }
}

fn check_v4(addr: Ipv4Addr, prefix: u8, peer: Ipv4Addr) -> Result<(), String> {
    if !(1..=32).contains(&prefix) {
        return Err(format!("tun.ipv4 prefix must be 1..=32, got {prefix}"));
    }
    if !usable_v4(addr) {
        return Err(format!("tun.ipv4 {addr} must be a unicast address"));
    }
    if !usable_v4(peer) || peer == addr {
        return Err(format!(
            "tun.ipv4_peer {peer} must be a different unicast address"
        ));
    }
    if prefix < 32 && !in_v4(peer, addr, prefix) {
        return Err(format!("tun.ipv4_peer {peer} is outside {addr}/{prefix}"));
    }
    Ok(())
}

fn check_v6(addr: Ipv6Addr, prefix: u8, peer: Ipv6Addr) -> Result<(), String> {
    if !(1..=128).contains(&prefix) {
        return Err(format!("tun.ipv6 prefix must be 1..=128, got {prefix}"));
    }
    if !usable_v6(addr) {
        return Err(format!("tun.ipv6 {addr} must be a unicast address"));
    }
    if !usable_v6(peer) || peer == addr {
        return Err(format!(
            "tun.ipv6_peer {peer} must be a different unicast address"
        ));
    }
    if prefix < 128 && !in_v6(peer, addr, prefix) {
        return Err(format!("tun.ipv6_peer {peer} is outside {addr}/{prefix}"));
    }
    Ok(())
}

fn usable_v4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
}

fn usable_v6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
}

fn in_v4(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= 32 {
        return prefix == 32 && ip == net;
    }
    let shift = 32 - u32::from(prefix);
    let mask = u32::MAX << shift;
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 128 {
        return false;
    }
    let bits = prefix as usize;
    let ip = ip.octets();
    let net = net.octets();
    let full = bits / 8;
    if ip[..full] != net[..full] {
        return false;
    }
    let rem = bits % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    (ip[full] & mask) == (net[full] & mask)
}

fn parse_v4_cidr(s: &str) -> Result<(Ipv4Addr, u8), String> {
    let (addr, prefix) = s
        .split_once('/')
        .ok_or_else(|| format!("tun.ipv4 {s:?} must be an address/prefix"))?;
    let addr: Ipv4Addr = addr
        .parse()
        .map_err(|_| format!("tun.ipv4 {s:?} must be an address/prefix"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("tun.ipv4 {s:?} must be an address/prefix"))?;
    Ok((addr, prefix))
}

fn parse_v6_cidr(s: &str) -> Result<(Ipv6Addr, u8), String> {
    let (addr, prefix) = s
        .rsplit_once('/')
        .ok_or_else(|| format!("tun.ipv6 {s:?} must be an address/prefix"))?;
    let addr: Ipv6Addr = addr
        .parse()
        .map_err(|_| format!("tun.ipv6 {s:?} must be an address/prefix"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("tun.ipv6 {s:?} must be an address/prefix"))?;
    Ok((addr, prefix))
}

/// Where a route sends packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NextHop {
    /// An IP next hop. `scope` sets `RTF_IFSCOPE` so the route cannot be
    /// recursive through the utun (exit exclusions).
    Gateway {
        addr: IpAddr,
        index: u32,
        scope: bool,
    },
    /// On-link: the gateway sockaddr is `AF_LINK` for `index`.
    Interface { index: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub destination: IpAddr,
    pub prefix: u8,
    pub hop: NextHop,
}

impl std::fmt::Display for RouteSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{} ", self.destination, self.prefix)?;
        match &self.hop {
            NextHop::Gateway { addr, index, scope } => {
                write!(f, "via {addr} dev {index}")?;
                if *scope {
                    write!(f, " scope")?;
                }
                Ok(())
            }
            NextHop::Interface { index } => write!(f, "dev {index}"),
        }
    }
}

/// The physical next hop a probe found, before any utun route exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalPath {
    pub gateway: IpAddr,
    pub index: u32,
    pub on_link: bool,
}

/// `0/1 + 128/1` and, when v6 is configured, `::/1 + 8000::/1`.
pub fn split_defaults(tun: &TunAddress, utun_index: u32) -> Vec<RouteSpec> {
    let v4 = |destination: Ipv4Addr, prefix: u8| RouteSpec {
        destination: IpAddr::V4(destination),
        prefix,
        hop: NextHop::Gateway {
            addr: IpAddr::V4(tun.v4_peer),
            index: utun_index,
            scope: false,
        },
    };
    let mut routes = vec![
        v4(Ipv4Addr::UNSPECIFIED, 1),
        v4(Ipv4Addr::new(128, 0, 0, 0), 1),
    ];
    if let Some(v6) = &tun.v6 {
        let hop = NextHop::Gateway {
            addr: IpAddr::V6(v6.peer),
            index: utun_index,
            scope: false,
        };
        routes.push(RouteSpec {
            destination: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix: 1,
            hop: hop.clone(),
        });
        routes.push(RouteSpec {
            destination: IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)),
            prefix: 1,
            hop,
        });
    }
    routes
}

/// Whether `ip` is in `local`, including an IPv4-mapped form of the same address.
pub fn assigned_locally(ip: IpAddr, local: &BTreeSet<IpAddr>) -> bool {
    if local.contains(&ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => local.contains(&IpAddr::V6(v4.to_ipv6_mapped())),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| local.contains(&IpAddr::V4(v4))),
    }
}

/// Whether `ip` needs a host route that keeps the exit off the utun.
///
/// Loopback and an address assigned to a local interface are reached without
/// the default route. A host route for either is unnecessary, and on macOS
/// adding one for a local alias fails with `EEXIST` (the interface route is
/// already there) and takes the whole tun setup down.
pub fn exit_needs_exclusion(ip: IpAddr, tun: &TunAddress, local: &BTreeSet<IpAddr>) -> bool {
    usable(ip) && !on_tun(ip, tun) && !destination_is_loopback(ip) && !assigned_locally(ip, local)
}

/// `RTM_ADD` failed because this destination is already routed.
///
/// That is success. Deleting the route and adding it again can remove an
/// interface route (a local alias, whose gateway is not the one we named)
/// and the second add then fails the tun setup.
pub fn route_add_already_present(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        // `CreateIpForwardEntry2` and `CreateUnicastIpAddressEntry`.
        const ERROR_OBJECT_ALREADY_EXISTS: i32 = 5010;
        err.raw_os_error() == Some(ERROR_OBJECT_ALREADY_EXISTS)
    }
    #[cfg(not(windows))]
    {
        err.raw_os_error() == Some(libc::EEXIST)
    }
}

/// Windows split defaults: the same four halves as [`split_defaults`], but
/// on-link through the WinTun adapter. WinTun is a layer-3 adapter with no
/// neighbor to resolve, so the routes need no peer next hop (WireGuard for
/// Windows writes them the same way).
pub fn windows_split_defaults(tun: &TunAddress, adapter_index: u32) -> Vec<RouteSpec> {
    split_defaults(tun, adapter_index)
        .into_iter()
        .map(|spec| RouteSpec {
            hop: NextHop::Interface {
                index: adapter_index,
            },
            ..spec
        })
        .collect()
}

/// Addresses assigned to the WinTun adapter: the configured ones as host
/// addresses (`/32`, `/128`). The adapter is layer 3 and every route through
/// it is on-link, so a wider prefix would only add an on-link subnet route
/// and a broadcast address nobody uses.
pub fn windows_adapter_addresses(tun: &TunAddress) -> Vec<(IpAddr, u8)> {
    let mut out = vec![(IpAddr::V4(tun.v4), 32)];
    if let Some(v6) = &tun.v6 {
        out.push((IpAddr::V6(v6.addr), 128));
    }
    out
}

/// Runs `op` until it succeeds, fails with an error `retry` rejects, or has
/// run `attempts` times, sleeping `delay` between runs. Returns the last
/// result. A freshly created adapter's IPv4 or IPv6 interface can appear
/// after the adapter itself, and IP Helper answers `ERROR_NOT_FOUND` until it
/// does.
pub fn retry_while<T>(
    attempts: u32,
    delay: std::time::Duration,
    retry: impl Fn(&io::Error) -> bool,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let mut left = attempts.max(1);
    loop {
        match op() {
            Err(e) if left > 1 && retry(&e) => {
                left -= 1;
                std::thread::sleep(delay);
            }
            other => return other,
        }
    }
}

/// Metric of every route Segue installs on Windows. The effective metric adds
/// the interface metric; the half-routes win on prefix length regardless.
pub const WINDOWS_ROUTE_METRIC: u32 = 0;

/// The fields of one `MIB_IPFORWARD_ROW2` for `CreateIpForwardEntry2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardRow {
    /// Network address: host bits below `prefix` are cleared, which the API
    /// requires of `DestinationPrefix`.
    pub destination: IpAddr,
    pub prefix: u8,
    pub interface: u32,
    /// Unspecified (`0.0.0.0` or `::`) for an on-link route.
    pub next_hop: IpAddr,
    pub metric: u32,
}

/// The forward-table row for `spec`.
pub fn forward_row(spec: &RouteSpec) -> Result<ForwardRow, String> {
    let bits = if spec.destination.is_ipv4() { 32 } else { 128 };
    if spec.prefix > bits {
        return Err(format!(
            "route prefix /{} is too long ({spec})",
            spec.prefix
        ));
    }
    let interface = hop_index(&spec.hop);
    if interface == 0 {
        return Err(format!("route has no interface ({spec})"));
    }
    let next_hop = match &spec.hop {
        NextHop::Gateway { addr, .. } => {
            if addr.is_ipv4() != spec.destination.is_ipv4() {
                return Err(format!("gateway family does not match ({spec})"));
            }
            *addr
        }
        NextHop::Interface { .. } => match spec.destination {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
    };
    Ok(ForwardRow {
        destination: network_of(spec.destination, spec.prefix),
        prefix: spec.prefix,
        interface,
        next_hop,
        metric: WINDOWS_ROUTE_METRIC,
    })
}

fn network_of(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = mask_octets(prefix, 4);
            let mut o = v4.octets();
            for (b, m) in o.iter_mut().zip(mask) {
                *b &= m;
            }
            IpAddr::V4(Ipv4Addr::from(o))
        }
        IpAddr::V6(v6) => {
            let mask = mask_octets(prefix, 16);
            let mut o = v6.octets();
            for (b, m) in o.iter_mut().zip(mask) {
                *b &= m;
            }
            IpAddr::V6(Ipv6Addr::from(o))
        }
    }
}

/// Host routes for `targets` via the physical path of their family.
/// Addresses inside the utun prefix, non-unicast addresses, loopback, and
/// addresses assigned to a local interface (`local`) are skipped: a host
/// route for the utun peer would steal the split-default gateway, and a
/// local address is already reached on its own interface.
/// A target whose family has no physical path is an error (the tunnel would
/// capture the carrier).
pub fn exclusion_routes(
    targets: &[IpAddr],
    v4: Option<&PhysicalPath>,
    v6: Option<&PhysicalPath>,
    tun: &TunAddress,
    local: &BTreeSet<IpAddr>,
) -> Result<Vec<RouteSpec>, String> {
    let mut seen = BTreeSet::new();
    let mut routes = Vec::new();
    for ip in targets {
        if !seen.insert(*ip) || !exit_needs_exclusion(*ip, tun, local) {
            continue;
        }
        let path = match ip {
            IpAddr::V4(_) => v4,
            IpAddr::V6(_) => v6,
        };
        let Some(path) = path else {
            return Err(format!("no physical route for exit {ip}"));
        };
        if path.index == 0 {
            return Err(format!("physical route for {ip} has no interface"));
        }
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        let hop = if path.on_link {
            NextHop::Interface { index: path.index }
        } else {
            if path.gateway.is_ipv4() != ip.is_ipv4() {
                return Err(format!(
                    "physical gateway {} does not match {ip}",
                    path.gateway
                ));
            }
            NextHop::Gateway {
                addr: path.gateway,
                index: path.index,
                scope: true,
            }
        };
        routes.push(RouteSpec {
            destination: *ip,
            prefix,
            hop,
        });
    }
    Ok(routes)
}

fn usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => usable_v4(v4),
        IpAddr::V6(v6) => usable_v6(v6),
    }
}

fn on_tun(ip: IpAddr, tun: &TunAddress) -> bool {
    match ip {
        IpAddr::V4(v4) => in_v4(v4, tun.v4, tun.v4_prefix) || v4 == tun.v4_peer,
        IpAddr::V6(v6) => tun
            .v6
            .as_ref()
            .is_some_and(|n| in_v6(v6, n.addr, n.prefix) || v6 == n.peer),
    }
}

/// Carrier addresses named by outbound JSON, plus relay IPs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitTargets {
    pub ips: Vec<IpAddr>,
    pub names: Vec<String>,
}

pub fn exit_targets(
    outbounds: &std::collections::BTreeMap<String, Value>,
    relays: &[IpAddr],
) -> ExitTargets {
    let mut ips = BTreeSet::new();
    let mut names = BTreeSet::new();
    for spec in outbounds.values() {
        walk(spec, 0, &mut ips, &mut names);
    }
    for ip in relays {
        if usable(*ip) {
            ips.insert(*ip);
        }
    }
    ExitTargets {
        ips: ips.into_iter().collect(),
        names: names.into_iter().collect(),
    }
}

fn walk(v: &Value, depth: u8, ips: &mut BTreeSet<IpAddr>, names: &mut BTreeSet<String>) {
    if depth > 16 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                if k == "address" {
                    if let Some(s) = child.as_str() {
                        take_host(s, ips, names);
                    }
                } else if k == "endpoint" {
                    if let Some(s) = child.as_str() {
                        take_host(host_of_endpoint(s), ips, names);
                    }
                }
                walk(child, depth + 1, ips, names);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk(child, depth + 1, ips, names);
            }
        }
        _ => {}
    }
}

fn take_host(host: &str, ips: &mut BTreeSet<IpAddr>, names: &mut BTreeSet<String>) {
    let host = host.trim();
    if host.is_empty() {
        return;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if usable(ip) {
            ips.insert(ip);
        }
        return;
    }
    if host.bytes().any(|b| b.is_ascii_alphanumeric()) {
        names.insert(host.to_string());
    }
}

fn host_of_endpoint(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("");
    }
    match s.matches(':').count() {
        1 => s.split(':').next().unwrap_or(s),
        _ => s,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteOp {
    Add,
    Delete,
}

/// Darwin route-socket message for `spec`. Fails if the interface index does
/// not fit the 16-bit `rtm_index`.
pub fn encode_route(spec: &RouteSpec, op: RouteOp, seq: i32) -> Result<Vec<u8>, String> {
    let index = u16::try_from(hop_index(&spec.hop))
        .map_err(|_| format!("interface index does not fit a route message ({spec})"))?;
    let mut body = Vec::new();
    push_ip(&mut body, spec.destination);
    match &spec.hop {
        NextHop::Gateway { addr, .. } => push_ip(&mut body, *addr),
        NextHop::Interface { .. } => push_link(&mut body, index),
    }
    push_mask(&mut body, spec.destination, spec.prefix);
    let mut flags = RTF_UP | RTF_STATIC;
    if matches!(spec.hop, NextHop::Gateway { .. }) {
        flags |= RTF_GATEWAY;
    }
    if matches!(
        spec.hop,
        NextHop::Gateway { scope: true, .. } | NextHop::Interface { .. }
    ) {
        flags |= RTF_IFSCOPE;
    }
    let host = matches!(
        (spec.destination, spec.prefix),
        (IpAddr::V4(_), 32) | (IpAddr::V6(_), 128)
    );
    if host {
        flags |= RTF_HOST;
    }
    let typ = match op {
        RouteOp::Add => RTM_ADD,
        RouteOp::Delete => RTM_DELETE,
    };
    Ok(finish(
        typ,
        index,
        flags,
        RTA_DST | RTA_GATEWAY | RTA_NETMASK,
        seq,
        body,
    ))
}

/// `RTM_GET` for `dest`, used to learn the physical gateway before our routes exist.
pub fn encode_get(dest: IpAddr, seq: i32) -> Vec<u8> {
    let mut body = Vec::new();
    push_ip(&mut body, dest);
    finish(RTM_GET, 0, RTF_UP, RTA_DST, seq, body)
}

fn hop_index(hop: &NextHop) -> u32 {
    match hop {
        NextHop::Gateway { index, .. } | NextHop::Interface { index } => *index,
    }
}

fn finish(typ: u8, index: u16, flags: i32, addrs: i32, seq: i32, body: Vec<u8>) -> Vec<u8> {
    let len = HEADER_LEN + body.len();
    let mut msg = vec![0u8; len];
    let len16 = u16::try_from(len).unwrap_or(u16::MAX);
    msg[0..2].copy_from_slice(&len16.to_le_bytes());
    msg[2] = RTM_VERSION;
    msg[3] = typ;
    msg[4..6].copy_from_slice(&index.to_le_bytes());
    msg[8..12].copy_from_slice(&flags.to_le_bytes());
    msg[12..16].copy_from_slice(&addrs.to_le_bytes());
    msg[20..24].copy_from_slice(&seq.to_le_bytes());
    msg[HEADER_LEN..].copy_from_slice(&body);
    msg
}

fn push_ip(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            buf.push(16);
            buf.push(AF_INET);
            buf.extend_from_slice(&[0, 0]);
            buf.extend_from_slice(&v4.octets());
            buf.extend_from_slice(&[0u8; 8]);
        }
        IpAddr::V6(v6) => push_in6(buf, &v6.octets()),
    }
}

fn push_in6(buf: &mut Vec<u8>, addr: &[u8; 16]) {
    buf.push(28);
    buf.push(AF_INET6);
    buf.extend_from_slice(&[0u8; 6]);
    buf.extend_from_slice(addr);
    buf.extend_from_slice(&[0u8; 4]);
}

fn push_link(buf: &mut Vec<u8>, index: u16) {
    buf.push(20);
    buf.push(AF_LINK);
    buf.extend_from_slice(&index.to_le_bytes());
    buf.extend_from_slice(&[0u8; 16]);
}

fn push_mask(buf: &mut Vec<u8>, dest: IpAddr, prefix: u8) {
    match dest {
        IpAddr::V4(_) => {
            let mask = mask_octets(prefix, 4);
            let mut addr = [0u8; 4];
            addr.copy_from_slice(&mask);
            push_ip(buf, IpAddr::V4(Ipv4Addr::from(addr)));
        }
        IpAddr::V6(_) => {
            let mask = mask_octets(prefix, 16);
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&mask);
            push_in6(buf, &addr);
        }
    }
}

fn mask_octets(bits: u8, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, byte) in out.iter_mut().enumerate() {
        let have = bits.saturating_sub((i as u8).saturating_mul(8));
        *byte = if have >= 8 {
            0xff
        } else if have == 0 {
            0
        } else {
            0xff << (8 - have)
        };
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRoute {
    pub typ: u8,
    pub index: u16,
    pub flags: i32,
    pub seq: i32,
    pub pid: i32,
    pub errno: i32,
    pub destination: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub link_index: Option<u16>,
    pub prefix: Option<u8>,
}

pub fn parse_route(buf: &[u8]) -> Option<ParsedRoute> {
    if buf.len() < HEADER_LEN || buf[2] != RTM_VERSION {
        return None;
    }
    let msglen = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if msglen < HEADER_LEN || msglen > buf.len() {
        return None;
    }
    let addrs = i32::from_le_bytes(buf[12..16].try_into().ok()?);
    let mut rest = &buf[HEADER_LEN..msglen];
    let mut parsed = ParsedRoute {
        typ: buf[3],
        index: u16::from_le_bytes([buf[4], buf[5]]),
        flags: i32::from_le_bytes(buf[8..12].try_into().ok()?),
        seq: i32::from_le_bytes(buf[20..24].try_into().ok()?),
        pid: i32::from_le_bytes(buf[16..20].try_into().ok()?),
        errno: i32::from_le_bytes(buf[24..28].try_into().ok()?),
        destination: None,
        gateway: None,
        link_index: None,
        prefix: None,
    };
    for bit in 0..8 {
        if addrs & (1 << bit) == 0 {
            continue;
        }
        let (sa, next) = take_sockaddr(rest)?;
        rest = next;
        match bit {
            0 => parsed.destination = ip_of(sa),
            1 => match ip_of(sa) {
                Some(ip) => parsed.gateway = Some(ip),
                None if sa.len() >= 4 && sa[1] == AF_LINK => {
                    parsed.link_index = Some(u16::from_le_bytes([sa[2], sa[3]]));
                }
                None => {}
            },
            2 => parsed.prefix = mask_prefix(sa, parsed.destination),
            _ => {}
        }
    }
    Some(parsed)
}

/// Whether a raw `PF_ROUTE` message may reflect a physical route, address or
/// interface change that Segue did not write itself.
pub fn pf_route_event_relevant(buf: &[u8], self_pid: i32) -> bool {
    if buf.len() < 4 || buf[2] != RTM_VERSION {
        return false;
    }
    let msglen = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if msglen < 4 || msglen > buf.len() {
        return false;
    }
    match buf[3] {
        // `ifa_msghdr` (20 B) and `if_msghdr` / `if_msghdr2` carry no `rtm_pid`.
        RTM_NEWADDR | RTM_DELADDR | RTM_IFINFO | RTM_IFINFO2 => true,
        RTM_ADD | RTM_DELETE | RTM_CHANGE | RTM_REDIRECT => {
            if msglen < HEADER_LEN {
                return false;
            }
            let Ok(flags_bytes) = buf[8..12].try_into() else {
                return false;
            };
            let Ok(pid_bytes) = buf[16..20].try_into() else {
                return false;
            };
            let flags = i32::from_le_bytes(flags_bytes);
            let pid = i32::from_le_bytes(pid_bytes);
            if self_pid != 0 && pid == self_pid {
                return false;
            }
            (flags & (RTF_LLINFO | RTF_WASCLONED | RTF_MULTICAST)) == 0
        }
        _ => false,
    }
}

/// One row from the OS routing table (`NET_RT_DUMP` on macOS,
/// `GetIpForwardTable2` on Windows), used to find the live physical path while
/// Segue's `/1` split defaults and earlier exclusion host routes are installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RibEntry {
    pub destination: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub index: u32,
    pub metric: u32,
    /// `RTF_IFSCOPE` on Darwin (`false` on Windows).
    pub ifscope: bool,
    /// Tunnel, loopback, or down interface: excluded from physical-path picks
    /// but kept for [`rib_has_route`] presence checks.
    pub excluded_interface: bool,
}

/// Converts a Darwin `NET_RT_DUMP` entry into a [`RibEntry`].
pub fn parsed_to_rib_entry(
    parsed: &ParsedRoute,
    utun_index: u32,
    physical_up_ifs: &BTreeSet<u32>,
) -> Option<RibEntry> {
    const REJECT_FLAGS: i32 = RTF_REJECT
        | RTF_BLACKHOLE
        | RTF_LLINFO
        | RTF_WASCLONED
        | RTF_MULTICAST
        | RTF_CONDEMNED
        | RTF_DEAD;
    if (parsed.flags & RTF_UP) == 0 || (parsed.flags & REJECT_FLAGS) != 0 {
        return None;
    }
    let destination = parsed.destination?;
    if destination.is_multicast() {
        return None;
    }
    let prefix = match parsed.prefix {
        Some(p) => p,
        None if (parsed.flags & RTF_HOST) != 0 => {
            if destination.is_ipv4() {
                32
            } else {
                128
            }
        }
        None => return None,
    };
    let max_bits = if destination.is_ipv4() { 32 } else { 128 };
    if prefix > max_bits {
        return None;
    }
    let index = if parsed.index != 0 {
        u32::from(parsed.index)
    } else {
        u32::from(parsed.link_index.unwrap_or(0))
    };
    if index == 0 {
        return None;
    }
    let gateway = if (parsed.flags & RTF_GATEWAY) != 0 {
        Some(parsed.gateway.filter(|ip| !ip.is_unspecified())?)
    } else {
        None
    };
    let ifscope = (parsed.flags & RTF_IFSCOPE) != 0;
    let excluded_interface = index == utun_index || !physical_up_ifs.contains(&index);
    Some(RibEntry {
        destination: network_of(destination, prefix),
        prefix,
        gateway,
        index,
        metric: 0,
        ifscope,
        excluded_interface,
    })
}

fn prefix_matches(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => in_v4(ip, net, prefix),
        (IpAddr::V6(ip), IpAddr::V6(net)) => in_v6(ip, net, prefix),
        _ => false,
    }
}

fn owned_exclusion_matches(owned: &[RouteSpec], entry: &RibEntry) -> bool {
    // A scoped default is never a host exclusion, and matching it here would
    // hide the system default it copies.
    owned.iter().any(|spec| {
        spec.prefix != 0
            && spec.prefix == entry.prefix
            && hop_index(&spec.hop) == entry.index
            && network_of(spec.destination, spec.prefix)
                == network_of(entry.destination, entry.prefix)
    })
}

/// Best physical route for `dest` in `rib`, ignoring tunnel/down interfaces,
/// Darwin `RTF_IFSCOPE` secondary routes, and Segue's own `owned_exclusions`.
pub fn select_physical_path(
    dest: IpAddr,
    rib: &[RibEntry],
    owned_exclusions: &[RouteSpec],
) -> Option<PhysicalPath> {
    let mut best: Option<&RibEntry> = None;
    for entry in rib {
        if entry.excluded_interface || entry.ifscope || entry.index == 0 {
            continue;
        }
        if entry.destination.is_ipv4() != dest.is_ipv4() {
            continue;
        }
        if let Some(gw) = entry.gateway {
            if gw.is_ipv4() != dest.is_ipv4() {
                continue;
            }
        }
        if !prefix_matches(dest, entry.destination, entry.prefix) {
            continue;
        }
        if owned_exclusion_matches(owned_exclusions, entry) {
            continue;
        }
        let better = match best {
            None => true,
            Some(cur) => {
                entry.prefix > cur.prefix
                    || (entry.prefix == cur.prefix && entry.metric < cur.metric)
            }
        };
        if better {
            best = Some(entry);
        }
    }
    let win = best?;
    let (gateway, on_link) = match win.gateway {
        Some(gw) if !gw.is_unspecified() => (gw, false),
        _ => (dest, true),
    };
    Some(PhysicalPath {
        gateway,
        index: win.index,
        on_link,
    })
}

/// Whether `spec` is currently present in `rib`.
pub fn rib_has_route(rib: &[RibEntry], spec: &RouteSpec) -> bool {
    let want_dest = network_of(spec.destination, spec.prefix);
    // A scoped default (macOS) has the same destination, gateway and index as
    // the system default; only the scope tells them apart.
    let scoped_default =
        spec.prefix == 0 && matches!(spec.hop, NextHop::Gateway { scope: true, .. });
    rib.iter().any(|entry| {
        entry.prefix == spec.prefix
            && (spec.prefix != 0 || entry.ifscope == scoped_default)
            && network_of(entry.destination, entry.prefix) == want_dest
            && match &spec.hop {
                NextHop::Gateway { addr, index, .. } => {
                    entry.index == *index && entry.gateway == Some(*addr)
                }
                NextHop::Interface { index } => entry.index == *index && entry.gateway.is_none(),
            }
    })
}

/// Whether a periodic tick saw a clock jump indicating the machine slept.
///
/// On macOS `Instant` (`CLOCK_UPTIME_RAW`) pauses during system sleep while
/// `SystemTime` advances; on Windows `Instant` (`QueryPerformanceCounter`)
/// advances across S3/Modern Standby while the timer task was suspended.
pub fn woke_from_sleep(
    tick: Duration,
    mono_elapsed: Duration,
    wall_elapsed: Option<Duration>,
) -> bool {
    mono_elapsed > tick + Duration::from_secs(4)
        || wall_elapsed.is_some_and(|w| w > mono_elapsed + Duration::from_secs(3))
}

fn first_exclusion_probe(
    ips: &[IpAddr],
    v4: bool,
    tun: &TunAddress,
    local: &BTreeSet<IpAddr>,
) -> Option<IpAddr> {
    ips.iter()
        .copied()
        .find(|ip| ip.is_ipv4() == v4 && exit_needs_exclusion(*ip, tun, local))
}

fn v4_locals_of(local: &BTreeSet<IpAddr>) -> BTreeSet<Ipv4Addr> {
    local
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(*v4),
            _ => None,
        })
        .collect()
}

// Track renumbering without rebinding every time a temporary address rotates
// on the same SLAAC prefix. Link-local addresses don't identify the uplink.
fn v6_prefixes_of(local: &BTreeSet<IpAddr>) -> BTreeSet<u64> {
    local
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(v6) if usable_v6(*v6) && !v6.is_unicast_link_local() => {
                Some((v6.to_bits() >> 64) as u64)
            }
            _ => None,
        })
        .collect()
}

/// Darwin: an IPv4 default route via the physical gateway, scoped to that
/// interface (`RTF_IFSCOPE`). A socket pinned with `IP_BOUND_IF` to the
/// primary interface (domestic DNS upstreams, direct dials) is looked up in
/// the unscoped table, where the split defaults through the utun win, and
/// `connect` fails with `ENETUNREACH`. This route gives those sockets the
/// physical path. An on-link path has no gateway to point it at.
pub fn scoped_default_v4(path: Option<&PhysicalPath>) -> Option<RouteSpec> {
    let path = path?;
    if path.index == 0 || path.on_link || !path.gateway.is_ipv4() {
        return None;
    }
    Some(RouteSpec {
        destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix: 0,
        hop: NextHop::Gateway {
            addr: path.gateway,
            index: path.index,
            scope: true,
        },
    })
}

fn exclusion_spec(ip: IpAddr, path: &PhysicalPath) -> Option<RouteSpec> {
    if path.index == 0 {
        return None;
    }
    let prefix = if ip.is_ipv4() { 32 } else { 128 };
    let hop = if path.on_link {
        NextHop::Interface { index: path.index }
    } else {
        if path.gateway.is_ipv4() != ip.is_ipv4() {
            return None;
        }
        NextHop::Gateway {
            addr: path.gateway,
            index: path.index,
            scope: true,
        }
    };
    Some(RouteSpec {
        destination: ip,
        prefix,
        hop,
    })
}

/// Result of re-evaluating the physical route table while a TUN session lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Physical paths and local IPv4 addresses are unchanged and all routes are
    /// present in the RIB.
    Unchanged,
    /// No physical default or exit route is up right now. Split defaults stay
    /// on the TUN and [`InterfaceBind`] stays on the previous physical NIC.
    Offline,
    /// Moved to a new physical interface/gateway, recovered from
    /// [`Self::Offline`], repaired missing RIB routes, or woke from sleep onto
    /// an active path.
    Rebound {
        v4_index: u32,
        v6_index: u32,
        note: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteMutation {
    pub remove_exclusions: Vec<RouteSpec>,
    pub add_exclusions: Vec<RouteSpec>,
    pub repair_splits: Vec<RouteSpec>,
    pub desired_exclusions: Vec<RouteSpec>,
    pub v4: Option<PhysicalPath>,
    pub v6: Option<PhysicalPath>,
    pub new_v4_locals: BTreeSet<Ipv4Addr>,
    pub new_v6_prefixes: BTreeSet<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RoutePlan {
    Unchanged,
    Offline,
    Apply(RouteMutation),
}

/// Pure route-following state shared by macOS (`utun`) and Windows (`WinTun`).
pub struct RouteTracker {
    addr: TunAddress,
    target_ips: Vec<IpAddr>,
    protector: Arc<InterfaceBind>,
    splits: Vec<RouteSpec>,
    exclusions: Vec<RouteSpec>,
    current_v4: Option<PhysicalPath>,
    current_v6: Option<PhysicalPath>,
    current_v4_locals: BTreeSet<Ipv4Addr>,
    current_v6_prefixes: BTreeSet<u64>,
    scoped_default: bool,
}

impl RouteTracker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        addr: TunAddress,
        target_ips: Vec<IpAddr>,
        protector: Arc<InterfaceBind>,
        splits: Vec<RouteSpec>,
        exclusions: Vec<RouteSpec>,
        v4: Option<PhysicalPath>,
        v6: Option<PhysicalPath>,
        local: &BTreeSet<IpAddr>,
    ) -> Self {
        Self {
            addr,
            target_ips,
            protector,
            splits,
            exclusions,
            current_v4: v4,
            current_v6: v6,
            current_v4_locals: v4_locals_of(local),
            current_v6_prefixes: v6_prefixes_of(local),
            scoped_default: false,
        }
    }

    /// Keeps a [`scoped_default_v4`] on the current physical path among the
    /// exclusions (macOS).
    pub fn with_scoped_default(mut self) -> Self {
        self.scoped_default = true;
        self
    }

    pub fn exclusions(&self) -> &[RouteSpec] {
        &self.exclusions
    }

    pub fn record_removed(&mut self, spec: &RouteSpec) {
        self.exclusions.retain(|s| s != spec);
    }

    pub fn record_added(&mut self, spec: &RouteSpec) {
        if !self.exclusions.contains(spec) {
            self.exclusions.push(spec.clone());
        }
    }

    pub fn owned_routes(&self) -> Vec<RouteSpec> {
        let mut all = self.exclusions.clone();
        all.extend(self.splits.iter().cloned());
        all
    }

    pub fn plan(
        &mut self,
        local: &BTreeSet<IpAddr>,
        rib: &[RibEntry],
        force_rebind: bool,
    ) -> RoutePlan {
        let v4_probe = first_exclusion_probe(&self.target_ips, true, &self.addr, local)
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let v4 = select_physical_path(v4_probe, rib, &self.exclusions);
        let v6_probe = first_exclusion_probe(&self.target_ips, false, &self.addr, local).unwrap_or(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        );
        let v6 = select_physical_path(v6_probe, rib, &self.exclusions);
        if v4.is_none() && v6.is_none() {
            self.current_v4 = None;
            self.current_v6 = None;
            return RoutePlan::Offline;
        }
        let mut seen = BTreeSet::new();
        let mut desired_exclusions = Vec::new();
        for &ip in &self.target_ips {
            if !seen.insert(ip) || !exit_needs_exclusion(ip, &self.addr, local) {
                continue;
            }
            let fallback = if ip.is_ipv4() {
                v4.as_ref()
            } else {
                v6.as_ref()
            };
            let picked = select_physical_path(ip, rib, &self.exclusions);
            if let Some(path) = picked.as_ref().or(fallback) {
                if let Some(spec) = exclusion_spec(ip, path) {
                    desired_exclusions.push(spec);
                }
            }
        }
        if self.scoped_default {
            desired_exclusions.extend(scoped_default_v4(v4.as_ref()));
        }
        let remove_exclusions: Vec<RouteSpec> = self
            .exclusions
            .iter()
            .filter(|old| !desired_exclusions.contains(old))
            .cloned()
            .collect();
        let add_exclusions: Vec<RouteSpec> = desired_exclusions
            .iter()
            .filter(|want| !self.exclusions.contains(want) || !rib_has_route(rib, want))
            .cloned()
            .collect();
        let repair_splits: Vec<RouteSpec> = self
            .splits
            .iter()
            .filter(|split| !rib_has_route(rib, split))
            .cloned()
            .collect();
        let new_v4_locals = v4_locals_of(local);
        let new_v6_prefixes = v6_prefixes_of(local);
        let path_changed = self.current_v4 != v4 || self.current_v6 != v6;
        let locals_changed = self.current_v4_locals != new_v4_locals
            || (v6.is_some() && self.current_v6_prefixes != new_v6_prefixes);
        if !path_changed
            && !locals_changed
            && remove_exclusions.is_empty()
            && add_exclusions.is_empty()
            && repair_splits.is_empty()
            && !force_rebind
        {
            return RoutePlan::Unchanged;
        }
        RoutePlan::Apply(RouteMutation {
            remove_exclusions,
            add_exclusions,
            repair_splits,
            desired_exclusions,
            v4,
            v6,
            new_v4_locals,
            new_v6_prefixes,
        })
    }

    pub fn commit(&mut self, mutation: RouteMutation) -> RefreshOutcome {
        self.exclusions = mutation.desired_exclusions;
        let v4_index = mutation
            .v4
            .as_ref()
            .map(|p| p.index)
            .or_else(|| mutation.v6.as_ref().map(|p| p.index))
            .unwrap_or_else(|| self.protector.index());
        let v6_index = mutation.v6.as_ref().map(|p| p.index).unwrap_or(v4_index);
        if v4_index != 0 {
            self.protector.set_families(v4_index, v6_index);
        }
        let desc_v4 = match &mutation.v4 {
            Some(p) => format!("v4 if {} via {}", p.index, p.gateway),
            None => "v4 none".to_string(),
        };
        let desc_v6 = match &mutation.v6 {
            Some(p) => format!(", v6 if {} via {}", p.index, p.gateway),
            None => String::new(),
        };
        let note = format!(
            "physical route updated: {desc_v4}{desc_v6} ({} exclusions)",
            self.exclusions.len()
        );
        self.current_v4 = mutation.v4;
        self.current_v6 = mutation.v6;
        self.current_v4_locals = mutation.new_v4_locals;
        self.current_v6_prefixes = mutation.new_v6_prefixes;
        RefreshOutcome::Rebound {
            v4_index,
            v6_index,
            note,
        }
    }
}

fn take_sockaddr(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.is_empty() {
        return None;
    }
    let len = buf[0] as usize;
    let n = if len == 0 { 4 } else { (len + 3) & !3 };
    if buf.len() < n || (len > 0 && len > buf.len()) {
        return None;
    }
    let sa_len = if len == 0 { n } else { len };
    Some((&buf[..sa_len], &buf[n..]))
}

fn ip_of(sa: &[u8]) -> Option<IpAddr> {
    if sa.len() >= 8 && sa[1] == AF_INET {
        let mut o = [0u8; 4];
        o.copy_from_slice(&sa[4..8]);
        return Some(IpAddr::V4(Ipv4Addr::from(o)));
    }
    if sa.len() >= 24 && sa[1] == AF_INET6 {
        let mut o = [0u8; 16];
        o.copy_from_slice(&sa[8..24]);
        return Some(IpAddr::V6(Ipv6Addr::from(o)));
    }
    None
}

fn mask_prefix(sa: &[u8], dest: Option<IpAddr>) -> Option<u8> {
    if sa.is_empty() {
        return None;
    }
    if sa[0] == 0 {
        return Some(0);
    }
    let (offset, max_len) = if sa.len() >= 2 && sa[1] == AF_INET {
        (4, 4)
    } else if sa.len() >= 2 && sa[1] == AF_INET6 {
        (8, 16)
    } else {
        match dest? {
            IpAddr::V4(_) => (4, 4),
            IpAddr::V6(_) => (8, 16),
        }
    };
    if sa.len() <= offset {
        return Some(0);
    }
    let octets = &sa[offset..sa.len().min(offset + max_len)];
    let mut bits = 0u8;
    for byte in octets {
        if *byte == 0xff {
            bits = bits.saturating_add(8);
            continue;
        }
        bits = bits.saturating_add(byte.leading_ones() as u8);
        break;
    }
    Some(bits)
}

/// `_IOW('i', num, len)` from Darwin `sys/ioccom.h`.
pub fn ioc_in(group: u8, num: u8, len: usize) -> u64 {
    let len = (len as u64) & 0x1fff;
    0x8000_0000 | (len << 16) | (u64::from(group) << 8) | u64::from(num)
}

/// Binds `fd` to interface `index` (`IP_BOUND_IF` / `IPV6_BOUND_IF`).
/// Index 0 leaves the socket alone. Off macOS this is an error for a non-zero
/// index: a silent no-op would route the carrier back into the utun.
#[cfg(unix)]
pub fn bind_fd_to_interface(fd: RawFd, index: u32) -> io::Result<()> {
    bind_fd_to_interfaces(fd, index, index)
}

/// Like [`bind_fd_to_interface`], choosing `v6_index` for an `AF_INET6` socket
/// and `v4_index` otherwise.
#[cfg(unix)]
pub fn bind_fd_to_interfaces(fd: RawFd, v4_index: u32, v6_index: u32) -> io::Result<()> {
    if v4_index == 0 && v6_index == 0 {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        sys::bind_fd_families(fd, v4_index, v6_index)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IP_BOUND_IF is macOS-only",
        ))
    }
}

/// Socket protector that pins every dial the transport opens to the active
/// physical interface.
///
/// The indices are atomic so route changes can re-pin live `TransportDialer`,
/// QUIC, Hysteria and WireGuard instances in place without rebuilding the
/// engine. Loopback next hops are left unbound: `IP_BOUND_IF` on the physical
/// NIC has no route to `127.0.0.0/8` or `::1`, so a local exit (a SOCKS server
/// on `127.0.0.1`) would never complete its handshake.
pub struct InterfaceBind {
    v4_index: AtomicU32,
    v6_index: AtomicU32,
}

/// `127.0.0.0/8`, `::1`, and an IPv4-mapped loopback.
pub(crate) fn destination_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

impl InterfaceBind {
    pub fn new(index: u32) -> Self {
        Self::with_families(index, index)
    }

    pub fn with_families(v4_index: u32, v6_index: u32) -> Self {
        let v6 = if v6_index != 0 { v6_index } else { v4_index };
        let v4 = if v4_index != 0 { v4_index } else { v6 };
        Self {
            v4_index: AtomicU32::new(v4),
            v6_index: AtomicU32::new(v6),
        }
    }

    pub fn index(&self) -> u32 {
        let v4 = self.v4_index.load(Ordering::Acquire);
        if v4 != 0 {
            v4
        } else {
            self.v6_index.load(Ordering::Acquire)
        }
    }

    pub fn v6_index(&self) -> u32 {
        let v6 = self.v6_index.load(Ordering::Acquire);
        if v6 != 0 {
            v6
        } else {
            self.v4_index.load(Ordering::Acquire)
        }
    }

    pub fn set_index(&self, index: u32) {
        self.set_families(index, index);
    }

    pub fn set_families(&self, v4_index: u32, v6_index: u32) {
        let v6 = if v6_index != 0 { v6_index } else { v4_index };
        let v4 = if v4_index != 0 { v4_index } else { v6 };
        self.v4_index.store(v4, Ordering::Release);
        self.v6_index.store(v6, Ordering::Release);
    }
}

impl SocketProtector for InterfaceBind {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        let v4 = self.index();
        let v6 = self.v6_index();
        #[cfg(unix)]
        {
            bind_fd_to_interfaces(socket.raw() as RawFd, v4, v6)
        }
        #[cfg(windows)]
        {
            segue_transport::bind_socket_to_interfaces(
                socket.raw() as std::os::windows::io::RawSocket,
                v4,
                v6,
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (socket, v4, v6);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interface binding needs macOS or Windows",
            ))
        }
    }

    fn protects_destination(&self, dest: IpAddr) -> bool {
        !destination_is_loopback(dest)
    }
}

/// Async subscription to OS route, address and interface changes (`PF_ROUTE` on
/// macOS, `NotifyRouteChange2` + `NotifyIpInterfaceChange` on Windows).
pub struct RouteWatch {
    #[cfg(target_os = "macos")]
    inner: sys::RouteWatcher,
    #[cfg(windows)]
    inner: win::RouteWatcher,
    #[cfg(not(any(target_os = "macos", windows)))]
    _priv: (),
}

impl RouteWatch {
    pub async fn changed(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "macos", windows))]
        {
            self.inner.changed().await
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            std::future::pending::<io::Result<()>>().await
        }
    }

    pub fn drain(&mut self) {
        #[cfg(any(target_os = "macos", windows))]
        self.inner.drain();
    }
}

/// A brought-up utun. Drop removes routes and closes the descriptor, in that
/// order, so a setup error or a panic does not leave the split defaults behind.
pub struct TunSession {
    name: Option<String>,
    index: u32,
    protector: Option<Arc<InterfaceBind>>,
    notes: Vec<String>,
    #[cfg(target_os = "macos")]
    live: Option<sys::LiveTun>,
    #[cfg(windows)]
    live: Option<win::LiveTun>,
}

impl TunSession {
    /// No tun section: socks only, on every OS.
    pub fn inactive() -> Self {
        Self {
            name: None,
            index: 0,
            protector: None,
            notes: Vec::new(),
            #[cfg(any(target_os = "macos", windows))]
            live: None,
        }
    }

    pub fn prepare(
        addr: Option<&TunAddress>,
        outbounds: &std::collections::BTreeMap<String, Value>,
        relays: &[IpAddr],
    ) -> Result<Self, String> {
        let Some(addr) = addr else {
            return Ok(Self::inactive());
        };
        #[cfg(target_os = "macos")]
        {
            sys::bring_up(addr, outbounds, relays)
        }
        #[cfg(windows)]
        {
            win::bring_up(addr, outbounds, relays)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = (addr, outbounds, relays);
            Err("tun mode needs macOS or Windows".into())
        }
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Interface index for `IP_BOUND_IF` / `IP_UNICAST_IF`: the active physical
    /// NIC, never the utun. Zero when tun mode is off.
    pub fn interface_index(&self) -> u32 {
        self.protector.as_ref().map_or(self.index, |p| p.index())
    }

    /// Interface index for `IPV6_BOUND_IF` / `IPV6_UNICAST_IF`. Zero when tun
    /// mode is off.
    pub fn v6_interface_index(&self) -> u32 {
        self.protector.as_ref().map_or(self.index, |p| p.v6_index())
    }

    pub fn protector(&self) -> Option<Arc<dyn SocketProtector>> {
        self.protector
            .clone()
            .map(|p| p as Arc<dyn SocketProtector>)
    }

    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Borrowed utun descriptor, still owned here. `None` when tun is off.
    pub fn raw_fd(&self) -> Option<std::os::raw::c_int> {
        #[cfg(target_os = "macos")]
        {
            self.live.as_ref().and_then(|l| l.raw_fd())
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    /// The WinTun session the packet pump reads and writes. `None` when tun
    /// is off.
    #[cfg(windows)]
    pub fn wintun(&self) -> Option<Arc<segue_wintun::Session>> {
        self.live.as_ref().and_then(|l| l.session())
    }

    /// The WinTun adapter's `NET_LUID` while it is open. `None` elsewhere.
    pub fn luid(&self) -> Option<u64> {
        #[cfg(windows)]
        {
            self.live.as_ref().and_then(|l| l.luid())
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Opens an OS route/interface watcher when tun mode is active.
    pub fn watch(&self) -> io::Result<Option<RouteWatch>> {
        #[cfg(target_os = "macos")]
        {
            match &self.live {
                Some(live) if live.tracks_routes() => Ok(Some(RouteWatch {
                    inner: sys::RouteWatcher::open()?,
                })),
                _ => Ok(None),
            }
        }
        #[cfg(windows)]
        {
            match &self.live {
                Some(live) => match live.watch()? {
                    Some(inner) => Ok(Some(RouteWatch { inner })),
                    None => Ok(None),
                },
                None => Ok(None),
            }
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Ok(None)
        }
    }

    /// Re-evaluates the OS routing table and moves exit exclusions plus
    /// [`InterfaceBind`] if the physical interface or gateway changed, or if
    /// `force_rebind` (wake from sleep) was requested.
    pub fn refresh(&mut self, force_rebind: bool) -> io::Result<RefreshOutcome> {
        #[cfg(any(target_os = "macos", windows))]
        {
            if let Some(live) = self.live.as_mut() {
                let outcome = live.refresh(force_rebind)?;
                if let RefreshOutcome::Rebound { v4_index, .. } = &outcome {
                    if *v4_index != 0 {
                        self.index = *v4_index;
                    }
                }
                return Ok(outcome);
            }
        }
        let _ = force_rebind;
        Ok(RefreshOutcome::Unchanged)
    }

    /// Delete routes, then close the utun (macOS) or end the WinTun session
    /// and close the adapter (Windows). Safe to call more than once.
    pub fn shutdown(&mut self) {
        #[cfg(any(target_os = "macos", windows))]
        if let Some(live) = self.live.as_mut() {
            live.shutdown();
        }
    }
}

impl Drop for TunSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(any(windows, test))]
#[path = "windows_routes.rs"]
mod windows_routes;

#[cfg(windows)]
#[path = "tun_windows.rs"]
mod win;

#[cfg(target_os = "macos")]
mod sys {
    use std::collections::BTreeSet;
    use std::ffi::{CStr, CString};
    use std::io::{self, ErrorKind};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::unix::AsyncFd;

    use super::{
        encode_get, encode_route, exclusion_routes, exit_targets, ioc_in, parse_route,
        parsed_to_rib_entry, pf_route_event_relevant, split_defaults, ExitTargets, InterfaceBind,
        PhysicalPath, RefreshOutcome, RibEntry, RouteOp, RoutePlan, RouteSpec, RouteTracker,
        TunAddress, TunSession,
    };

    const UTUN_CONTROL: &[u8] = b"com.apple.net.utun_control";
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    /// Darwin `SO_DOMAIN` (`sys/socket.h`). Not in the libc crate we build with.
    const SO_DOMAIN: libc::c_int = 0x1010;
    const IP_BOUND_IF: libc::c_int = 25;
    const IPV6_BOUND_IF: libc::c_int = 125;
    const IN6_IFF_NODAD: u32 = 0x0020;
    const IN6_IFF_SECURED: u32 = 0x0400;

    pub struct RouteWatcher {
        fd: AsyncFd<OwnedFd>,
        pid: i32,
    }

    impl RouteWatcher {
        pub fn open() -> io::Result<Self> {
            let sock = route_socket()?;
            set_nonblocking(sock.as_raw_fd())?;
            let off: libc::c_int = 0;
            // SAFETY: `off` is a valid c_int; failure is non-fatal (own-PID
            // filtering below still ignores Segue's own route writes).
            unsafe {
                let _ = libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_USELOOPBACK,
                    (&off as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            // SAFETY: getpid is a pure read of this process's ID.
            let pid = unsafe { libc::getpid() };
            // SAFETY: `OwnedFd` owns the route socket exclusively and closes it
            // only after `AsyncFd` deregisters it on drop.
            let fd = unsafe { AsyncFd::register(sock) }?;
            Ok(Self { fd, pid })
        }

        pub async fn changed(&mut self) -> io::Result<()> {
            let pid = self.pid;
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| drain_route_socket(inner.get_ref().as_raw_fd(), pid)) {
                    Ok(Ok(true)) => return Ok(()),
                    Ok(Ok(false)) => continue,
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            }
        }

        pub fn drain(&mut self) {
            let _ = drain_route_socket(self.fd.get_ref().as_raw_fd(), self.pid);
        }
    }

    fn drain_route_socket(fd: RawFd, self_pid: i32) -> io::Result<bool> {
        let mut buf = [0u8; 2048];
        let mut relevant = false;
        let mut read_any = false;
        loop {
            // SAFETY: `buf` is writable for its full length.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                read_any = true;
                if pf_route_event_relevant(&buf[..n as usize], self_pid) {
                    relevant = true;
                }
                continue;
            }
            if n == 0 {
                return Ok(relevant);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                // Overflowed kernel route-socket buffer: messages were dropped,
                // so force a full RIB rescan after draining what remains.
                Some(libc::ENOBUFS) => {
                    read_any = true;
                    relevant = true;
                    continue;
                }
                Some(c) if c == libc::EAGAIN || c == libc::EWOULDBLOCK => {
                    if !read_any {
                        return Err(io::Error::from(ErrorKind::WouldBlock));
                    }
                    return Ok(relevant);
                }
                _ => return Err(err),
            }
        }
    }

    pub struct LiveTun {
        fd: Option<OwnedFd>,
        /// utun name for `SIOCIFDESTROY`. Empty for a test fd that is not a utun.
        name: String,
        utun_index: u32,
        routes: Vec<RouteSpec>,
        tracker: Option<RouteTracker>,
    }

    impl LiveTun {
        pub fn raw_fd(&self) -> Option<RawFd> {
            self.fd.as_ref().map(|fd| fd.as_raw_fd())
        }

        pub fn tracks_routes(&self) -> bool {
            self.tracker.is_some()
        }

        pub fn refresh(&mut self, force_rebind: bool) -> io::Result<RefreshOutcome> {
            let Some(tracker) = self.tracker.as_mut() else {
                return Ok(RefreshOutcome::Unchanged);
            };
            let (local, physical_up) = interface_state(self.utun_index)?;
            let rib = dump_rib(self.utun_index, &physical_up)?;
            match tracker.plan(&local, &rib, force_rebind) {
                RoutePlan::Unchanged => Ok(RefreshOutcome::Unchanged),
                RoutePlan::Offline => Ok(RefreshOutcome::Offline),
                RoutePlan::Apply(mutation) => {
                    // Delete superseded exclusions before adding replacements so
                    // a gateway change on the same interface does not hit EEXIST.
                    for old in &mutation.remove_exclusions {
                        match write_route(old, RouteOp::Delete) {
                            Ok(()) => tracker.record_removed(old),
                            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                                tracker.record_removed(old);
                            }
                            Err(e) => {
                                self.routes = tracker.owned_routes();
                                return Err(io_fail(
                                    "route",
                                    &format!("write RTM_DELETE {old}"),
                                    e,
                                ));
                            }
                        }
                    }
                    for add in &mutation.add_exclusions {
                        match write_route(add, RouteOp::Add) {
                            Ok(()) => tracker.record_added(add),
                            Err(e) if super::route_add_already_present(&e) => {
                                tracker.record_added(add);
                            }
                            Err(e) => {
                                self.routes = tracker.owned_routes();
                                if e.raw_os_error().is_none() {
                                    return Err(e);
                                }
                                return Err(io_fail("route", &format!("write RTM_ADD {add}"), e));
                            }
                        }
                    }
                    for split in &mutation.repair_splits {
                        match write_route(split, RouteOp::Add) {
                            Ok(()) => {}
                            Err(e) if super::route_add_already_present(&e) => {}
                            Err(e) => {
                                self.routes = tracker.owned_routes();
                                if e.raw_os_error().is_none() {
                                    return Err(e);
                                }
                                return Err(io_fail("route", &format!("write RTM_ADD {split}"), e));
                            }
                        }
                    }
                    let outcome = tracker.commit(mutation);
                    self.routes = tracker.owned_routes();
                    Ok(outcome)
                }
            }
        }

        pub fn shutdown(&mut self) {
            self.tracker = None;
            // Routes first. They point at this utun; a split default left
            // behind blackholes the host until something else deletes it.
            let routes = std::mem::take(&mut self.routes);
            for spec in routes.into_iter().rev() {
                if let Err(e) = write_route(&spec, RouteOp::Delete) {
                    if e.raw_os_error() == Some(libc::ESRCH) {
                        continue;
                    }
                    let shown = if e.raw_os_error().is_some() {
                        io_fail("route", &format!("write RTM_DELETE {spec}"), e).to_string()
                    } else {
                        e.to_string()
                    };
                    eprintln!("segue-kernel: {shown}");
                }
            }
            // The packet runtime (`TunFdClosePolicy::Borrowed`) holds a
            // duplicate of this control socket and does not close the
            // caller's descriptor. The caller stops that runtime first, so
            // this close is the last reference, and the utun disappears with
            // it. SIGKILL never reaches this function: the kernel closes
            // whatever fds the process still holds, which is the only
            // teardown a killed process gets.
            if let Some(fd) = self.fd.take() {
                close_control(fd);
            }
            // Closing the control fd is what destroys a utun. `SIOCIFDESTROY`
            // covers a graceful stop whose last close did not tear the
            // interface down. It cannot run after SIGKILL.
            if !self.name.is_empty() {
                if let Err(e) = destroy_interface(&self.name) {
                    if e.raw_os_error() != Some(libc::ENXIO)
                        && e.raw_os_error() != Some(libc::EINVAL)
                    {
                        eprintln!("segue-kernel: destroy {}: {e}", self.name);
                    }
                }
                self.name.clear();
            }
        }
    }

    /// One `close`. Not retried: after `EINTR` the descriptor's state is
    /// unspecified, and a second close can hit a number the kernel has reused.
    fn close_control(fd: OwnedFd) {
        use std::os::fd::IntoRawFd;
        let raw = fd.into_raw_fd();
        // SAFETY: `raw` is the control descriptor this `OwnedFd` owned.
        let rc = unsafe { libc::close(raw) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EBADF) {
                eprintln!("segue-kernel: close utun: {err}");
            }
        }
    }

    fn destroy_interface(name: &str) -> io::Result<()> {
        let sock = inet_socket(libc::AF_INET)?;
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        set_ifr_name(&mut ifr.ifr_name, name)?;
        ioctl(sock.as_raw_fd(), libc::SIOCIFDESTROY, &mut ifr)
    }

    fn io_fail(step: &str, command: &str, err: io::Error) -> io::Error {
        let text = match err.raw_os_error() {
            Some(errno) => format!("{step}: {command}: {err} (errno {errno})"),
            None => format!("{step}: {command}: {err}"),
        };
        io::Error::new(err.kind(), text)
    }

    fn last_fail(step: &str, command: &str) -> io::Error {
        io_fail(step, command, io::Error::last_os_error())
    }

    /// Unicast addresses assigned to local interfaces, plus indices of non-tunnel
    /// interfaces that are currently `IFF_UP`.
    fn interface_state(utun_index: u32) -> io::Result<(BTreeSet<IpAddr>, BTreeSet<u32>)> {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `head` is a local out-pointer. `freeifaddrs` releases the list.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(last_fail("local addresses", "getifaddrs"));
        }
        let mut addrs = BTreeSet::new();
        let mut up_ifs = BTreeSet::new();
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: this node came from getifaddrs and the list is not freed yet.
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() {
                // SAFETY: `ifa_addr` is non-null. The family is read before any
                // wider view of the sockaddr.
                let sa = unsafe { &*ifa.ifa_addr };
                let family = sa.sa_family;
                if family == libc::AF_INET as libc::sa_family_t {
                    let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_unspecified() {
                        addrs.insert(IpAddr::V4(ip));
                    }
                } else if family == libc::AF_INET6 as libc::sa_family_t {
                    let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if !ip.is_unspecified() {
                        addrs.insert(IpAddr::V6(ip));
                    }
                } else if family == libc::AF_LINK as libc::sa_family_t
                    && (ifa.ifa_flags & libc::IFF_UP as u32) != 0
                    && (ifa.ifa_flags & libc::IFF_LOOPBACK as u32) == 0
                    && !ifa.ifa_name.is_null()
                {
                    // SAFETY: `ifa_name` on a getifaddrs node is a valid C string.
                    let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
                    if !tunnel_name(&name) {
                        let idx = if sa.sa_len >= 4 {
                            // SAFETY: `sa_len >= 4` covers `sdl_index` at bytes 2..4.
                            let raw =
                                unsafe { std::slice::from_raw_parts(ifa.ifa_addr.cast::<u8>(), 4) };
                            u32::from(u16::from_le_bytes([raw[2], raw[3]]))
                        } else {
                            // SAFETY: `ifa_name` is a NUL-terminated string.
                            unsafe { libc::if_nametoindex(ifa.ifa_name) }
                        };
                        if idx != 0 && idx != utun_index {
                            up_ifs.insert(idx);
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        // SAFETY: `head` is the list getifaddrs returned above.
        unsafe { libc::freeifaddrs(head) };
        Ok((addrs, up_ifs))
    }

    fn interface_addresses() -> io::Result<BTreeSet<IpAddr>> {
        interface_state(0).map(|(addrs, _)| addrs)
    }

    fn dump_rib(utun_index: u32, physical_up_ifs: &BTreeSet<u32>) -> io::Result<Vec<RibEntry>> {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
        let mut raw = Vec::new();
        for attempt in 0..3 {
            let mut needed: libc::size_t = 0;
            // SAFETY: null oldp queries the current RIB byte size into `needed`.
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    std::ptr::null_mut(),
                    &mut needed,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc < 0 {
                return Err(last_fail("rib dump", "sysctl NET_RT_DUMP size"));
            }
            let alloc = needed.saturating_add(needed / 4).saturating_add(4096);
            raw.resize(alloc, 0u8);
            let mut len = raw.len() as libc::size_t;
            // SAFETY: `raw` is writable for `len` bytes.
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    raw.as_mut_ptr().cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 {
                raw.truncate(len);
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOMEM) && attempt < 2 {
                continue;
            }
            return Err(io_fail("rib dump", "sysctl NET_RT_DUMP", err));
        }
        let mut entries = Vec::new();
        let mut offset = 0usize;
        while offset + super::HEADER_LEN <= raw.len() {
            let msglen = u16::from_le_bytes([raw[offset], raw[offset + 1]]) as usize;
            if msglen < super::HEADER_LEN || offset + msglen > raw.len() {
                break;
            }
            if let Some(parsed) = parse_route(&raw[offset..offset + msglen]) {
                if let Some(entry) = parsed_to_rib_entry(&parsed, utun_index, physical_up_ifs) {
                    entries.push(entry);
                }
            }
            offset += msglen;
        }
        Ok(entries)
    }

    struct Configured {
        routes: Vec<RouteSpec>,
        notes: Vec<String>,
        v4_path: PhysicalPath,
        v6_path: Option<PhysicalPath>,
        target_ips: Vec<IpAddr>,
        exclusions: Vec<RouteSpec>,
        splits: Vec<RouteSpec>,
        local: BTreeSet<IpAddr>,
    }

    pub fn bring_up(
        addr: &TunAddress,
        outbounds: &std::collections::BTreeMap<String, serde_json::Value>,
        relays: &[IpAddr],
    ) -> Result<TunSession, String> {
        let (fd, name, index) = open_utun().map_err(|e| e.to_string())?;
        let result = configure(&fd, &name, index, addr, outbounds, relays);
        match result {
            Ok(cfg) => {
                let physical = cfg.v4_path.index;
                let v6_physical = cfg.v6_path.as_ref().map_or(physical, |p| p.index);
                let protector = Arc::new(InterfaceBind::with_families(physical, v6_physical));
                let tracker = RouteTracker::new(
                    addr.clone(),
                    cfg.target_ips,
                    protector.clone(),
                    cfg.splits,
                    cfg.exclusions,
                    Some(cfg.v4_path),
                    cfg.v6_path,
                    &cfg.local,
                )
                .with_scoped_default();
                Ok(TunSession {
                    name: Some(name.clone()),
                    // The index callers bind to is the physical NIC, not the utun.
                    index: physical,
                    protector: Some(protector),
                    notes: cfg.notes,
                    live: Some(LiveTun {
                        fd: Some(fd),
                        name,
                        utun_index: index,
                        routes: cfg.routes,
                        tracker: Some(tracker),
                    }),
                })
            }
            Err(e) => {
                drop(fd);
                Err(e)
            }
        }
    }

    fn configure(
        _fd: &OwnedFd,
        name: &str,
        index: u32,
        addr: &TunAddress,
        outbounds: &std::collections::BTreeMap<String, serde_json::Value>,
        relays: &[IpAddr],
    ) -> Result<Configured, String> {
        set_mtu(name, addr.mtu).map_err(|e| e.to_string())?;
        set_v4(name, addr).map_err(|e| e.to_string())?;
        if let Some(v6) = &addr.v6 {
            set_v6(name, v6).map_err(|e| e.to_string())?;
        }
        let local = interface_addresses().map_err(|e| e.to_string())?;
        let targets = resolve_targets(exit_targets(outbounds, relays));
        // A local alias is not the default route. Probing it reports lo0 or
        // the interface route and then either refuses to start or tries to
        // re-add that route.
        let v4_probe = exclusion_probe(&targets.ips, true, addr, &local)
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let v4 = probe(v4_probe).map_err(|e| e.to_string())?;
        if tunnel_name(&v4.name) {
            return Err(format!(
                "default route is already on {} ({}); disconnect it before starting the utun",
                v4.name, v4_probe
            ));
        }
        let v6_needed = targets
            .ips
            .iter()
            .any(|ip| ip.is_ipv6() && super::exit_needs_exclusion(*ip, addr, &local));
        let v6_probe = exclusion_probe(&targets.ips, false, addr, &local)
            .unwrap_or(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()));
        let v6 = match probe(v6_probe) {
            Ok(path) if !tunnel_name(&path.name) => Some(path),
            Ok(path) => {
                return Err(format!(
                    "IPv6 default route is already on {} ({})",
                    path.name, v6_probe
                ));
            }
            Err(e) => {
                if v6_needed {
                    return Err(e.to_string());
                }
                None
            }
        };
        let mut notes = vec![format!(
            "utun {name} index {index} mtu {}, physical {} via {} (if {})",
            addr.mtu, v4.name, v4.path.gateway, v4.path.index
        )];
        if let Some(v6) = &v6 {
            notes.push(format!(
                "physical v6 {} via {} (if {})",
                v6.name, v6.path.gateway, v6.path.index
            ));
        } else if addr.v6.is_some() {
            notes.push(
                "no IPv6 physical gateway; v6 split routes still capture ::/1 and 8000::/1".into(),
            );
        }
        for ip in &targets.ips {
            if super::assigned_locally(*ip, &local) {
                notes.push(format!(
                    "exit {ip} is assigned to a local interface; no exclusion route"
                ));
            } else if super::destination_is_loopback(*ip) {
                notes.push(format!("exit {ip} is loopback; no exclusion route"));
            }
        }
        let mut exclusions = exclusion_routes(
            &targets.ips,
            Some(&v4.path),
            v6.as_ref().map(|p| &p.path),
            addr,
            &local,
        )?;
        exclusions.extend(super::scoped_default_v4(Some(&v4.path)));
        let splits = split_defaults(addr, index);
        let mut specs = exclusions.clone();
        specs.extend(splits.iter().cloned());
        let installed = install(&specs, &mut notes).map_err(|e| e.to_string())?;
        notes.push(format!("installed {} routes", installed.len()));
        Ok(Configured {
            routes: installed,
            notes,
            v4_path: v4.path,
            v6_path: v6.map(|p| p.path),
            target_ips: targets.ips,
            exclusions,
            splits,
            local,
        })
    }

    /// First address of `v4`'s family that still needs an exclusion route.
    fn exclusion_probe(
        ips: &[IpAddr],
        v4: bool,
        tun: &TunAddress,
        local: &std::collections::BTreeSet<IpAddr>,
    ) -> Option<IpAddr> {
        ips.iter()
            .copied()
            .find(|ip| ip.is_ipv4() == v4 && super::exit_needs_exclusion(*ip, tun, local))
    }

    fn tunnel_name(name: &str) -> bool {
        let n = name.as_bytes();
        let starts = |p: &[u8]| n.len() >= p.len() && n[..p.len()].eq_ignore_ascii_case(p);
        starts(b"utun") || starts(b"ipsec") || starts(b"ppp") || name == "lo0"
    }

    fn resolve_targets(mut targets: ExitTargets) -> ExitTargets {
        for name in &targets.names {
            match (name.as_str(), 0u16).to_socket_addrs_note() {
                Ok(ips) => targets.ips.extend(ips),
                Err(e) => eprintln!("segue-kernel: resolve {name}: {e}"),
            }
        }
        targets.names.clear();
        targets.ips.sort();
        targets.ips.dedup();
        targets
    }

    trait ResolveNote {
        fn to_socket_addrs_note(&self) -> io::Result<Vec<IpAddr>>;
    }

    impl ResolveNote for (&str, u16) {
        fn to_socket_addrs_note(&self) -> io::Result<Vec<IpAddr>> {
            use std::net::ToSocketAddrs;
            Ok(self
                .to_socket_addrs()?
                .map(|sa| sa.ip())
                .filter(|ip| super::usable(*ip))
                .collect())
        }
    }

    struct FoundPath {
        path: PhysicalPath,
        name: String,
    }

    fn probe(dest: IpAddr) -> io::Result<FoundPath> {
        let step = format!("physical route for {dest}");
        let sock = route_socket().map_err(|e| io_fail(&step, "socket PF_ROUTE", e))?;
        let msg = encode_get(dest, 1);
        write_all(sock.as_raw_fd(), &msg).map_err(|e| io_fail(&step, "write RTM_GET", e))?;
        set_recv_timeout(sock.as_raw_fd(), Duration::from_secs(2))
            .map_err(|e| io_fail(&step, "setsockopt SO_RCVTIMEO", e))?;
        let mut buf = vec![0u8; 2048];
        // SAFETY: getpid is a pure read of the process id.
        let pid = unsafe { libc::getpid() };
        let started = std::time::Instant::now();
        loop {
            if started.elapsed() > Duration::from_secs(2) {
                return Err(io_fail(
                    &step,
                    "read RTM_GET",
                    io::Error::new(ErrorKind::TimedOut, "timed out"),
                ));
            }
            let n = read_fd(sock.as_raw_fd(), &mut buf)
                .map_err(|e| io_fail(&step, "read RTM_GET", e))?;
            let Some(parsed) = parse_route(&buf[..n]) else {
                continue;
            };
            if parsed.seq != 1 || parsed.pid != pid {
                continue;
            }
            if parsed.errno != 0 {
                return Err(io_fail(
                    &step,
                    "RTM_GET",
                    io::Error::from_raw_os_error(parsed.errno),
                ));
            }
            let index = parsed.index as u32;
            if index == 0 {
                return Err(io_fail(
                    &step,
                    "RTM_GET",
                    io::Error::other("returned no interface"),
                ));
            }
            let name = if_name(index).map_err(|e| io_fail(&step, "if_indextoname", e))?;
            let (gateway, on_link) = if let Some(gw) = parsed.gateway {
                if gw.is_unspecified() {
                    (dest, true)
                } else {
                    (gw, false)
                }
            } else if parsed.link_index.is_some() {
                (dest, true)
            } else {
                return Err(io_fail(
                    &step,
                    "RTM_GET",
                    io::Error::other("returned no gateway"),
                ));
            };
            return Ok(FoundPath {
                path: PhysicalPath {
                    gateway,
                    index,
                    on_link,
                },
                name,
            });
        }
    }

    /// Routes this process installed. An `EEXIST` route is adopted so shutdown
    /// removes it, but a later failure does not delete it: it was already there.
    fn install(
        specs: &[super::RouteSpec],
        notes: &mut Vec<String>,
    ) -> io::Result<Vec<super::RouteSpec>> {
        let mut owned = Vec::new();
        let mut created = Vec::new();
        for spec in specs {
            match write_route(spec, RouteOp::Add) {
                Ok(()) => {
                    owned.push(spec.clone());
                    created.push(spec.clone());
                }
                Err(e) if super::route_add_already_present(&e) => {
                    notes.push(format!("route already exists, kept: {spec}"));
                    owned.push(spec.clone());
                }
                Err(e) => {
                    for added in created.iter().rev() {
                        let _ = write_route(added, RouteOp::Delete);
                    }
                    // Socket and encode failures are already described and no
                    // longer carry a raw errno. The write's errno is still raw
                    // so EEXIST could be recognized above.
                    if e.raw_os_error().is_none() {
                        return Err(e);
                    }
                    return Err(io_fail("route", &format!("write RTM_ADD {spec}"), e));
                }
            }
        }
        Ok(owned)
    }

    fn write_route(spec: &super::RouteSpec, op: RouteOp) -> io::Result<()> {
        let msg = encode_route(spec, op, 1)
            .map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("route: encode: {e}")))?;
        let sock = route_socket().map_err(|e| io_fail("route", "socket PF_ROUTE", e))?;
        // Raw write error: callers treat EEXIST as success and need the errno.
        write_all(sock.as_raw_fd(), &msg)
    }

    fn route_socket() -> io::Result<OwnedFd> {
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socket() just returned this descriptor, and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        set_cloexec(fd.as_raw_fd())?;
        Ok(fd)
    }

    fn open_utun() -> io::Result<(OwnedFd, String, u32)> {
        // SAFETY: a fresh PF_SYSTEM socket. ctl_info and sockaddr_ctl are
        // zeroed and then filled to the sizes Darwin's utun control expects,
        // the same sequence as sing-tun's create() and the tun_lab example.
        unsafe {
            let fd = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
            if fd < 0 {
                return Err(last_fail(
                    "utun",
                    "socket PF_SYSTEM/SOCK_DGRAM/SYSPROTO_CONTROL",
                ));
            }
            let fd = OwnedFd::from_raw_fd(fd);
            set_cloexec(fd.as_raw_fd()).map_err(|e| io_fail("utun", "fcntl F_SETFD", e))?;
            let mut info: libc::ctl_info = std::mem::zeroed();
            for (dst, src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL) {
                *dst = *src as libc::c_char;
            }
            if libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) < 0 {
                return Err(last_fail("utun", "ioctl CTLIOCGINFO"));
            }
            let addr = libc::sockaddr_ctl {
                sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
                sc_family: libc::AF_SYSTEM as u8,
                ss_sysaddr: libc::AF_SYS_CONTROL as u16,
                sc_id: info.ctl_id,
                sc_unit: 0,
                sc_reserved: [0; 5],
            };
            if libc::connect(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ctl).cast(),
                std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            ) < 0
            {
                return Err(last_fail("utun", "connect com.apple.net.utun_control"));
            }
            let mut name = [0u8; libc::IFNAMSIZ];
            let mut len = name.len() as libc::socklen_t;
            if libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name.as_mut_ptr().cast(),
                &mut len,
            ) < 0
            {
                return Err(last_fail("utun", "getsockopt UTUN_OPT_IFNAME"));
            }
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            let name = String::from_utf8_lossy(&name[..end]).into_owned();
            let index = if_index(&name).map_err(|e| io_fail("utun", "if_nametoindex", e))?;
            Ok((fd, name, index))
        }
    }

    fn set_mtu(name: &str, mtu: u32) -> io::Result<()> {
        let sock =
            inet_socket(libc::AF_INET).map_err(|e| io_fail("tun mtu", "socket AF_INET", e))?;
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        set_ifr_name(&mut ifr.ifr_name, name)
            .map_err(|e| io_fail("tun mtu", "interface name", e))?;
        ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;
        let cmd = ioc_in(b'i', 52, std::mem::size_of::<libc::ifreq>()) as libc::c_ulong;
        ioctl(sock.as_raw_fd(), cmd, &mut ifr)
            .map_err(|e| io_fail("tun mtu", "ioctl SIOCSIFMTU", e))
    }

    fn set_v4(name: &str, addr: &TunAddress) -> io::Result<()> {
        let sock =
            inet_socket(libc::AF_INET).map_err(|e| io_fail("tun address", "socket AF_INET", e))?;
        let mut req: libc::ifaliasreq = unsafe { std::mem::zeroed() };
        set_ifr_name(&mut req.ifra_name, name)
            .map_err(|e| io_fail("tun address", "interface name", e))?;
        req.ifra_addr = v4_sockaddr(addr.v4);
        req.ifra_broadaddr = v4_sockaddr(addr.v4_peer);
        req.ifra_mask = v4_sockaddr(prefix_mask_v4(addr.v4_prefix));
        let cmd = ioc_in(b'i', 26, std::mem::size_of::<libc::ifaliasreq>()) as libc::c_ulong;
        ioctl(sock.as_raw_fd(), cmd, &mut req)
            .map_err(|e| io_fail("tun address", "ioctl SIOCAIFADDR", e))
    }

    fn set_v6(name: &str, addr: &super::V6Address) -> io::Result<()> {
        let sock =
            inet_socket(libc::AF_INET6).map_err(|e| io_fail("tun ipv6", "socket AF_INET6", e))?;
        let req = v6_alias(name, addr).map_err(|e| io_fail("tun ipv6", "in6_aliasreq", e))?;
        // SIOCAIFADDR_IN6 is `_IOW('i', 26, struct in6_aliasreq)` and that
        // struct is 128 bytes (sing-tun's constant 0x8080691a).
        let cmd = ioc_in(b'i', 26, req.len()) as libc::c_ulong;
        ioctl(sock.as_raw_fd(), cmd, req.as_ptr() as *mut u8)
            .map_err(|e| io_fail("tun ipv6", "ioctl SIOCAIFADDR_IN6", e))
    }

    fn v6_alias(name: &str, addr: &super::V6Address) -> io::Result<[u8; 128]> {
        let bytes = name.as_bytes();
        if bytes.len() >= 16 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "interface name too long",
            ));
        }
        let mut buf = [0u8; 128];
        buf[..bytes.len()].copy_from_slice(bytes);
        write_in6(&mut buf[16..44], &addr.addr.octets());
        write_in6(&mut buf[44..72], &addr.peer.octets());
        // A utun is point-to-point, and XNU refuses (EINVAL) an IPv6
        // address with a destination unless its prefix is 128, so the
        // configured prefix never reaches the ioctl.
        write_in6(&mut buf[72..100], &[0xff; 16]);
        let flags = IN6_IFF_NODAD | IN6_IFF_SECURED;
        buf[100..104].copy_from_slice(&flags.to_ne_bytes());
        buf[120..124].copy_from_slice(&u32::MAX.to_ne_bytes());
        buf[124..128].copy_from_slice(&u32::MAX.to_ne_bytes());
        Ok(buf)
    }

    fn write_in6(dst: &mut [u8], addr: &[u8; 16]) {
        dst[0] = 28;
        dst[1] = super::AF_INET6;
        dst[8..24].copy_from_slice(addr);
    }

    fn v4_sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        };
        let mut sa: libc::sockaddr = unsafe { std::mem::zeroed() };
        // SAFETY: on Darwin sockaddr and sockaddr_in are both 16 bytes. The
        // macos test asserts that, and the copy is that many bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&sin as *const libc::sockaddr_in).cast::<u8>(),
                (&mut sa as *mut libc::sockaddr).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in>(),
            );
        }
        sa
    }

    fn prefix_mask_v4(prefix: u8) -> Ipv4Addr {
        let mut o = [0u8; 4];
        o.copy_from_slice(&super::mask_octets(prefix, 4));
        Ipv4Addr::from(o)
    }

    pub fn bind_fd_families(fd: RawFd, v4_index: u32, v6_index: u32) -> io::Result<()> {
        let domain = socket_domain(fd);
        let attempts: &[(libc::c_int, libc::c_int, u32)] = match domain {
            Some(d) if d == libc::AF_INET6 => &[(libc::IPPROTO_IPV6, IPV6_BOUND_IF, v6_index)],
            Some(_) => &[(libc::IPPROTO_IP, IP_BOUND_IF, v4_index)],
            None => &[
                (libc::IPPROTO_IP, IP_BOUND_IF, v4_index),
                (libc::IPPROTO_IPV6, IPV6_BOUND_IF, v6_index),
            ],
        };
        let mut last = io::Error::other("IP_BOUND_IF");
        for &(level, name, index) in attempts {
            if index == 0 {
                return Ok(());
            }
            let v = index as libc::c_int;
            // SAFETY: `v` is a live c_int and `fd` is a caller-owned socket.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    level,
                    name,
                    (&v as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            last = io::Error::last_os_error();
        }
        Err(last)
    }

    fn socket_domain(fd: RawFd) -> Option<libc::c_int> {
        let mut domain: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: domain and len are live and match the getsockopt contract.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_DOMAIN,
                (&mut domain as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        (rc == 0).then_some(domain)
    }

    fn inet_socket(domain: libc::c_int) -> io::Result<OwnedFd> {
        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socket() just returned this descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        set_cloexec(fd.as_raw_fd())?;
        Ok(fd)
    }

    fn if_index(name: &str) -> io::Result<u32> {
        let c = CString::new(name)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "interface name"))?;
        // SAFETY: `c` is a NUL-terminated name that outlives the call.
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(idx)
    }

    fn if_name(index: u32) -> io::Result<String> {
        let mut buf = [0u8; libc::IFNAMSIZ];
        // SAFETY: buf is IFNAMSIZ bytes, which is what if_indextoname writes.
        let rc = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
        if rc.is_null() {
            return Err(io::Error::last_os_error());
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
    }

    fn set_ifr_name(dst: &mut [libc::c_char], name: &str) -> io::Result<()> {
        let bytes = name.as_bytes();
        if bytes.len() >= dst.len() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "interface name too long",
            ));
        }
        for (slot, byte) in dst.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        Ok(())
    }

    fn set_cloexec(fd: RawFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_nonblocking(fd: RawFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_recv_timeout(fd: RawFd, dur: Duration) -> io::Result<()> {
        let tv = libc::timeval {
            tv_sec: dur.as_secs() as libc::time_t,
            tv_usec: dur.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: tv is a live timeval of the length passed.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn ioctl<T>(fd: RawFd, cmd: libc::c_ulong, arg: *mut T) -> io::Result<()> {
        // SAFETY: caller passes a live object of the type the ioctl number encodes.
        if unsafe { libc::ioctl(fd, cmd, arg) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn write_all(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            // SAFETY: buf is the caller's message and stays borrowed for the write.
            let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }

    fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: buf is writable for buf.len() and owned by the caller.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    #[cfg(test)]
    mod tests {
        use std::os::fd::{FromRawFd, OwnedFd, RawFd};

        #[test]
        fn v6_alias_uses_a_point_to_point_prefix() {
            let t = super::super::TunAddress::default();
            let v6 = t.v6.unwrap();
            assert_eq!(v6.prefix, 64);
            let req = super::v6_alias("utun9", &v6).unwrap();
            // ifra_prefixmask is the sockaddr_in6 at 72; its address at +8.
            assert_eq!(&req[80..96], &[0xff; 16]);
            assert_eq!(&req[24..40], &v6.addr.octets());
            assert_eq!(&req[52..68], &v6.peer.octets());
        }

        use super::super::TunSession;
        use super::LiveTun;

        fn pipe_ends() -> (OwnedFd, RawFd, RawFd) {
            let mut ends = [0; 2];
            assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
            // SAFETY: pipe() just returned this read end.
            let owned = unsafe { OwnedFd::from_raw_fd(ends[0]) };
            (owned, ends[0], ends[1])
        }

        #[test]
        fn local_interfaces_include_ipv4_loopback() {
            let addrs = super::interface_addresses().expect("getifaddrs");
            assert!(
                addrs.contains(&std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                "127.0.0.1 missing from {addrs:?}"
            );
        }

        fn session_holding(fd: OwnedFd) -> TunSession {
            TunSession {
                name: None,
                index: 0,
                protector: None,
                notes: Vec::new(),
                // Empty name: this fd is a pipe, not a utun. `SIOCIFDESTROY`
                // must not run against a real interface.
                live: Some(LiveTun {
                    fd: Some(fd),
                    name: String::new(),
                    utun_index: 0,
                    routes: Vec::new(),
                    tracker: None,
                }),
            }
        }

        fn assert_closed(raw: RawFd) {
            let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
            let err = std::io::Error::last_os_error();
            assert_eq!(rc, -1);
            assert_eq!(err.raw_os_error(), Some(libc::EBADF), "{err}");
        }

        #[test]
        fn shutdown_closes_an_injected_control_fd() {
            let (fd, raw, write) = pipe_ends();
            let mut session = session_holding(fd);
            session.shutdown();
            assert_closed(raw);
            // Idempotent: the descriptor is already gone, routes too.
            session.shutdown();
            unsafe { libc::close(write) };
        }

        #[test]
        fn drop_closes_an_injected_control_fd() {
            let (fd, raw, write) = pipe_ends();
            {
                let _session = session_holding(fd);
            }
            assert_closed(raw);
            unsafe { libc::close(write) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::io;
    #[cfg(target_os = "macos")]
    use std::net::SocketAddr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn tun() -> TunAddress {
        TunAddress::default()
    }

    #[test]
    fn default_address_and_mtu() {
        let t = tun();
        assert_eq!(t.mtu, 1500);
        assert_eq!(t.v4, Ipv4Addr::new(172, 19, 0, 1));
        assert_eq!(t.v4_prefix, 30);
        assert_eq!(t.v4_peer, Ipv4Addr::new(172, 19, 0, 2));
        let v6 = t.v6.unwrap();
        assert_eq!(v6.addr, "fd00:5e9e::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6.prefix, 64);
        assert_eq!(v6.peer, "fd00:5e9e::2".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn rejects_bad_address_and_mtu() {
        let err = TunAddress::from_parts(1279, DEFAULT_IPV4, DEFAULT_IPV4_PEER, false, None, None)
            .unwrap_err();
        assert!(err.contains("mtu"), "{err}");
        let err = TunAddress::from_parts(1500, "172.19.0.1/30", "10.0.0.1", false, None, None)
            .unwrap_err();
        assert!(err.contains("outside"), "{err}");
        let err = TunAddress::from_parts(1500, "127.0.0.1/8", "127.0.0.2", false, None, None)
            .unwrap_err();
        assert!(err.contains("unicast"), "{err}");
        let err = TunAddress::from_parts(
            1500,
            DEFAULT_IPV4,
            DEFAULT_IPV4_PEER,
            true,
            Some("fd00::1/64"),
            None,
        )
        .unwrap_err();
        assert!(err.contains("ipv6_peer"), "{err}");
        let ok = TunAddress::from_parts(1500, "10.7.0.1/32", "10.7.0.2", false, None, None);
        assert!(ok.is_ok(), "{ok:?}");
    }

    #[test]
    fn fake_ip_range_must_not_contain_the_utun_address() {
        let t = tun();
        assert!(!t.overlaps_fake(Ipv4Addr::new(198, 18, 0, 0), 15));
        assert!(t.overlaps_fake(Ipv4Addr::new(172, 19, 0, 0), 16));
    }

    #[test]
    fn split_defaults_are_the_two_halves() {
        let routes = split_defaults(&tun(), 12);
        let got: Vec<_> = routes.iter().map(|r| (r.destination, r.prefix)).collect();
        assert_eq!(
            got,
            vec![
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
                (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
                (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
            ]
        );
        assert!(routes.iter().all(|r| matches!(
            r.hop,
            NextHop::Gateway {
                index: 12,
                scope: false,
                ..
            }
        )));
        let v4_only =
            TunAddress::from_parts(1500, DEFAULT_IPV4, DEFAULT_IPV4_PEER, false, None, None)
                .unwrap();
        assert_eq!(split_defaults(&v4_only, 1).len(), 2);
    }

    #[test]
    fn exclusions_are_scoped_host_routes_and_skip_the_utun() {
        let v4 = PhysicalPath {
            gateway: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            index: 5,
            on_link: false,
        };
        let targets = [
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6("2001:db8::9".parse().unwrap()),
        ];
        let err =
            exclusion_routes(&targets, Some(&v4), None, &tun(), &BTreeSet::new()).unwrap_err();
        assert!(err.contains("2001:db8::9"), "{err}");
        let v6 = PhysicalPath {
            gateway: "fe80::1".parse().unwrap(),
            index: 5,
            on_link: false,
        };
        let routes =
            exclusion_routes(&targets, Some(&v4), Some(&v6), &tun(), &BTreeSet::new()).unwrap();
        assert_eq!(routes.len(), 2, "{routes:?}");
        assert_eq!(routes[0].destination, targets[0]);
        assert_eq!(routes[0].prefix, 32);
        assert!(matches!(
            routes[0].hop,
            NextHop::Gateway {
                index: 5,
                scope: true,
                ..
            }
        ));
        assert_eq!(routes[1].prefix, 128);
        let on_link = PhysicalPath {
            gateway: targets[0],
            index: 5,
            on_link: true,
        };
        let routes = exclusion_routes(
            &targets[..1],
            Some(&on_link),
            None,
            &tun(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(matches!(routes[0].hop, NextHop::Interface { index: 5 }));
    }

    #[test]
    fn local_and_loopback_exits_need_no_exclusion_route() {
        let tun = tun();
        let remote = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let alias = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mapped_alias = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mapped_loop: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let local_v6: IpAddr = "fe80::1".parse().unwrap();
        let mut local = BTreeSet::new();
        local.insert(alias);
        local.insert(local_v6);
        assert!(!exit_needs_exclusion(loopback, &tun, &local));
        assert!(!exit_needs_exclusion(mapped_loop, &tun, &local));
        assert!(!exit_needs_exclusion(alias, &tun, &local));
        assert!(
            !exit_needs_exclusion(mapped_alias, &tun, &local),
            "mapped form of a local v4"
        );
        assert!(!exit_needs_exclusion(local_v6, &tun, &local));
        assert!(exit_needs_exclusion(remote, &tun, &local));
        assert!(exit_needs_exclusion(remote, &tun, &BTreeSet::new()));
        let peer = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2));
        assert!(!exit_needs_exclusion(peer, &tun, &BTreeSet::new()));

        let v4 = PhysicalPath {
            gateway: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            index: 5,
            on_link: false,
        };
        let targets = [remote, alias, mapped_alias, loopback, mapped_loop, local_v6];
        let routes = exclusion_routes(&targets, Some(&v4), None, &tun, &local).unwrap();
        assert_eq!(routes.len(), 1, "{routes:?}");
        assert_eq!(routes[0].destination, remote);
    }

    #[test]
    fn an_existing_route_is_not_a_setup_failure() {
        assert!(route_add_already_present(&io::Error::from_raw_os_error(
            libc::EEXIST
        )));
        assert!(!route_add_already_present(&io::Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(!route_add_already_present(&io::Error::other(
            "route socket closed"
        )));
    }

    #[test]
    fn exit_targets_read_address_and_endpoint() {
        let specs = [
            (
                "proxy".into(),
                json!({"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.5","port":443}]}}),
            ),
            (
                "ss".into(),
                json!({"settings":{"servers":[{"address":"198.51.100.8","port":1}]}}),
            ),
            (
                "wg".into(),
                json!({"settings":{"peers":[{"endpoint":"192.0.2.9:51820"}]}}),
            ),
            (
                "v6".into(),
                json!({"settings":{"endpoint":"[2001:db8::5]:443"}}),
            ),
            ("name".into(), json!({"settings":{"address":"exit.example"}})),
            ("loop".into(), json!({"settings":{"address":"127.0.0.1"}})),
        ]
        .into_iter()
        .collect();
        let targets = exit_targets(
            &specs,
            &[
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ],
        );
        assert_eq!(
            targets.ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                "2001:db8::5".parse().unwrap(),
            ]
        );
        assert_eq!(targets.names, vec!["exit.example".to_string()]);
    }

    #[test]
    fn route_messages_round_trip() {
        let tun = tun();
        let split = &split_defaults(&tun, 12)[0];
        let add = encode_route(split, RouteOp::Add, 7).unwrap();
        let parsed = parse_route(&add).unwrap();
        assert_eq!(parsed.typ, RTM_ADD);
        assert_eq!(parsed.index, 12);
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.destination, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert_eq!(parsed.prefix, Some(1));
        assert_eq!(
            parsed.gateway,
            Some(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)))
        );
        assert_eq!(parsed.flags & RTF_UP, RTF_UP);
        assert_eq!(parsed.flags & RTF_GATEWAY, RTF_GATEWAY);
        assert_eq!(parsed.flags & RTF_IFSCOPE, 0);
        assert_eq!(add.len(), u16::from_le_bytes([add[0], add[1]]) as usize);

        let del = encode_route(split, RouteOp::Delete, 8).unwrap();
        assert_eq!(parse_route(&del).unwrap().typ, RTM_DELETE);

        let high = &split_defaults(&tun, 3)[3];
        let parsed = parse_route(&encode_route(high, RouteOp::Add, 1).unwrap()).unwrap();
        assert_eq!(
            parsed.destination,
            Some(IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)))
        );
        assert_eq!(parsed.prefix, Some(1));
        assert_eq!(parsed.gateway, Some(IpAddr::V6(tun.v6.unwrap().peer)));

        let host = RouteSpec {
            destination: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            prefix: 32,
            hop: NextHop::Gateway {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                index: 5,
                scope: true,
            },
        };
        let parsed = parse_route(&encode_route(&host, RouteOp::Add, 1).unwrap()).unwrap();
        assert_eq!(parsed.prefix, Some(32));
        assert_eq!(parsed.flags & RTF_HOST, RTF_HOST);
        assert_eq!(parsed.flags & RTF_IFSCOPE, RTF_IFSCOPE);
        assert_eq!(parsed.index, 5);
        assert_eq!(
            parsed.gateway,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );

        let link = RouteSpec {
            destination: host.destination,
            prefix: 32,
            hop: NextHop::Interface { index: 5 },
        };
        let parsed = parse_route(&encode_route(&link, RouteOp::Add, 1).unwrap()).unwrap();
        assert_eq!(parsed.link_index, Some(5));
        assert!(parsed.gateway.is_none());
        assert_eq!(parsed.flags & RTF_GATEWAY, 0);

        let get = encode_get(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 4);
        let parsed = parse_route(&get).unwrap();
        assert_eq!(parsed.typ, RTM_GET);
        assert_eq!(
            parsed.destination,
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        );
        assert!(encode_route(
            &RouteSpec {
                destination: host.destination,
                prefix: 32,
                hop: NextHop::Interface { index: 70_000 },
            },
            RouteOp::Add,
            1
        )
        .is_err());
    }

    #[test]
    fn ioctl_numbers_match_darwin() {
        // `_IOW('i', 52, 32)` is SIOCSIFMTU when ifreq is 32 bytes, and
        // `_IOW('i', 26, 128)` is the SIOCAIFADDR_IN6 constant sing-tun uses.
        assert_eq!(ioc_in(b'i', 52, 32), 0x8020_6934);
        assert_eq!(ioc_in(b'i', 26, 128), 0x8080_691a);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn header_matches_the_darwin_rt_msghdr() {
        assert_eq!(HEADER_LEN, std::mem::size_of::<libc::rt_msghdr>());
        assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_flags), 8);
        assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_pid), 16);
        assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_seq), 20);
        assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_errno), 24);
        assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_rmx), 36);
        assert_eq!(std::mem::size_of::<libc::rt_metrics>(), 56);
        assert_eq!(AF_INET as i32, libc::AF_INET);
        assert_eq!(AF_INET6 as i32, libc::AF_INET6);
        assert_eq!(AF_LINK as i32, libc::AF_LINK);
        assert_eq!(RTM_ADD as i32, libc::RTM_ADD);
        assert_eq!(RTM_DELETE as i32, libc::RTM_DELETE);
        assert_eq!(RTM_CHANGE as i32, libc::RTM_CHANGE);
        assert_eq!(RTM_GET as i32, libc::RTM_GET);
        assert_eq!(RTM_REDIRECT as i32, libc::RTM_REDIRECT);
        assert_eq!(RTM_NEWADDR as i32, libc::RTM_NEWADDR);
        assert_eq!(RTM_DELADDR as i32, libc::RTM_DELADDR);
        assert_eq!(RTM_IFINFO as i32, libc::RTM_IFINFO);
        assert_eq!(RTM_IFINFO2 as i32, libc::RTM_IFINFO2);
        assert_eq!(RTF_UP, libc::RTF_UP);
        assert_eq!(RTF_GATEWAY, libc::RTF_GATEWAY);
        assert_eq!(RTF_HOST, libc::RTF_HOST);
        assert_eq!(RTF_REJECT, libc::RTF_REJECT);
        assert_eq!(RTF_LLINFO, libc::RTF_LLINFO);
        assert_eq!(RTF_STATIC, libc::RTF_STATIC);
        assert_eq!(RTF_BLACKHOLE, libc::RTF_BLACKHOLE);
        assert_eq!(RTF_WASCLONED, libc::RTF_WASCLONED);
        assert_eq!(RTF_MULTICAST, libc::RTF_MULTICAST);
        assert_eq!(RTF_IFSCOPE, libc::RTF_IFSCOPE);
        assert_eq!(RTF_CONDEMNED, libc::RTF_CONDEMNED);
        assert_eq!(RTF_DEAD, libc::RTF_DEAD);
        assert_eq!(
            std::mem::size_of::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>()
        );
        assert_eq!(std::mem::size_of::<libc::ifreq>(), 32);
        assert_eq!(
            ioc_in(b'i', 121, std::mem::size_of::<libc::ifreq>()) as libc::c_ulong,
            libc::SIOCIFDESTROY
        );
    }

    #[test]
    fn windows_split_defaults_are_on_link_through_the_adapter() {
        let routes = windows_split_defaults(&tun(), 31);
        let dests: Vec<_> = routes.iter().map(|r| (r.destination, r.prefix)).collect();
        assert_eq!(
            dests,
            vec![
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
                (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
                ("8000::".parse().unwrap(), 1),
            ]
        );
        for r in &routes {
            assert_eq!(r.hop, NextHop::Interface { index: 31 }, "{r}");
            let row = forward_row(r).unwrap();
            assert!(row.next_hop.is_unspecified(), "{r}");
            assert_eq!(row.next_hop.is_ipv4(), r.destination.is_ipv4());
        }
        let v4_only =
            TunAddress::from_parts(1500, DEFAULT_IPV4, DEFAULT_IPV4_PEER, false, None, None)
                .unwrap();
        assert_eq!(windows_split_defaults(&v4_only, 31).len(), 2);
    }

    #[test]
    fn windows_adapter_addresses_are_host_addresses() {
        assert_eq!(
            windows_adapter_addresses(&tun()),
            vec![
                (IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 32),
                ("fd00:5e9e::1".parse().unwrap(), 128),
            ]
        );
        let v4_only =
            TunAddress::from_parts(1500, DEFAULT_IPV4, DEFAULT_IPV4_PEER, false, None, None)
                .unwrap();
        assert_eq!(
            windows_adapter_addresses(&v4_only),
            vec![(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 32)]
        );
    }

    #[test]
    fn retry_while_stops_on_success_on_other_errors_and_at_the_bound() {
        use std::cell::Cell;
        let zero = std::time::Duration::ZERO;
        let not_found = || io::Error::from(io::ErrorKind::NotFound);
        let retry = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;

        // Succeeds on the third run.
        let runs = Cell::new(0);
        let r = retry_while(10, zero, retry, || {
            runs.set(runs.get() + 1);
            if runs.get() < 3 {
                Err(not_found())
            } else {
                Ok(runs.get())
            }
        });
        assert_eq!(r.unwrap(), 3);

        // A different error is returned at once.
        let runs = Cell::new(0);
        let r: io::Result<()> = retry_while(10, zero, retry, || {
            runs.set(runs.get() + 1);
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(runs.get(), 1);

        // Never more than `attempts` runs; the last error comes back.
        let runs = Cell::new(0);
        let r: io::Result<()> = retry_while(4, zero, retry, || {
            runs.set(runs.get() + 1);
            Err(not_found())
        });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(runs.get(), 4);
    }

    #[test]
    fn forward_rows_clear_host_bits_below_the_prefix() {
        let row = |dest: &str, prefix: u8| {
            forward_row(&RouteSpec {
                destination: dest.parse().unwrap(),
                prefix,
                hop: NextHop::Interface { index: 7 },
            })
            .unwrap()
            .destination
            .to_string()
        };
        assert_eq!(row("10.1.2.3", 8), "10.0.0.0");
        assert_eq!(row("192.168.255.255", 17), "192.168.128.0");
        assert_eq!(row("255.255.255.255", 1), "128.0.0.0");
        assert_eq!(row("127.255.255.255", 1), "0.0.0.0");
        assert_eq!(row("203.0.113.9", 32), "203.0.113.9");
        assert_eq!(row("8.8.8.8", 0), "0.0.0.0");
        assert_eq!(row("2001:db8:ffff::1", 33), "2001:db8:8000::");
        assert_eq!(row("ffff::1", 1), "8000::");
        assert_eq!(row("2001:db8::1", 128), "2001:db8::1");
    }

    #[test]
    fn forward_rows_keep_the_exit_gateway_and_reject_bad_routes() {
        let excl = exclusion_routes(
            &[
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                "2001:db8::9".parse().unwrap(),
            ],
            Some(&PhysicalPath {
                gateway: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                index: 12,
                on_link: false,
            }),
            Some(&PhysicalPath {
                gateway: "2001:db8::9".parse().unwrap(),
                index: 13,
                on_link: true,
            }),
            &tun(),
            &BTreeSet::new(),
        )
        .unwrap();
        let rows: Vec<_> = excl.iter().map(|r| forward_row(r).unwrap()).collect();
        assert_eq!(
            rows,
            vec![
                ForwardRow {
                    destination: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                    prefix: 32,
                    interface: 12,
                    next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                    metric: WINDOWS_ROUTE_METRIC,
                },
                ForwardRow {
                    destination: "2001:db8::9".parse().unwrap(),
                    prefix: 128,
                    interface: 13,
                    next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    metric: WINDOWS_ROUTE_METRIC,
                },
            ]
        );

        let bad = |destination: IpAddr, prefix: u8, hop: NextHop| {
            forward_row(&RouteSpec {
                destination,
                prefix,
                hop,
            })
            .unwrap_err()
        };
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0));
        assert!(bad(v4, 33, NextHop::Interface { index: 1 }).contains("too long"));
        assert!(bad(v4, 8, NextHop::Interface { index: 0 }).contains("no interface"));
        assert!(bad(
            v4,
            8,
            NextHop::Gateway {
                addr: "fe80::1".parse().unwrap(),
                index: 3,
                scope: true
            }
        )
        .contains("family"));
    }

    #[test]
    fn prepare_without_tun_is_inert() {
        let session = TunSession::prepare(None, &std::collections::BTreeMap::new(), &[]).unwrap();
        assert!(session.name().is_none());
        assert!(session.protector().is_none());
        assert_eq!(session.interface_index(), 0);
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    #[test]
    fn prepare_rejects_tun_off_macos() {
        let Err(err) = TunSession::prepare(
            Some(&TunAddress::default()),
            &std::collections::BTreeMap::new(),
            &[],
        ) else {
            panic!("a TUN session was prepared off macOS");
        };
        assert!(err.contains("macOS"), "{err}");
    }

    #[test]
    fn loopback_next_hop_is_not_pinned_to_the_nic() {
        let bind = InterfaceBind::new(1);
        let loopback = [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            "::ffff:127.0.0.1".parse().unwrap(),
            "::ffff:127.1.2.3".parse().unwrap(),
        ];
        for ip in loopback {
            assert!(destination_is_loopback(ip), "{ip}");
            assert!(!bind.protects_destination(ip), "{ip}");
        }
        let pinned = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "2001:db8::1".parse().unwrap(),
            "::ffff:8.8.8.8".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        ];
        for ip in pinned {
            assert!(!destination_is_loopback(ip), "{ip}");
            assert!(bind.protects_destination(ip), "{ip}");
        }
    }

    #[cfg(target_os = "macos")]
    fn non_loopback_interface() -> u32 {
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        for index in 1..128u32 {
            buf.fill(0);
            // SAFETY: buf is IFNAMSIZ bytes, which is what if_indextoname writes.
            let rc = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
            if rc.is_null() {
                continue;
            }
            let bytes: Vec<u8> = buf
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| *c as u8)
                .collect();
            let name = String::from_utf8_lossy(&bytes);
            if !name.starts_with("lo") {
                return index;
            }
        }
        panic!("no non-loopback interface; cannot prove IP_BOUND_IF is skipped");
    }

    #[cfg(target_os = "macos")]
    fn bound_if(fd: std::os::fd::RawFd, ipv6: bool) -> i32 {
        let mut value: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let (level, name) = if ipv6 {
            (libc::IPPROTO_IPV6, 125) // IPV6_BOUND_IF
        } else {
            (libc::IPPROTO_IP, 25) // IP_BOUND_IF
        };
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        value
    }

    /// A protector pinned to a real NIC must still reach a loopback listener.
    /// Binding that socket to the NIC would make `127.0.0.1` / `::1` fail.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn protected_dial_reaches_a_loopback_listener() {
        use std::os::fd::AsRawFd;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let index = non_loopback_interface();
        let bind = InterfaceBind::new(index);

        let v4 = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let v4_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, v4.local_addr().unwrap().port()));
        let mut client = segue_transport::connect_tcp_stream(v4_addr, Some(&bind))
            .await
            .unwrap_or_else(|err| panic!("dial {v4_addr} via if {index}: {err}"));
        assert_eq!(
            bound_if(client.as_raw_fd(), false),
            0,
            "loopback dial was pinned to interface {index}"
        );
        client.write_all(b"v4").await.unwrap();
        let (mut accepted, _) = v4.accept().await.unwrap();
        let mut got = [0u8; 2];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"v4");

        let v6 = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let v6_addr = SocketAddr::from((Ipv6Addr::LOCALHOST, v6.local_addr().unwrap().port()));
        let mut client = segue_transport::connect_tcp_stream(v6_addr, Some(&bind))
            .await
            .unwrap_or_else(|err| panic!("dial {v6_addr} via if {index}: {err}"));
        assert_eq!(bound_if(client.as_raw_fd(), true), 0);
        client.write_all(b"v6").await.unwrap();
        let (mut accepted, _) = v6.accept().await.unwrap();
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"v6");
    }

    #[test]
    fn compact_bsd_radix_netmasks_and_host_routes_parse_for_rib_dumps() {
        // Darwin NET_RT_DUMP encodes a /0 default-route netmask as a 0-length
        // sockaddr padded to 4 zero bytes, and trims trailing zero bytes on
        // non-zero masks (for example 5 bytes `[5, 0, 0, 0, 0x80]` for /1).
        let mut body = Vec::new();
        push_ip(&mut body, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        push_ip(&mut body, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        body.extend_from_slice(&[0, 0, 0, 0]);
        let default_msg = finish(
            RTM_ADD,
            6,
            RTF_UP | RTF_GATEWAY | RTF_STATIC,
            RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            1,
            body,
        );
        let parsed = parse_route(&default_msg).unwrap();
        assert_eq!(parsed.prefix, Some(0));
        let up = BTreeSet::from([6u32]);
        let rib = parsed_to_rib_entry(&parsed, 12, &up).unwrap();
        assert_eq!(rib.prefix, 0);
        assert_eq!(rib.gateway, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!rib.excluded_interface);

        // Trimmed /1 IPv4 mask (`sa_len = 5`, `sa_family = 0`, padded to 8 B).
        let mut body = Vec::new();
        push_ip(&mut body, IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)));
        push_ip(&mut body, IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)));
        body.extend_from_slice(&[5, 0, 0, 0, 0x80, 0, 0, 0]);
        let half_msg = finish(
            RTM_ADD,
            12,
            RTF_UP | RTF_GATEWAY | RTF_STATIC,
            RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            2,
            body,
        );
        let parsed_half = parse_route(&half_msg).unwrap();
        assert_eq!(parsed_half.prefix, Some(1));
        let half_rib = parsed_to_rib_entry(&parsed_half, 12, &up).unwrap();
        assert!(
            half_rib.excluded_interface,
            "utun split routes must be excluded from physical-path picks"
        );

        // Trimmed /24 IPv4 mask (`sa_len = 7`, `[7, 0, 0, 0, 255, 255, 255]`).
        let mut body = Vec::new();
        push_ip(&mut body, IpAddr::V4(Ipv4Addr::new(10, 20, 30, 0)));
        push_link(&mut body, 6);
        body.extend_from_slice(&[7, 0, 0, 0, 255, 255, 255, 0]);
        let subnet_msg = finish(
            RTM_ADD,
            6,
            RTF_UP,
            RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            3,
            body,
        );
        let parsed_subnet = parse_route(&subnet_msg).unwrap();
        assert_eq!(parsed_subnet.prefix, Some(24));

        // Trimmed /1 IPv6 mask (`sa_len = 9`, `[9, 0, ..., 0x80]`, padded to 12 B).
        let mut body = Vec::new();
        push_ip(&mut body, "8000::".parse().unwrap());
        push_ip(&mut body, "fd00:5e9e::2".parse().unwrap());
        body.extend_from_slice(&[9, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0]);
        let v6_half_msg = finish(
            RTM_ADD,
            12,
            RTF_UP | RTF_GATEWAY | RTF_STATIC,
            RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            4,
            body,
        );
        assert_eq!(parse_route(&v6_half_msg).unwrap().prefix, Some(1));

        // Host route without RTA_NETMASK (`RTF_HOST`) gets /32 in the RIB.
        let mut body = Vec::new();
        push_ip(&mut body, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        push_ip(&mut body, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        let host_no_mask = finish(
            RTM_ADD,
            6,
            RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE,
            RTA_DST | RTA_GATEWAY,
            5,
            body,
        );
        let parsed_host = parse_route(&host_no_mask).unwrap();
        let host_rib = parsed_to_rib_entry(&parsed_host, 12, &up).unwrap();
        assert_eq!(host_rib.prefix, 32);
        assert!(host_rib.ifscope);
    }

    #[test]
    fn pf_route_filter_accepts_ifa_ifinfo_and_foreign_routes_but_skips_own_and_clones() {
        // 20-byte `ifa_msghdr` (`RTM_NEWADDR` / `RTM_DELADDR`) has no `rtm_pid`.
        let mut ifa = [0u8; 20];
        ifa[0..2].copy_from_slice(&20u16.to_le_bytes());
        ifa[2] = RTM_VERSION;
        ifa[3] = RTM_NEWADDR;
        // Put self_pid at bytes 16..20 where `rt_msghdr.rtm_pid` sits to prove
        // `ifa_msghdr` never misreads `ifa_metric` as a PID.
        ifa[16..20].copy_from_slice(&4242i32.to_le_bytes());
        assert!(pf_route_event_relevant(&ifa, 4242));

        ifa[3] = RTM_IFINFO2;
        assert!(pf_route_event_relevant(&ifa, 4242));

        let spec = RouteSpec {
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            hop: NextHop::Gateway {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                index: 7,
                scope: false,
            },
        };
        let mut rtm = encode_route(&spec, RouteOp::Add, 1).unwrap();
        rtm[16..20].copy_from_slice(&999i32.to_le_bytes());
        assert!(pf_route_event_relevant(&rtm, 4242));
        // Own PID is ignored so Segue's own exclusion updates do not self-trigger.
        rtm[16..20].copy_from_slice(&4242i32.to_le_bytes());
        assert!(!pf_route_event_relevant(&rtm, 4242));

        // ARP/NDP (`RTF_LLINFO`) and cloned (`RTF_WASCLONED`) churn are ignored.
        rtm[16..20].copy_from_slice(&999i32.to_le_bytes());
        let flags = RTF_UP | RTF_LLINFO;
        rtm[8..12].copy_from_slice(&flags.to_le_bytes());
        assert!(!pf_route_event_relevant(&rtm, 4242));

        let get = encode_get(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1);
        assert!(!pf_route_event_relevant(&get, 4242));
    }

    #[test]
    fn route_tracker_keeps_a_scoped_default_on_the_physical_gateway() {
        let addr = tun();
        let exit: IpAddr = "203.0.113.10".parse().unwrap();
        let home = PhysicalPath {
            gateway: "192.168.1.1".parse().unwrap(),
            index: 5,
            on_link: false,
        };
        let local = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "192.168.1.105".parse().unwrap(),
        ]);
        let splits = split_defaults(&addr, 12);
        let scoped = scoped_default_v4(Some(&home)).unwrap();
        assert_eq!(scoped.prefix, 0);
        assert!(matches!(
            scoped.hop,
            NextHop::Gateway {
                index: 5,
                scope: true,
                ..
            }
        ));
        let mut excl = exclusion_routes(&[exit], Some(&home), None, &addr, &local).unwrap();
        excl.extend(scoped_default_v4(Some(&home)));
        let mut tracker = RouteTracker::new(
            addr.clone(),
            vec![exit],
            Arc::new(InterfaceBind::with_families(5, 5)),
            splits.clone(),
            excl.clone(),
            Some(home),
            None,
            &local,
        )
        .with_scoped_default();
        let entry = |s: &RouteSpec| RibEntry {
            destination: network_of(s.destination, s.prefix),
            prefix: s.prefix,
            gateway: match &s.hop {
                NextHop::Gateway { addr, .. } => Some(*addr),
                NextHop::Interface { .. } => None,
            },
            index: hop_index(&s.hop),
            metric: 0,
            ifscope: matches!(s.hop, NextHop::Gateway { scope: true, .. }),
            excluded_interface: hop_index(&s.hop) == 12,
        };
        let system_default = |gw: &str| RibEntry {
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some(gw.parse().unwrap()),
            index: 5,
            metric: 0,
            ifscope: false,
            excluded_interface: false,
        };
        // Installed and present: the owned scoped default does not hide the
        // system default from the physical-path pick.
        let mut rib: Vec<RibEntry> = splits.iter().chain(&excl).map(entry).collect();
        rib.push(system_default("192.168.1.1"));
        assert_eq!(tracker.plan(&local, &rib, false), RoutePlan::Unchanged);

        // Removed by someone else: put back.
        let missing: Vec<RibEntry> = rib
            .iter()
            .filter(|e| e.prefix != 0 || !e.ifscope)
            .cloned()
            .collect();
        let RoutePlan::Apply(m) = tracker.plan(&local, &missing, false) else {
            panic!("a missing scoped default must be repaired");
        };
        assert_eq!(m.add_exclusions, vec![scoped.clone()]);

        // The gateway moves: the scoped default follows it.
        let mut moved: Vec<RibEntry> = splits.iter().chain(&excl).map(entry).collect();
        moved.push(system_default("192.168.1.254"));
        let RoutePlan::Apply(m) = tracker.plan(&local, &moved, false) else {
            panic!("a gateway change must move the scoped default");
        };
        let new_scoped = scoped_default_v4(Some(&PhysicalPath {
            gateway: "192.168.1.254".parse().unwrap(),
            index: 5,
            on_link: false,
        }))
        .unwrap();
        assert!(m.remove_exclusions.contains(&scoped));
        assert!(m.add_exclusions.contains(&new_scoped));
        tracker.commit(m);
        assert!(tracker.exclusions().contains(&new_scoped));
        assert!(tracker.owned_routes().contains(&new_scoped));
    }

    #[test]
    fn route_tracker_moves_across_interfaces_gateways_metrics_and_offline_gaps() {
        let addr = tun();
        let exit_v4: IpAddr = "203.0.113.10".parse().unwrap();
        let exit_v6: IpAddr = "2001:db8::10".parse().unwrap();
        let targets = vec![exit_v4, exit_v6];
        let wifi_v4 = PhysicalPath {
            gateway: "192.168.1.1".parse().unwrap(),
            index: 5,
            on_link: false,
        };
        let wifi_v6 = PhysicalPath {
            gateway: "fe80::1".parse().unwrap(),
            index: 5,
            on_link: false,
        };
        let local_wifi = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "192.168.1.105".parse().unwrap(),
            "2001:db8:1::42".parse().unwrap(),
        ]);
        let splits = split_defaults(&addr, 12);
        let init_excl =
            exclusion_routes(&targets, Some(&wifi_v4), Some(&wifi_v6), &addr, &local_wifi).unwrap();
        let bind = Arc::new(InterfaceBind::with_families(5, 5));
        let mut tracker = RouteTracker::new(
            addr.clone(),
            targets.clone(),
            bind.clone(),
            splits.clone(),
            init_excl.clone(),
            Some(wifi_v4),
            Some(wifi_v6),
            &local_wifi,
        );
        assert_eq!(tracker.exclusions().len(), 2);

        let rib_from_specs = |specs: &[RouteSpec], utun: u32| -> Vec<RibEntry> {
            specs
                .iter()
                .map(|s| RibEntry {
                    destination: network_of(s.destination, s.prefix),
                    prefix: s.prefix,
                    gateway: match &s.hop {
                        NextHop::Gateway { addr, .. } => Some(*addr),
                        NextHop::Interface { .. } => None,
                    },
                    index: hop_index(&s.hop),
                    metric: 0,
                    ifscope: matches!(s.hop, NextHop::Gateway { scope: true, .. }),
                    excluded_interface: hop_index(&s.hop) == utun,
                })
                .collect()
        };

        // Steady state with split defaults + Wi-Fi /0 + owned exclusions -> Unchanged.
        let mut rib = rib_from_specs(&splits, 12);
        rib.extend(rib_from_specs(&init_excl, 12));
        rib.push(RibEntry {
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some("192.168.1.1".parse().unwrap()),
            index: 5,
            metric: 50,
            ifscope: false,
            excluded_interface: false,
        });
        rib.push(RibEntry {
            destination: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some("fe80::1".parse().unwrap()),
            index: 5,
            metric: 50,
            ifscope: false,
            excluded_interface: false,
        });
        assert_eq!(tracker.plan(&local_wifi, &rib, false), RoutePlan::Unchanged);

        let mut renumbered = local_wifi.clone();
        renumbered.insert("fe80::20".parse().unwrap());
        renumbered.insert("2001:db8:1::43".parse().unwrap());
        assert_eq!(tracker.plan(&renumbered, &rib, false), RoutePlan::Unchanged);
        renumbered.remove(&"2001:db8:1::42".parse::<IpAddr>().unwrap());
        renumbered.remove(&"2001:db8:1::43".parse::<IpAddr>().unwrap());
        renumbered.insert("2001:db8:2::42".parse().unwrap());
        let RoutePlan::Apply(change) = tracker.plan(&renumbered, &rib, false) else {
            panic!("IPv6 renumbering on the same gateway must rebind carriers");
        };
        assert!(change.add_exclusions.is_empty() && change.remove_exclusions.is_empty());
        assert!(change.repair_splits.is_empty());
        tracker.commit(change);
        assert_eq!(tracker.plan(&renumbered, &rib, false), RoutePlan::Unchanged);

        // Ethernet (if 8, metric 25, IPv4-only) plugs in alongside Wi-Fi (if 5,
        // metric 50, still holding Segue's /32 exclusion on Windows where
        // `ifscope` is false): Ethernet wins on metric, old Wi-Fi /32 is
        // ignored and scheduled for removal, and `InterfaceBind` keeps IPv6
        // pinned to if 8 (never 0) when switching to IPv4-only.
        let mut win_rib = rib_from_specs(&windows_split_defaults(&addr, 12), 12);
        for mut e in rib_from_specs(&init_excl, 12) {
            e.ifscope = false;
            win_rib.push(e);
        }
        win_rib.push(RibEntry {
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some("192.168.1.1".parse().unwrap()),
            index: 5,
            metric: 50,
            ifscope: false,
            excluded_interface: false,
        });
        win_rib.push(RibEntry {
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some("10.0.0.1".parse().unwrap()),
            index: 8,
            metric: 25,
            ifscope: false,
            excluded_interface: false,
        });
        let local_both = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "192.168.1.105".parse().unwrap(),
            "10.0.0.20".parse().unwrap(),
        ]);
        let mut win_tracker = RouteTracker::new(
            addr.clone(),
            targets.clone(),
            bind.clone(),
            windows_split_defaults(&addr, 12),
            init_excl,
            Some(PhysicalPath {
                gateway: "192.168.1.1".parse().unwrap(),
                index: 5,
                on_link: false,
            }),
            Some(PhysicalPath {
                gateway: "fe80::1".parse().unwrap(),
                index: 5,
                on_link: false,
            }),
            &local_wifi,
        );
        let RoutePlan::Apply(m) = win_tracker.plan(&local_both, &win_rib, false) else {
            panic!("expected move to Ethernet");
        };
        assert_eq!(m.remove_exclusions.len(), 2);
        assert_eq!(m.add_exclusions.len(), 1);
        assert_eq!(m.add_exclusions[0].destination, exit_v4);
        assert_eq!(
            m.add_exclusions[0].hop,
            NextHop::Gateway {
                addr: "10.0.0.1".parse().unwrap(),
                index: 8,
                scope: true,
            }
        );
        let outcome = win_tracker.commit(m);
        assert!(matches!(
            outcome,
            RefreshOutcome::Rebound {
                v4_index: 8,
                v6_index: 8,
                ..
            }
        ));
        assert_eq!(bind.index(), 8);
        assert_eq!(bind.v6_index(), 8);

        // Offline gap: no physical routes at all -> `Offline`, `InterfaceBind`
        // stays pinned to 8 (never 0, which would loop into the TUN), then
        // recovering onto a new gateway on the same NIC (`10.0.9.1` on if 8)
        // triggers `Rebound`.
        let only_splits = rib_from_specs(&windows_split_defaults(&addr, 12), 12);
        assert_eq!(
            win_tracker.plan(&local_both, &only_splits, false),
            RoutePlan::Offline
        );
        assert_eq!(bind.index(), 8);
        let mut recovered_rib = only_splits;
        recovered_rib.push(RibEntry {
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some("10.0.9.1".parse().unwrap()),
            index: 8,
            metric: 25,
            ifscope: false,
            excluded_interface: false,
        });
        let local_hotspot = BTreeSet::from(["10.0.9.42".parse().unwrap()]);
        let RoutePlan::Apply(m2) = win_tracker.plan(&local_hotspot, &recovered_rib, false) else {
            panic!("expected recovery onto new gateway");
        };
        assert_eq!(m2.remove_exclusions.len(), 1);
        assert_eq!(m2.add_exclusions.len(), 1);
        let _ = win_tracker.commit(m2);

        // Wake from sleep (`force_rebind = true`) with routes intact still
        // emits `Apply` so stale NAT carrier sockets rebind.
        let mut steady = rib_from_specs(&windows_split_defaults(&addr, 12), 12);
        steady.extend(rib_from_specs(win_tracker.exclusions(), 12));
        steady.push(RibEntry {
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some("10.0.9.1".parse().unwrap()),
            index: 8,
            metric: 25,
            ifscope: false,
            excluded_interface: false,
        });
        assert_eq!(
            win_tracker.plan(&local_hotspot, &steady, false),
            RoutePlan::Unchanged
        );
        assert!(matches!(
            win_tracker.plan(&local_hotspot, &steady, true),
            RoutePlan::Apply(_)
        ));
    }

    #[test]
    fn sleep_wake_clock_jump_detects_macos_and_windows_suspends() {
        let tick = Duration::from_secs(2);
        // Normal awake tick.
        assert!(!woke_from_sleep(
            tick,
            Duration::from_millis(2050),
            Some(Duration::from_millis(2055))
        ));
        // Backward NTP wall-clock adjustment (`wall_elapsed = None`).
        assert!(!woke_from_sleep(tick, Duration::from_secs(2), None));
        // macOS sleep: `Instant` (`CLOCK_UPTIME_RAW`) paused while wall clock
        // jumped by 45 s.
        assert!(woke_from_sleep(
            tick,
            Duration::from_millis(20),
            Some(Duration::from_secs(45))
        ));
        // Windows S3 / Modern Standby: both monotonic QPC and wall clock jumped
        // across the 2 s timer tick.
        assert!(woke_from_sleep(
            tick,
            Duration::from_secs(30),
            Some(Duration::from_secs(30))
        ));
    }
}
