//! Windows tun mode: a WinTun adapter, its addresses, exit host routes and
//! split defaults, all through IP Helper.
//!
//! Order matches macOS: the physical path is probed with `GetBestRoute2`
//! before any Segue route exists; exit host routes go on the physical
//! interface first; the four half-routes go on the adapter last. Routes are
//! `CreateIpForwardEntry2` rows (see [`super::forward_row`]). A route that
//! already exists is kept and adopted, as `EEXIST` is on macOS.
//!
//! Teardown deletes the routes in reverse, ends the session and closes the
//! adapter, which removes it. A killed process gets only the last part: the
//! OS closes its handles, the adapter disappears and the half-routes with it.
//! The exit host routes stay on the physical interface, harmless, until the
//! next start adopts them.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use segue_wintun::{Adapter, Session, Wintun, ADAPTER_GUID, ADAPTER_NAME, TUNNEL_TYPE};
use tokio::sync::Notify;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToIndex, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIfTable2,
    GetIpForwardTable2, GetIpInterfaceEntry, GetIpInterfaceTable, GetUnicastIpAddressTable,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    NotifyIpInterfaceChange, NotifyRouteChange2, SetInterfaceDnsSettings, SetIpInterfaceEntry,
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_REGISTER_ADAPTER_NAME,
    DNS_SETTING_REGISTRATION_ENABLED, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, RouterDiscoveryDisabled, ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC,
    IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
};

use super::{
    exclusion_routes, exit_targets, forward_row, retry_while, windows_adapter_addresses,
    windows_split_defaults, ExitTargets, InterfaceBind, PhysicalPath, RefreshOutcome, RibEntry,
    RoutePlan, RouteSpec, RouteTracker, TunAddress, TunSession,
};

/// `ERROR_NOT_FOUND`: the route is already gone (the adapter took it along).
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_FILE_NOT_FOUND: u32 = 2;

/// How long IP Helper calls on the adapter retry `ERROR_NOT_FOUND`. A kernel
/// restarted right after a kill reopens the adapter while Windows is still
/// bringing its IPv6 interface back, and `route add ::/1` fails with 1168
/// until it is there. 50 × 100 ms.
const INTERFACE_WAIT_ATTEMPTS: u32 = 50;
const INTERFACE_WAIT_STEP: Duration = Duration::from_millis(100);

fn not_found(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_NOT_FOUND as i32)
}

/// Retries `op` while the adapter's interface is not there yet.
fn on_adapter<T>(op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    retry_while(INTERFACE_WAIT_ATTEMPTS, INTERFACE_WAIT_STEP, not_found, op)
}

struct WatchCtx {
    notify: Notify,
    adapter_index: u32,
}

unsafe extern "system" fn on_route_change(
    caller_context: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() {
        return;
    }
    // SAFETY: `caller_context` comes from `Arc::into_raw` and outlives
    // `CancelMibChangeNotify2` in `RouteWatcher::drop`.
    let ctx = unsafe { &*(caller_context as *const WatchCtx) };
    if !row.is_null() {
        // SAFETY: IP Helper passes a valid row pointer when non-null.
        let iface = unsafe { (*row).InterfaceIndex };
        if iface != 0 && iface == ctx.adapter_index {
            return;
        }
    }
    ctx.notify.notify_one();
}

unsafe extern "system" fn on_interface_change(
    caller_context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() {
        return;
    }
    // SAFETY: as in `on_route_change`.
    let ctx = unsafe { &*(caller_context as *const WatchCtx) };
    if !row.is_null() {
        // SAFETY: IP Helper passes a valid row pointer when non-null.
        let iface = unsafe { (*row).InterfaceIndex };
        if iface != 0 && iface == ctx.adapter_index {
            return;
        }
    }
    ctx.notify.notify_one();
}

pub struct RouteWatcher {
    route_handle: HANDLE,
    iface_handle: HANDLE,
    ctx: Arc<WatchCtx>,
    raw_ctx: *const WatchCtx,
}

// SAFETY: IP Helper notification handles may be cancelled from any thread
// outside the callback, and `WatchCtx` is `Send + Sync`.
unsafe impl Send for RouteWatcher {}
unsafe impl Sync for RouteWatcher {}

impl RouteWatcher {
    pub fn open(adapter_index: u32) -> io::Result<Self> {
        let ctx = Arc::new(WatchCtx {
            notify: Notify::new(),
            adapter_index,
        });
        let raw_ctx = Arc::into_raw(ctx.clone());
        let mut route_handle: HANDLE = std::ptr::null_mut();
        // SAFETY: `raw_ctx` stays valid until `CancelMibChangeNotify2` returns.
        let rc = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                raw_ctx.cast(),
                false,
                &mut route_handle,
            )
        };
        if let Err(e) = win32(rc, "NotifyRouteChange2") {
            // SAFETY: registration failed, so no callback holds `raw_ctx`.
            unsafe { drop(Arc::from_raw(raw_ctx)) };
            return Err(e);
        }
        let mut iface_handle: HANDLE = std::ptr::null_mut();
        // SAFETY: `raw_ctx` is shared by both subscriptions and reclaimed once
        // both handles are cancelled.
        let rc = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_interface_change),
                raw_ctx.cast(),
                false,
                &mut iface_handle,
            )
        };
        if let Err(e) = win32(rc, "NotifyIpInterfaceChange") {
            // SAFETY: cancel the route handle before freeing `raw_ctx`.
            unsafe {
                let _ = CancelMibChangeNotify2(route_handle);
                drop(Arc::from_raw(raw_ctx));
            }
            return Err(e);
        }
        Ok(Self {
            route_handle,
            iface_handle,
            ctx,
            raw_ctx,
        })
    }

    pub async fn changed(&mut self) -> io::Result<()> {
        self.ctx.notify.notified().await;
        Ok(())
    }

    pub fn drain(&mut self) {
        let mut fut = std::pin::pin!(self.ctx.notify.notified());
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::as_mut(&mut fut).poll(&mut cx);
    }
}

impl Drop for RouteWatcher {
    fn drop(&mut self) {
        // SAFETY: `CancelMibChangeNotify2` waits for any running callback on
        // the worker pool to return before we drop `raw_ctx`.
        unsafe {
            if !self.route_handle.is_null() {
                let _ = CancelMibChangeNotify2(self.route_handle);
            }
            if !self.iface_handle.is_null() {
                let _ = CancelMibChangeNotify2(self.iface_handle);
            }
            drop(Arc::from_raw(self.raw_ctx));
        }
    }
}

pub struct LiveTun {
    session: Option<Arc<Session>>,
    adapter: Option<Arc<Adapter>>,
    adapter_index: u32,
    routes: Vec<RouteSpec>,
    tracker: Option<RouteTracker>,
}

impl LiveTun {
    pub fn session(&self) -> Option<Arc<Session>> {
        self.session.clone()
    }

    pub fn luid(&self) -> Option<u64> {
        self.adapter.as_ref().map(|a| a.luid())
    }

    pub fn watch(&self) -> io::Result<Option<RouteWatcher>> {
        if self.tracker.is_none() {
            return Ok(None);
        }
        RouteWatcher::open(self.adapter_index).map(Some)
    }

    pub fn refresh(&mut self, force_rebind: bool) -> io::Result<RefreshOutcome> {
        let Some(tracker) = self.tracker.as_mut() else {
            return Ok(RefreshOutcome::Unchanged);
        };
        let local = local_addresses()?;
        let rib = dump_rib(self.adapter_index)?;
        match tracker.plan(&local, &rib, force_rebind) {
            RoutePlan::Unchanged => Ok(RefreshOutcome::Unchanged),
            RoutePlan::Offline => Ok(RefreshOutcome::Offline),
            RoutePlan::Apply(mutation) => {
                // Install new exclusions before deleting superseded ones:
                // `(InterfaceIndex, DestinationPrefix, NextHop)` is distinct
                // across interfaces and gateways in IP Helper.
                for add in &mutation.add_exclusions {
                    match write_route(add, true) {
                        Ok(()) => tracker.record_added(add),
                        Err(e) if super::route_add_already_present(&e) => {
                            tracker.record_added(add);
                        }
                        Err(e) => {
                            self.routes = tracker.owned_routes();
                            return Err(io::Error::new(e.kind(), format!("route add {add}: {e}")));
                        }
                    }
                }
                for old in &mutation.remove_exclusions {
                    match write_route(old, false) {
                        Ok(()) => tracker.record_removed(old),
                        Err(e) => {
                            let code = e.raw_os_error().map(|c| c as u32);
                            if code == Some(ERROR_NOT_FOUND) || code == Some(ERROR_FILE_NOT_FOUND) {
                                tracker.record_removed(old);
                            } else {
                                self.routes = tracker.owned_routes();
                                return Err(io::Error::new(
                                    e.kind(),
                                    format!("route delete {old}: {e}"),
                                ));
                            }
                        }
                    }
                }
                for split in &mutation.repair_splits {
                    match on_adapter(|| write_route(split, true)) {
                        Ok(()) => {}
                        Err(e) if super::route_add_already_present(&e) => {}
                        Err(e) => {
                            self.routes = tracker.owned_routes();
                            return Err(io::Error::new(
                                e.kind(),
                                format!("route add {split}: {e}"),
                            ));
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
        let routes = std::mem::take(&mut self.routes);
        for spec in routes.into_iter().rev() {
            if let Err(e) = write_route(&spec, false) {
                let code = e.raw_os_error().map(|c| c as u32);
                if code != Some(ERROR_NOT_FOUND) && code != Some(ERROR_FILE_NOT_FOUND) {
                    eprintln!("segue-kernel: delete route {spec}: {e}");
                }
            }
        }
        // The packet pump holds the session too; the caller stops it first,
        // so these are the last references. Session before adapter.
        self.session.take();
        self.adapter.take();
    }
}

fn win32(rc: u32, what: &str) -> io::Result<()> {
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::from_raw_os_error(rc as i32);
    Err(io::Error::new(
        err.kind(),
        format!("{what}: {err} (error {rc})"),
    ))
}

struct Configured {
    adapter_index: u32,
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
    let dll = Wintun::load().map_err(|e| format!("wintun: {e}"))?;
    let adapter = Adapter::create_or_open(&dll, ADAPTER_NAME, TUNNEL_TYPE, ADAPTER_GUID)
        .map_err(|e| format!("wintun adapter: {e}"))?;
    let session = Session::start(&adapter, segue_wintun::ring::DEFAULT_RING_CAPACITY)
        .map_err(|e| format!("wintun session: {e}"))?;
    let luid = adapter.luid();
    // On failure both handles drop here, which removes the adapter and any
    // route configure() left on it; configure() removes its own host routes.
    let cfg = configure(luid, addr, outbounds, relays, dll.driver_version())?;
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
    );
    Ok(TunSession {
        name: Some(ADAPTER_NAME.to_string()),
        index: physical,
        protector: Some(protector),
        notes: cfg.notes,
        live: Some(LiveTun {
            session: Some(session),
            adapter: Some(adapter),
            adapter_index: cfg.adapter_index,
            routes: cfg.routes,
            tracker: Some(tracker),
        }),
    })
}

fn configure(
    luid: u64,
    addr: &TunAddress,
    outbounds: &std::collections::BTreeMap<String, serde_json::Value>,
    relays: &[IpAddr],
    driver: u32,
) -> Result<Configured, String> {
    let luid = NET_LUID_LH { Value: luid };
    let index = on_adapter(|| luid_index(&luid)).map_err(|e| e.to_string())?;
    let mut notes = Vec::new();
    // The adapter's address must not land in the domain's DNS zone. Cosmetic
    // if it fails, so it is noted and does not stop the tunnel.
    if let Err(e) = disable_dns_registration() {
        notes.push(format!("DNS registration left on: {e}"));
    }
    for (ip, prefix) in windows_adapter_addresses(addr) {
        let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
        on_adapter(|| set_interface(&luid, family, addr.mtu)).map_err(|e| e.to_string())?;
        on_adapter(|| add_address(&luid, ip, prefix)).map_err(|e| e.to_string())?;
    }
    let local = local_addresses().map_err(|e| e.to_string())?;
    let targets = resolve_targets(exit_targets(outbounds, relays));
    let first = |v4: bool| {
        targets
            .ips
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == v4 && super::exit_needs_exclusion(*ip, addr, &local))
    };
    let v4_probe = first(true).unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let v4 = probe(v4_probe, index).map_err(|e| e.to_string())?;
    let v6_needed = first(false).is_some();
    let v6_probe = first(false).unwrap_or(IpAddr::V6(Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
    )));
    let v6 = match probe(v6_probe, index) {
        Ok(path) => Some(path),
        Err(e) if v6_needed => return Err(e.to_string()),
        Err(_) => None,
    };
    notes.insert(
        0,
        format!(
        "wintun {ADAPTER_NAME} index {index} luid {:#x} mtu {} driver {}.{}, physical if {} via {}",
        // SAFETY: every bit pattern of the union is a valid u64.
        unsafe { luid.Value },
        addr.mtu,
        driver >> 16,
        driver & 0xffff,
        v4.index,
        v4.gateway
    ),
    );
    match &v6 {
        Some(p) => notes.push(format!("physical v6 if {} via {}", p.index, p.gateway)),
        None if addr.v6.is_some() => notes
            .push("no IPv6 physical route; v6 split routes still capture ::/1 and 8000::/1".into()),
        None => {}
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
    let exclusions = exclusion_routes(&targets.ips, Some(&v4), v6.as_ref(), addr, &local)?;
    let splits = windows_split_defaults(addr, index);
    let mut specs = exclusions.clone();
    specs.extend(splits.iter().cloned());
    let installed = install(&specs, &mut notes).map_err(|e| e.to_string())?;
    notes.push(format!("installed {} routes", installed.len()));
    Ok(Configured {
        adapter_index: index,
        routes: installed,
        notes,
        v4_path: v4,
        v6_path: v6,
        target_ips: targets.ips,
        exclusions,
        splits,
        local,
    })
}

fn resolve_targets(mut targets: ExitTargets) -> ExitTargets {
    use std::net::ToSocketAddrs;
    for name in &targets.names {
        match (name.as_str(), 0u16).to_socket_addrs() {
            Ok(addrs) => targets
                .ips
                .extend(addrs.map(|sa| sa.ip()).filter(|ip| super::usable(*ip))),
            Err(e) => eprintln!("segue-kernel: resolve {name}: {e}"),
        }
    }
    targets.names.clear();
    targets.ips.sort();
    targets.ips.dedup();
    targets
}

/// Routes this process owns afterwards. An already-present route is adopted
/// but not deleted if a later add fails.
fn install(specs: &[RouteSpec], notes: &mut Vec<String>) -> io::Result<Vec<RouteSpec>> {
    let mut owned = Vec::new();
    let mut created = Vec::new();
    for spec in specs {
        match on_adapter(|| write_route(spec, true)) {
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
                    let _ = write_route(added, false);
                }
                return Err(io::Error::new(e.kind(), format!("route add {spec}: {e}")));
            }
        }
    }
    Ok(owned)
}

/// `CreateIpForwardEntry2` (`add`) or `DeleteIpForwardEntry2`. The raw
/// Win32 code is kept so callers can recognise "already exists".
fn write_route(spec: &RouteSpec, add: bool) -> io::Result<()> {
    let row = forward_row(spec).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: plain data; InitializeIpForwardEntry sets the defaults.
    let mut mib: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: `mib` is a live, writable row.
    unsafe { InitializeIpForwardEntry(&mut mib) };
    mib.InterfaceIndex = row.interface;
    mib.DestinationPrefix.Prefix = sockaddr_inet(row.destination);
    mib.DestinationPrefix.PrefixLength = row.prefix;
    mib.NextHop = sockaddr_inet(row.next_hop);
    mib.Metric = row.metric;
    mib.Protocol = MIB_IPPROTO_NETMGMT;
    // SAFETY: `mib` is fully initialised for the duration of the call.
    let rc = unsafe {
        if add {
            CreateIpForwardEntry2(&mib)
        } else {
            DeleteIpForwardEntry2(&mib)
        }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc as i32))
    }
}

fn sockaddr_inet(ip: IpAddr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            sa.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        // Network order in memory.
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
        }
        IpAddr::V6(v6) => {
            sa.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
        }
    }
    sa
}

fn ip_of(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family field overlays both variants; it selects which one
    // the rest of the union holds.
    unsafe {
        match sa.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn luid_index(luid: &NET_LUID_LH) -> io::Result<u32> {
    let mut index = 0u32;
    // SAFETY: `luid` is live and `index` writable.
    win32(
        unsafe { ConvertInterfaceLuidToIndex(luid, &mut index) },
        "ConvertInterfaceLuidToIndex",
    )?;
    Ok(index)
}

/// `RegistrationEnabled = 0` and `RegisterAdapterName = 0` on the Segue
/// adapter, so the DNS Client never registers its address in a domain's
/// zone. Windows 10 2004 and later.
fn disable_dns_registration() -> io::Result<()> {
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_REGISTRATION_ENABLED | DNS_SETTING_REGISTER_ADAPTER_NAME),
        RegistrationEnabled: 0,
        RegisterAdapterName: 0,
        ..Default::default()
    };
    // SAFETY: `settings` is live for the call; its string fields are null,
    // and the flags say they are not being set.
    win32(
        unsafe { SetInterfaceDnsSettings(GUID::from_u128(ADAPTER_GUID), &settings) },
        "SetInterfaceDnsSettings",
    )
}

/// MTU, a fixed metric of zero, no DAD and no router discovery: the settings
/// a tunnel needs for its routes to be preferred and its address usable at
/// once.
fn set_interface(luid: &NET_LUID_LH, family: ADDRESS_FAMILY, mtu: u32) -> io::Result<()> {
    // SAFETY: plain data; InitializeIpInterfaceEntry sets the defaults.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: `row` is live and writable throughout.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = *luid;
    let what = if family == AF_INET { "IPv4" } else { "IPv6" };
    // SAFETY: as above.
    win32(
        unsafe { GetIpInterfaceEntry(&mut row) },
        &format!("GetIpInterfaceEntry {what}"),
    )?;
    row.NlMtu = mtu;
    row.UseAutomaticMetric = false;
    row.Metric = 0;
    row.DadTransmits = 0;
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    if family == AF_INET {
        // SetIpInterfaceEntry rejects an IPv4 row with a site prefix.
        row.SitePrefixLength = 0;
    }
    // SAFETY: as above.
    win32(
        unsafe { SetIpInterfaceEntry(&mut row) },
        &format!("SetIpInterfaceEntry {what}"),
    )
}

fn add_address(luid: &NET_LUID_LH, ip: IpAddr, prefix: u8) -> io::Result<()> {
    // SAFETY: plain data; InitializeUnicastIpAddressEntry sets the defaults.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: `row` is live and writable throughout.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.Address = sockaddr_inet(ip);
    row.InterfaceLuid = *luid;
    row.OnLinkPrefixLength = prefix;
    row.DadState = IpDadStatePreferred;
    // SAFETY: as above.
    let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
    let err = io::Error::from_raw_os_error(rc as i32);
    if rc == 0 || super::route_add_already_present(&err) {
        return Ok(());
    }
    Err(io::Error::new(
        err.kind(),
        format!("CreateUnicastIpAddressEntry {ip}/{prefix}: {err} (error {rc})"),
    ))
}

/// Unicast addresses assigned to any local interface.
fn local_addresses() -> io::Result<BTreeSet<IpAddr>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: `table` is an out-pointer; FreeMibTable releases it.
    win32(
        unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) },
        "GetUnicastIpAddressTable",
    )?;
    let mut out = BTreeSet::new();
    // SAFETY: the table holds NumEntries rows starting at `Table`, and is not
    // freed until after this loop.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if let Some(ip) = ip_of(&row.Address) {
                if !ip.is_unspecified() {
                    out.insert(ip);
                }
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(out)
}

/// Snapshot of the IPv4 + IPv6 forward tables, annotated with effective route
/// metrics (`ForwardRow.Metric + IpInterfaceRow.Metric`) and interface up/down
/// status so [`super::select_physical_path`] picks the active physical NIC
/// while WinTun half-routes and earlier exclusion routes are installed.
fn dump_rib(adapter_index: u32) -> io::Result<Vec<RibEntry>> {
    let mut if_table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: `if_table` is an out-pointer; FreeMibTable releases it.
    win32(unsafe { GetIfTable2(&mut if_table) }, "GetIfTable2")?;
    let mut if_up = BTreeMap::new();
    // SAFETY: `if_table` holds `NumEntries` rows and is freed at block end.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*if_table).Table.as_ptr(), (*if_table).NumEntries as usize);
        for row in rows {
            let up = row.InterfaceIndex != 0
                && row.InterfaceIndex != adapter_index
                && row.Type != IF_TYPE_SOFTWARE_LOOPBACK
                && row.OperStatus == IfOperStatusUp;
            if_up.insert(row.InterfaceIndex, up);
        }
        FreeMibTable(if_table.cast());
    }

    let mut ipif_table: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
    // SAFETY: `ipif_table` is an out-pointer; FreeMibTable releases it.
    win32(
        unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut ipif_table) },
        "GetIpInterfaceTable",
    )?;
    let mut ipif = BTreeMap::new();
    // SAFETY: `ipif_table` holds `NumEntries` rows and is freed at block end.
    unsafe {
        let rows = std::slice::from_raw_parts(
            (*ipif_table).Table.as_ptr(),
            (*ipif_table).NumEntries as usize,
        );
        for row in rows {
            ipif.insert(
                (row.InterfaceIndex, row.Family),
                (row.Metric, row.Connected),
            );
        }
        FreeMibTable(ipif_table.cast());
    }

    let mut fwd_table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: `fwd_table` is an out-pointer; FreeMibTable releases it.
    win32(
        unsafe { GetIpForwardTable2(AF_UNSPEC, &mut fwd_table) },
        "GetIpForwardTable2",
    )?;
    let mut entries = Vec::new();
    // SAFETY: `fwd_table` holds `NumEntries` rows and is freed at block end.
    unsafe {
        let rows = std::slice::from_raw_parts(
            (*fwd_table).Table.as_ptr(),
            (*fwd_table).NumEntries as usize,
        );
        for row in rows {
            let Some(destination) = ip_of(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            if destination.is_multicast() || row.InterfaceIndex == 0 {
                continue;
            }
            let max_bits = if destination.is_ipv4() { 32 } else { 128 };
            let prefix = row.DestinationPrefix.PrefixLength;
            if prefix > max_bits {
                continue;
            }
            let family = if destination.is_ipv4() {
                AF_INET
            } else {
                AF_INET6
            };
            let gateway = ip_of(&row.NextHop).filter(|ip| !ip.is_unspecified());
            if let Some(gw) = gateway {
                if gw.is_ipv4() != destination.is_ipv4() {
                    continue;
                }
            }
            let (if_metric, connected) = ipif
                .get(&(row.InterfaceIndex, family))
                .copied()
                .unwrap_or((0, true));
            let up = if_up.get(&row.InterfaceIndex).copied().unwrap_or(false);
            let excluded_interface = row.InterfaceIndex == adapter_index || !up || !connected;
            entries.push(RibEntry {
                destination,
                prefix,
                gateway,
                index: row.InterfaceIndex,
                metric: row.Metric.saturating_add(if_metric),
                ifscope: false,
                excluded_interface,
            });
        }
        FreeMibTable(fwd_table.cast());
    }
    Ok(entries)
}

/// The physical next hop for `dest`, before any Segue route exists.
fn probe(dest: IpAddr, adapter_index: u32) -> io::Result<PhysicalPath> {
    let target = sockaddr_inet(dest);
    // SAFETY: plain data, written by GetBestRoute2.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    let mut source = SOCKADDR_INET::default();
    // SAFETY: a null LUID and zero index ask for the best route over every
    // interface; `target`, `row` and `source` are live for the call.
    let rc = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &target,
            0,
            &mut row,
            &mut source,
        )
    };
    win32(rc, &format!("physical route for {dest}: GetBestRoute2"))?;
    let index = row.InterfaceIndex;
    if index == 0 {
        return Err(io::Error::other(format!(
            "physical route for {dest}: no interface"
        )));
    }
    if index == adapter_index {
        return Err(io::Error::other(format!(
            "physical route for {dest} is already on the Segue adapter"
        )));
    }
    let (gateway, on_link) = match ip_of(&row.NextHop) {
        Some(gw) if !gw.is_unspecified() => (gw, false),
        _ => (dest, true),
    };
    Ok(PhysicalPath {
        gateway,
        index,
        on_link,
    })
}
