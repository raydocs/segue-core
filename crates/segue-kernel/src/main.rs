//! segue-kernel run [--state-dir DIR] [--log PATH] <kernel.json>
//! segue-kernel policy-keygen <key-file> # prints the public key (base64)
//! segue-kernel sign-bundle --key F --key-id N <body.json> > policy.bundle
//!
//! `policy-keygen` / `sign-bundle` are dev tools standing in for the
//! control plane's policy compiler (CONTROL_PLANE_SPEC §6).
//!
//! Exit codes are [`segue_kernel::process::ExitCode`]: 0 clean (also
//! `--help`), 1 runtime, 2 usage, 3 config or state path, 4 tun setup.
//! `SIGTERM` and `SIGINT` close the tunnel flows, remove utun routes, flush
//! the fake-IP journal, remove the control token and exit 0. The same
//! cleanup runs when a listener or the tun stack fails; that path still
//! exits 1. Tun setup failure (utun, address, routes) exits 4 and removes
//! any route it already added.

use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use segue_engine::{TunFdClosePolicy, TunFdConfig, TunFdPacketFormat, TunFdRuntime};
use segue_kernel::config::KernelConfig;
use segue_kernel::control::{self, Control};
use segue_kernel::dial::EngineDialer;
use segue_kernel::dns::{serve_tcp, serve_udp, SmartDns};
use segue_kernel::fakeip::FakeIpPool;
use segue_kernel::killswitch::FlowPosture;
use segue_kernel::policy;
use segue_kernel::process::{self, Args, ExitCode as Code, Log, RunArgs, RunFailure};
use segue_kernel::session::KernelDialer;
use segue_kernel::socks::{serve, Kernel};
use segue_kernel::tun::TunStack;
use segue_kernel::tun_setup::{
    woke_from_sleep, RefreshOutcome, RouteWatch, TunAddress, TunSession,
};
use segue_kernel::udp::Udp;
use segue_transport::TransportDialer;
use segue_tun::{TunConfig, TunEndpoint};

fn usage_text() {
    eprintln!(
        "\
usage:
  segue-kernel [run] [--state-dir DIR] [--log PATH] <kernel.json>
  segue-kernel policy-keygen <key-file>
  segue-kernel sign-bundle --key F --key-id N <body.json>

exit codes: 0 clean shutdown or --help, 1 runtime failure, 2 usage,
            3 config or state path rejected, 4 tun setup failed"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match process::parse_args(&args) {
        Ok(Args::Help) => {
            usage_text();
            Code::Clean.to_process()
        }
        Ok(Args::Keygen(path)) => tool(keygen(&path)),
        Ok(Args::Sign(rest)) => tool(sign(&rest)),
        Ok(Args::Run(run)) => match run_kernel(&run) {
            Ok(code) => code.to_process(),
            Err(e) => {
                eprintln!("segue-kernel: {e}");
                e.code().to_process()
            }
        },
        Err(e) => {
            eprintln!("segue-kernel: {e}");
            usage_text();
            Code::Usage.to_process()
        }
    }
}

/// Dev tools keep the historical "1 on any error" status.
fn tool(result: Result<(), Box<dyn std::error::Error>>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("segue-kernel: {e}");
            ExitCode::FAILURE
        }
    }
}

fn keygen(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if path.exists() {
        return Err(format!("{} exists; refusing to overwrite", path.display()).into());
    }
    let (private, public) = policy::generate_key();
    policy::write_private_key(path, &private)?;
    println!("{public}");
    Ok(())
}

fn sign(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (mut key, mut key_id, mut body) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key = it.next().cloned(),
            "--key-id" => key_id = it.next().map(|v| v.parse::<u32>()).transpose()?,
            p if body.is_none() && !p.starts_with('-') => body = Some(p.to_string()),
            other => return Err(format!("unexpected argument {other:?}").into()),
        }
    }
    let (Some(key), Some(key_id), Some(body)) = (key, key_id, body) else {
        return Err("sign-bundle needs --key, --key-id and a body file".into());
    };
    let private = policy::read_private_key(Path::new(&key))?;
    let body = std::fs::read(&body)?;
    println!("{}", policy::sign(&private, key_id, &body)?);
    Ok(())
}

fn run_kernel(args: &RunArgs) -> Result<Code, RunFailure> {
    // launchd starts daemons with 256 open files; every flow takes one.
    #[cfg(unix)]
    let _ = segue_engine::raise_nofile_limit();
    if let Some(dir) = &args.state_dir {
        process::create_state_dir(dir)
            .map_err(|e| RunFailure::config(format!("state dir {}: {e}", dir.display())))?;
    }
    let log = Arc::new(Log::open(args.log.as_deref()).map_err(|e| {
        let path = args.log.as_deref().unwrap_or(Path::new("-"));
        RunFailure::config(format!("log {}: {e}", path.display()))
    })?);
    let result = run_loaded(args, &log);
    if let Err(failure) = &result {
        // stderr still comes from main. --log used to miss this: tun setup
        // exits 4 after the policy lines, and the helper only reads the file.
        log.record(failure);
    }
    result
}

fn run_loaded(args: &RunArgs, log: &Arc<Log>) -> Result<Code, RunFailure> {
    let text = std::fs::read_to_string(&args.config)
        .map_err(|e| RunFailure::config(format!("{}: {e}", args.config.display())))?;
    let base = args.config.parent().unwrap_or(Path::new("."));
    let config = KernelConfig::parse_with(&text, base, args.state_dir.as_deref())
        .map_err(RunFailure::config)?;
    for line in &config.policy_log {
        log.line(line);
    }
    // One worker thread: the target is a phone VPN extension.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| RunFailure::runtime(format!("runtime: {e}")))?;
    runtime.block_on(run_session(&config, log))
}

async fn run_session(config: &KernelConfig, log: &Arc<Log>) -> Result<Code, RunFailure> {
    let relays: Vec<_> = config.exits.iter().map(|e| e.relay.ip()).collect();
    // Route install is synchronous and must finish before any dial, while the
    // system default route is still the physical one. Nothing else is running
    // on this thread yet.
    let tun = TunSession::prepare(config.tun.as_ref(), &config.outbounds, &relays)
        .map_err(RunFailure::tun)?;
    for note in tun.notes() {
        log.line(note);
    }
    let transport = match tun.protector() {
        Some(protector) => TransportDialer::system_with_socket_protector(Some(protector)),
        None => TransportDialer::system(),
    }
    .map_err(|e| RunFailure::runtime(format!("transport: {e}")))?;
    let dialer = Arc::new(
        KernelDialer::new(
            Arc::new(
                EngineDialer::with_transport_dialer(&config.outbounds, Arc::new(transport))
                    .map_err(|e| RunFailure::runtime(format!("dialer: {e}")))?,
            ),
            config.exits.clone(),
            config.segue.clone(),
            config.home.clone(),
        )
        .with_warm_carrier(true)
        .with_carrier_kinds(config.carrier_kinds.clone()),
    );
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|e| RunFailure::runtime(format!("listen {}: {e}", config.listen)))?;
    let listen_at = listener
        .local_addr()
        .map_err(|e| RunFailure::runtime(format!("listen: {e}")))?;
    log.line(format!("listening on {listen_at}"));
    // `POST /v1/wake`: the helper saw the system wake.
    let mut wake = Arc::new(tokio::sync::Notify::new());
    if let Some(c) = &config.control {
        let l = tokio::net::TcpListener::bind(c.listen)
            .await
            .map_err(|e| RunFailure::runtime(format!("control {}: {e}", c.listen)))?;
        let addr = l
            .local_addr()
            .map_err(|e| RunFailure::runtime(format!("control: {e}")))?;
        let token = control::new_token();
        control::write_token_file(&c.token_file, addr, &token)
            .map_err(|e| RunFailure::runtime(format!("token {}: {e}", c.token_file.display())))?;
        log.line(format!(
            "control on {addr} (token in {})",
            c.token_file.display()
        ));
        let ctl = Arc::new(
            Control::new(dialer.clone(), config.policy.clone(), token)
                .with_ticket_file(config.ticket_file.clone()),
        );
        if let Some(name) = tun.name() {
            ctl.set_tun(
                Some(name.to_string()),
                segue_kernel::control::TunSnapshot::INSTALLED,
            );
            ctl.set_tun_luid(tun.luid());
        }
        wake = ctl.wake_signal();
        tokio::spawn(control::serve(l, ctl));
    }
    let mut fake_ip = None;
    let mut smart = None;
    if let Some(d) = &config.dns {
        // Key + bindings persisted (spec §5.2.2), so a restart never
        // reinterprets an address a client still caches.
        let (pool, lines) = FakeIpPool::open(
            d.fake_ip_base,
            d.fake_ip_prefix,
            d.fake_ip_ttl,
            d.fake_ip_grace,
            d.fake_ip_max_entries,
            d.fake_ip_state.as_deref(),
        )
        .map_err(|e| RunFailure::runtime(format!("fake-ip: {e}")))?;
        for line in lines {
            log.line(line);
        }
        let pool = Arc::new(pool);
        {
            // New bindings are journaled (on the pool's persistence
            // thread) before their answer; this only keeps last-use
            // times and compacts the journal, also off this thread.
            let pool = pool.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(segue_kernel::fakeip::SAVE_INTERVAL);
                loop {
                    tick.tick().await;
                    if let Err(e) = pool.save_durable().await {
                        eprintln!("segue-kernel: fake-ip state: {e}");
                    }
                }
            });
        }
        let dns = Arc::new(SmartDns::new(
            config.policy.clone(),
            pool.clone(),
            d.settings.clone(),
        ));
        if tun.interface_index() != 0 {
            dns.set_upstream_interfaces(tun.interface_index(), tun.v6_interface_index());
        }
        smart = Some(dns.clone());
        let udp = tokio::net::UdpSocket::bind(d.listen)
            .await
            .map_err(|e| RunFailure::runtime(format!("dns {}: {e}", d.listen)))?;
        let tcp = tokio::net::TcpListener::bind(d.listen)
            .await
            .map_err(|e| RunFailure::runtime(format!("dns {}: {e}", d.listen)))?;
        let dns_at = udp
            .local_addr()
            .map_err(|e| RunFailure::runtime(format!("dns: {e}")))?;
        log.line(format!("dns on {dns_at} (udp+tcp)"));
        tokio::spawn(serve_udp(udp, dns.clone()));
        tokio::spawn(serve_tcp(tcp, dns));
        fake_ip = Some(pool);
    }
    let flows: Arc<dyn FlowPosture> = dialer.clone();
    let kernel = Arc::new(Kernel {
        policy: config.policy.clone(),
        dialer: dialer.clone(),
        fake_ip: fake_ip.clone(),
        sniff: config.sniff,
        udp: config.udp.clone().map(|u| Arc::new(Udp::new(u))),
        hidden: Default::default(),
        flows: Some(flows),
    });
    #[cfg(unix)]
    let mut tun_task = match (tun.raw_fd(), config.tun.as_ref()) {
        (Some(fd), Some(addr)) => Some(drive_tun(fd, addr, kernel.clone(), smart.clone())?),
        (Some(_), None) => return Err(RunFailure::tun("utun fd without a tun address")),
        _ => None,
    };
    #[cfg(windows)]
    let mut tun_task = match (tun.wintun(), config.tun.as_ref()) {
        (Some(session), Some(addr)) => {
            Some(drive_tun(session, addr, kernel.clone(), smart.clone())?)
        }
        (Some(_), None) => return Err(RunFailure::tun("wintun session without a tun address")),
        _ => None,
    };
    #[cfg(not(any(unix, windows)))]
    let mut tun_task: Option<TunDrive> = None;
    let route_watch = route_source(tun.watch(), log);
    let tun = Arc::new(Mutex::new(tun));
    let route_task = route_watch.map(|watch| {
        tokio::spawn(follow_routes(
            watch,
            tun.clone(),
            dialer,
            smart,
            wake,
            log.clone(),
        ))
    });
    let stopped = tokio::select! {
        r = serve(listener, kernel) => Stop::Serve(r),
        r = wait_tun(tun_task.as_mut()) => Stop::Tun(r),
        name = wait_for_stop() => Stop::Signal(name),
    };
    if let Some(task) = route_task {
        task.abort();
        let _ = task.await;
    }
    // Stop the pump before closing the control fd so its duplicate is gone.
    // shutdown() then removes the split routes and closes the utun fd.
    // SIGKILL skips this; the kernel closes the process's fds instead.
    if let Some(drive) = tun_task {
        drive.pump.stop().await;
        if !matches!(stopped, Stop::Tun(_)) {
            drive.handle.abort();
            let _ = drive.handle.await;
        }
    }
    tun.lock().unwrap_or_else(|e| e.into_inner()).shutdown();
    if let Some(pool) = fake_ip {
        if let Err(e) = pool.save_durable().await {
            log.line(format!("fake-ip state: {e}"));
        }
    }
    if let Some(c) = &config.control {
        if let Err(e) = std::fs::remove_file(&c.token_file) {
            if e.kind() != io::ErrorKind::NotFound {
                log.line(format!("token {}: {e}", c.token_file.display()));
            }
        }
    }
    match stopped {
        Stop::Signal(name) => {
            log.line(format!("{name}, stopped"));
            Ok(Code::Clean)
        }
        Stop::Serve(Ok(())) => {
            log.line("stopped");
            Ok(Code::Clean)
        }
        Stop::Serve(Err(e)) => Err(RunFailure::runtime(format!("socks: {e}"))),
        Stop::Tun(Ok(())) => {
            log.line("tun closed, stopped");
            Ok(Code::Clean)
        }
        Stop::Tun(Err(e)) => Err(RunFailure::runtime(format!("tun: {e}"))),
    }
}

struct TunDrive {
    #[cfg(unix)]
    pump: TunFdRuntime,
    #[cfg(windows)]
    pump: segue_wintun::WintunPump,
    #[cfg(not(any(unix, windows)))]
    pump: NoPump,
    handle: tokio::task::JoinHandle<io::Result<()>>,
}

#[cfg(not(any(unix, windows)))]
struct NoPump;

#[cfg(not(any(unix, windows)))]
impl NoPump {
    async fn stop(self) {}
}

/// The netstack task for `addr`, reading and writing `endpoint`.
fn spawn_stack(
    addr: &TunAddress,
    endpoint: Arc<TunEndpoint>,
    kernel: Arc<Kernel>,
    dns: Option<Arc<SmartDns>>,
) -> tokio::task::JoinHandle<io::Result<()>> {
    let mut stack = TunStack::for_kernel(kernel, dns);
    stack.config.mtu = addr.mtu as usize;
    stack.config.v4_addr = addr.v4;
    if let Some(v6) = &addr.v6 {
        stack.config.v6_addr = v6.addr;
    }
    tokio::spawn(stack.run(endpoint))
}

fn tun_endpoint(addr: &TunAddress) -> Arc<TunEndpoint> {
    Arc::new(TunEndpoint::new(TunConfig {
        mtu: addr.mtu as usize,
        queue_depth: 512,
    }))
}

/// Windows: a WinTun ring session pumped into the same netstack.
#[cfg(windows)]
fn drive_tun(
    session: Arc<segue_wintun::Session>,
    addr: &TunAddress,
    kernel: Arc<Kernel>,
    dns: Option<Arc<SmartDns>>,
) -> Result<TunDrive, RunFailure> {
    let endpoint = tun_endpoint(addr);
    let pump = segue_wintun::WintunPump::start(session, endpoint.clone())
        .map_err(|e| RunFailure::tun(format!("wintun pump: {e}")))?;
    let handle = spawn_stack(addr, endpoint, kernel, dns);
    Ok(TunDrive { pump, handle })
}

#[cfg(unix)]
fn drive_tun(
    fd: std::os::raw::c_int,
    addr: &TunAddress,
    kernel: Arc<Kernel>,
    dns: Option<Arc<SmartDns>>,
) -> Result<TunDrive, RunFailure> {
    let endpoint = tun_endpoint(addr);
    // Borrowed: this runtime duplicates the control fd and must not close
    // the caller's. `tun.shutdown` closes that fd after `runtime.stop()`
    // drops the duplicate.
    let pump = TunFdRuntime::start(
        TunFdConfig::new(
            fd,
            TunFdPacketFormat::DarwinUtun,
            TunFdClosePolicy::Borrowed,
        ),
        endpoint.clone(),
    )
    .map_err(|e| RunFailure::tun(format!("utun fd: {e}")))?;
    let handle = spawn_stack(addr, endpoint, kernel, dns);
    Ok(TunDrive { pump, handle })
}

/// The tun task, or a future that never completes when tun mode is off.
async fn wait_tun(drive: Option<&mut TunDrive>) -> io::Result<()> {
    let Some(drive) = drive else {
        std::future::pending::<()>().await;
        return Ok(());
    };
    // On Windows a dead reader means the adapter carries nothing inbound:
    // stop rather than look connected.
    #[cfg(windows)]
    let joined = tokio::select! {
        r = &mut drive.handle => r,
        () = drive.pump.reader_stopped() => {
            return Err(io::Error::other("wintun session ended"));
        }
    };
    #[cfg(not(windows))]
    let joined = (&mut drive.handle).await;
    match joined {
        Ok(result) => result,
        Err(e) => Err(io::Error::other(format!("tun task: {e}"))),
    }
}

enum Stop {
    Serve(io::Result<()>),
    Tun(io::Result<()>),
    Signal(&'static str),
}

/// `SIGTERM` or `SIGINT`. A handler that cannot be installed does not
/// pretend the signal arrived; the process keeps serving.
async fn wait_for_stop() -> &'static str {
    tokio::select! {
        name = wait_sigterm() => name,
        r = tokio::signal::ctrl_c() => {
            if let Err(e) = r {
                eprintln!("segue-kernel: SIGINT handler: {e}");
                std::future::pending::<()>().await;
            }
            "SIGINT"
        }
    }
}

#[cfg(unix)]
async fn wait_sigterm() -> &'static str {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut sig) => {
            sig.recv().await;
            "SIGTERM"
        }
        Err(e) => {
            eprintln!("segue-kernel: SIGTERM handler: {e}");
            std::future::pending::<&'static str>().await
        }
    }
}

#[cfg(not(unix))]
async fn wait_sigterm() -> &'static str {
    std::future::pending::<&'static str>().await
}

const ROUTE_SETTLE: Duration = Duration::from_millis(40);
/// Route and clock check while idle. The helper's `POST /v1/wake` makes a
/// wake immediate; this only catches one nobody signalled.
const WAKE_CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// Check pace while offline or while recovery probes are left.
const RECOVERY_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const RECOVERY_PROBES: u8 = 6;

struct AbortTask(Option<tokio::task::JoinHandle<()>>);

impl AbortTask {
    fn is_running(&self) -> bool {
        self.0.as_ref().is_some_and(|h| !h.is_finished())
    }

    fn replace(&mut self, handle: tokio::task::JoinHandle<()>) {
        if let Some(old) = self.0.replace(handle) {
            old.abort();
        }
    }
}

impl Drop for AbortTask {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

enum RouteSource {
    Watching(RouteWatch),
    Polling,
}

fn route_source(result: io::Result<Option<RouteWatch>>, log: &Log) -> Option<RouteSource> {
    match result {
        Ok(w) => w.map(RouteSource::Watching),
        Err(e) => {
            log.line(format!("route watcher unavailable: {e}"));
            Some(RouteSource::Polling)
        }
    }
}

impl RouteSource {
    async fn changed(&mut self) -> io::Result<()> {
        match self {
            Self::Watching(watch) => watch.changed().await,
            Self::Polling => std::future::pending().await,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn watch_failure_keeps_recovery_alive_but_socks_only_does_not_poll() {
    let log = Log::stderr();
    assert!(route_source(Ok(None), &log).is_none());
    let mut source = route_source(Err(io::Error::other("registration failed")), &log).unwrap();
    assert!(matches!(source, RouteSource::Polling));
    assert!(tokio::time::timeout(WAKE_CHECK_INTERVAL, source.changed())
        .await
        .is_err());
}

async fn follow_routes(
    mut watch: RouteSource,
    tun: Arc<Mutex<TunSession>>,
    dialer: Arc<KernelDialer>,
    smart: Option<Arc<SmartDns>>,
    wake: Arc<tokio::sync::Notify>,
    log: Arc<Log>,
) {
    let mut last_mono = Instant::now();
    let mut last_wall = SystemTime::now();
    let mut wake_pending = false;
    let mut offline = false;
    let mut probe_budget: u8 = 0;
    let mut probe_task = AbortTask(None);

    loop {
        let check = if offline || probe_budget > 0 {
            RECOVERY_CHECK_INTERVAL
        } else {
            WAKE_CHECK_INTERVAL
        };
        let from_watch = tokio::select! {
            () = wake.notified() => {
                wake_pending = true;
                log.line("system wake signalled; refreshing routes and carriers");
                false
            }
            res = watch.changed() => {
                if let Err(e) = res {
                    log.line(format!("route watcher: {e}"));
                    watch = RouteSource::Polling;
                    continue;
                }
                tokio::time::sleep(ROUTE_SETTLE).await;
                if let RouteSource::Watching(active) = &mut watch {
                    active.drain();
                }
                true
            }
            () = tokio::time::sleep(check) => false,
        };

        // Reopen before the snapshot so changes during recovery aren't lost.
        let polling = matches!(watch, RouteSource::Polling);
        if polling {
            let session = tun.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(Some(reopened)) = session.watch() {
                watch = RouteSource::Watching(reopened);
                log.line("route watcher restored");
            }
        }

        let now_mono = Instant::now();
        let now_wall = SystemTime::now();
        let mono_elapsed = now_mono.saturating_duration_since(last_mono);
        let wall_elapsed = now_wall.duration_since(last_wall).ok();
        last_mono = now_mono;
        last_wall = now_wall;

        if !wake_pending && woke_from_sleep(check, mono_elapsed, wall_elapsed) {
            wake_pending = true;
            log.line("system wake detected; refreshing routes and carriers");
        }

        if from_watch || wake_pending || offline || polling {
            let refreshed = tun
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .refresh(wake_pending);
            match refreshed {
                Ok(RefreshOutcome::Unchanged) => {
                    offline = false;
                }
                Ok(RefreshOutcome::Offline) => {
                    if !offline {
                        log.line("physical route offline; holding tunnel and AI lock");
                    }
                    offline = true;
                    continue;
                }
                Ok(RefreshOutcome::Rebound {
                    v4_index,
                    v6_index,
                    note,
                }) => {
                    offline = false;
                    wake_pending = false;
                    log.line(&note);
                    if let Some(dns) = &smart {
                        if v4_index != 0 {
                            dns.set_upstream_interfaces(v4_index, v6_index);
                        }
                    }
                    dialer.on_network_change();
                    probe_budget = RECOVERY_PROBES;
                    if !dialer.has_live_sessions() || dialer.needs_recovery_probe() {
                        probe_budget = probe_budget.saturating_sub(1);
                        let dialer = dialer.clone();
                        probe_task.replace(tokio::spawn(async move {
                            let _ = dialer.probe().await;
                        }));
                    }
                    continue;
                }
                Err(e) => {
                    log.line(format!("route refresh: {e}"));
                    offline = true;
                    continue;
                }
            }
            if !polling {
                continue;
            }
        }

        if probe_budget > 0 {
            if !dialer.needs_recovery_probe() {
                probe_budget = 0;
            } else if !probe_task.is_running() {
                probe_budget -= 1;
                let dialer = dialer.clone();
                probe_task.replace(tokio::spawn(async move {
                    let _ = dialer.probe().await;
                }));
            }
        }
    }
}
