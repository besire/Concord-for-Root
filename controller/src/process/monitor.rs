use super::{Guardian, signals::Signals, spawn_core};
use crate::{
    Controller,
    core::CONTROL,
    now,
    platform::{poll, wait},
    recovery::{CRASHED, SUPERVISOR_LOCK},
};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixListener;
use std::process::Child;
use std::time::{Duration, Instant};

/// A single command per connection. Do not allow a silent client to hold
/// the monitor indefinitely.
fn answer(listener: &UnixListener, pid: u32) -> io::Result<bool> {
    let (mut socket, _) = listener.accept()?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    socket.set_write_timeout(Some(Duration::from_secs(1)))?;
    let mut op = [0];
    socket.read_exact(&mut op)?;
    let _ = write!(socket, "{pid}");
    Ok(op[0] == b'x')
}

fn terminate(child: &mut Child, signals: &mut Signals) {
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    // SAFETY: only this thread reaps this specific unreaped child.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let until = Instant::now() + Duration::from_secs(4);
    let mut fds = [poll(signals.fd(), libc::POLLIN)];
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        if !wait(&mut fds, Some(left)).unwrap_or(false) || signals.consume().is_err() {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn eligible(last: Option<Instant>, current: Instant) -> bool {
    last.is_none_or(|time| current.duration_since(time) > Duration::from_secs(60))
}

impl Controller {
    fn watch_module(&self) -> io::Result<File> {
        use std::os::unix::ffi::OsStrExt;
        let dir = self.module_dir().ok_or(io::ErrorKind::InvalidInput)?;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
        // SAFETY: the new descriptor is owned by File and path is NUL-terminated.
        unsafe {
            let fd = libc::inotify_init1(libc::IN_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let file = File::from_raw_fd(fd);
            if libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_CREATE | libc::IN_MOVED_TO) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(file)
        }
    }

    pub fn supervise(&self) -> anyhow::Result<()> {
        super::detach_cgroups();
        let Some(lock) = self.store.try_lock(SUPERVISOR_LOCK)? else {
            return Ok(());
        };
        let mut module = self.watch_module()?;
        let mut signals = Signals::install()?;
        let mut watch = Some(Guardian::arm(self, &lock).inspect_err(|_| {
            if let Ok(writer) = self.writer() {
                writer.fault("无法启动异常恢复进程");
            }
        })?);
        let mut reason = b'x';
        let result = (|| -> io::Result<()> {
            let path = self.store.path(CONTROL);
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path)?;
            listener.set_nonblocking(true)?;
            let mut child = spawn_core(self).inspect_err(|_| {
                if let Ok(writer) = self.writer() {
                    writer.fault("核心无法执行");
                }
            })?;
            let _ = self.store.save_json("started", &now());
            reason = self.monitor(
                &listener,
                &lock,
                &mut signals,
                &mut child,
                &mut watch,
                &mut module,
            );
            let _ = self.store.remove("started");
            Ok(())
        })();
        let _ = self.store.remove(CONTROL);
        if let Some(guard) = watch {
            guard.finish(reason);
        }
        Ok(result?)
    }

    fn monitor(
        &self,
        listener: &UnixListener,
        lock: &File,
        signals: &mut Signals,
        core: &mut Child,
        watch: &mut Option<Guardian>,
        module: &mut File,
    ) -> u8 {
        #[cfg(target_os = "android")]
        self.watch_routes();
        self.schedule_updates();
        let mut last = None;
        let mut fds = [
            poll(signals.fd(), libc::POLLIN),
            poll(listener.as_raw_fd(), libc::POLLIN),
            poll(module.as_raw_fd(), libc::POLLIN),
        ];
        let mut disabled = self.module_disabled();
        let reason = loop {
            if disabled {
                break b'x';
            }
            if wait(&mut fds, None).is_err() {
                break b's';
            }
            if fds[2].revents != 0 {
                let _ = module.read(&mut [0; 4096]);
                disabled = self.module_disabled();
                continue;
            }
            if fds[0].revents != 0 {
                let stop = signals.consume().unwrap_or(true);
                if !matches!(core.try_wait(), Ok(None)) {
                    if let Ok(writer) = self.writer() {
                        writer.fault(CRASHED);
                        let _ = writer.cleanup(false);
                    }
                    return b'c';
                }
                if stop {
                    break b's';
                }
                if watch.as_mut().is_some_and(Guardian::exited) {
                    *watch = None;
                    let current = Instant::now();
                    if eligible(last, current) {
                        last = Some(current);
                        *watch = Guardian::arm(self, lock).ok();
                    }
                    if watch.is_none() {
                        if let Ok(writer) = self.writer() {
                            writer.fault("恢复进程不可用，已停止服务，请检查系统限制");
                        }
                        break b'x';
                    }
                }
            }
            if fds[1].revents != 0 && answer(listener, core.id()).unwrap_or(false) {
                break b'x';
            }
        };
        if let Ok(writer) = self.writer() {
            let _ = writer.cleanup_after_crash();
            if disabled {
                let _ =
                    crate::network::release_protection(&self.store, &crate::network::system_run);
            }
        }
        terminate(core, signals);
        reason
    }
}

#[cfg(any(target_os = "android", test))]
fn attach_target(
    store: &crate::store::Store,
    target: crate::network::Target,
    run: &crate::network::NetRun<'_>,
) -> bool {
    use crate::{network, recovery::INTERRUPTED};
    if network::preflight(&target, run).is_err() {
        return false;
    }
    let Ok(mut fresh) = network::new_session(target) else {
        return false;
    };
    if store.save_json(network::CAPTURE_FILE, &fresh).is_err() {
        return false;
    }
    if network::attach(store, &mut fresh, run).is_err() {
        return false;
    }
    if network::verify_policy(&fresh, run).is_err()
        || store.save_json(network::CAPTURE_FILE, &fresh).is_err()
    {
        let _ = network::detach(store, &mut fresh, run);
        return false;
    }
    let _ = store.remove(INTERRUPTED);
    true
}

#[cfg(any(target_os = "android", test))]
fn route_event(read: io::Result<usize>) -> bool {
    match read {
        Ok(n) => n > 0,
        Err(e) => e.raw_os_error() == Some(libc::ENOBUFS),
    }
}

#[cfg(any(target_os = "android", test))]
fn route_delay(failures: usize) -> Option<Duration> {
    Some(Duration::from_secs(match failures {
        1 => 1,
        2 => 3,
        3 => 10,
        4 => 30,
        _ => return None,
    }))
}

#[cfg(any(target_os = "android", test))]
fn default_sources(run: &crate::network::NetRun<'_>) -> Vec<String> {
    [("-4", "192.0.2.1"), ("-6", "2001:db8::1")]
        .into_iter()
        .filter_map(|(family, destination)| {
            let route = run("ip", &[family, "route", "get", destination]).ok()?;
            let mut fields = route.split_whitespace();
            fields.find(|s| *s == "src")?;
            fields.next().map(String::from)
        })
        .collect()
}

#[cfg(any(target_os = "android", test))]
fn check_routes(
    ctl: &Controller,
    lost: &mut Option<crate::network::Target>,
    run: &crate::network::NetRun<'_>,
) -> anyhow::Result<bool> {
    use crate::{
        network,
        recovery::{ENABLED, PAUSED},
    };
    let store = &ctl.store;
    if !store.exists(ENABLED) || store.exists(PAUSED) || ctl.module_disabled() {
        *lost = None;
        return Ok(false);
    }
    let mut session = network::read_session(store)?;
    let target = match &mut session {
        Some(s) if s.ready && network::verify_policy(s, run).is_ok() => {
            *lost = None;
            if let Some(tether) = &mut s.target.tether {
                let next = network::tether_state(run)?;
                if *tether != next {
                    *tether = next;
                    network::replace_users(&s.id, &s.target, run)?;
                    store.save_json(network::CAPTURE_FILE, s)?;
                }
            }
            return network::repair_protection(store, run);
        }
        Some(s) if s.ready || lost.is_some() => &s.target,
        None if let Some(t) = lost.as_ref() => t,
        _ => return network::repair_protection(store, run),
    };
    let plan = network::read_access(store)?;
    let next = plan.resolve(run, target.proxy_port(), target.resolver_port())?;
    if next.is_empty() {
        *lost = None;
        return Ok(false);
    }
    // A retry can resolve a reinstalled package to a different UID.
    // Cover that UID before replacing forwarding, even if attach fails again.
    let protect = plan.protect && !next.apps.is_empty();
    let staged = network::prepare_protection(store, protect, &next, run)?;
    *lost = Some(next.clone());
    if let Some(s) = &mut session
        && let Err(error) = network::detach(store, s, run)
    {
        if staged {
            network::release_guard(store, network::NEXT_PROTECTION, run)?;
        }
        return Err(error);
    }
    network::commit_protection(store, protect, staged, run)?;
    anyhow::ensure!(attach_target(store, next, run), "转发规则重建失败");
    *lost = None;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;

    #[test]
    fn default_sources_follow_the_selected_routes() {
        let sources = |v4: &str| {
            default_sources(&|tool, args| {
                assert_eq!(tool, "ip");
                match args {
                    ["-4", "route", "get", "192.0.2.1"] => {
                        Ok(format!("192.0.2.1 {v4} uid 0\n    cache"))
                    }
                    ["-6", "route", "get", "2001:db8::1"] => {
                        Ok("2001:db8::1 via fe80::1 dev wlan0 src 2001:db8::5 metric 1024".into())
                    }
                    _ => panic!("unexpected command"),
                }
            })
        };
        let old = sources("dev rmnet0 table 101 src 10.1.1.2");
        let current = sources("via 192.168.1.1 dev wlan0 src 192.168.1.2");
        assert_eq!(old, ["10.1.1.2", "2001:db8::5"]);
        assert_eq!(current, ["192.168.1.2", "2001:db8::5"]);
    }

    #[test]
    fn module_watch_wakes_on_create_and_rename() -> anyhow::Result<()> {
        let dir = TestDir::new();
        let store = &dir.store;
        let ctl = Controller::new(store.clone(), store.path("bin/ctl"));
        let mut module = ctl.watch_module()?;
        store.save(crate::recovery::ENABLED, b"1\n")?;
        let mut fds = [poll(module.as_raw_fd(), libc::POLLIN)];
        std::fs::write(store.path("disable"), b"")?;
        assert!(wait(&mut fds, Some(Duration::from_secs(1)))?);
        assert!(module.read(&mut [0; 4096])? > 0);
        assert!(ctl.module_disabled());
        store.rename("disable", "remove")?;
        assert!(wait(&mut fds, Some(Duration::from_secs(1)))?);
        assert!(ctl.module_disabled());
        let mut retry = Some(crate::network::Target::default());
        assert!(!check_routes(&ctl, &mut retry, &|_, _| panic!("disabled"))?);
        assert!(retry.is_none());
        store.remove("remove")?;
        assert!(!ctl.module_disabled());
        store.remove(crate::recovery::ENABLED)?;
        retry = Some(crate::network::Target::default());
        assert!(!check_routes(&ctl, &mut retry, &|_, _| panic!("stopped"))?);
        assert!(retry.is_none());
        Ok(())
    }

    #[test]
    fn route_overflow_and_bounded_retries() {
        assert!(route_event(Err(io::Error::from_raw_os_error(
            libc::ENOBUFS
        ))));
        assert!(route_event(Ok(1)));
        assert!(!route_event(Ok(0)));
        assert!(!route_event(Err(io::Error::from_raw_os_error(libc::EBADF))));
        assert_eq!(route_delay(0), None);
        assert_eq!(
            (1..).map_while(route_delay).collect::<Vec<_>>(),
            [1, 3, 10, 30].map(Duration::from_secs)
        );
    }

    #[test]
    fn replace_only_once_per_minute() {
        let now = Instant::now();
        assert!(eligible(None, now));
        assert!(!eligible(Some(now), now + Duration::from_secs(60)));
        assert!(eligible(Some(now), now + Duration::from_secs(61)));
    }
    #[test]
    fn owner_commands_report_pid_and_disarm() -> anyhow::Result<()> {
        let dir = TestDir::new();
        let ctl = Controller::new(dir.store.clone(), dir.store.path("bin/ctl"));
        let listener = UnixListener::bind(dir.store.path(CONTROL))?;
        let owner = std::thread::spawn(move || {
            assert!(!answer(&listener, 7123).unwrap());
            assert!(answer(&listener, 7123).unwrap());
        });
        assert_eq!(ctl.pid(), Some(7123));
        ctl.halt();
        owner.join().unwrap();
        Ok(())
    }
    #[test]
    fn failed_reattach_keeps_unfinished_rollback() -> anyhow::Result<()> {
        use crate::network::{RunError, Target, read_session};
        let dir = TestDir::new();
        let target = Target {
            users: vec![0],
            ..Default::default()
        };
        let run = |tool: &str, args: &[&str]| match (tool, args) {
            ("ip", [_, "rule", "show"]) => Ok("0: from all lookup local".into()),
            ("ip", [_, "rule", "add", ..] | [_, "route", "del", ..]) => {
                Err(RunError::with_output("permission denied"))
            }
            _ => Ok(String::new()),
        };
        assert!(!attach_target(&dir.store, target, &run));
        let saved = read_session(&dir.store)?.unwrap();
        assert!(!saved.ready);
        assert_eq!(saved.count, 2);
        Ok(())
    }

    #[test]
    fn retry_protects_reinstalled_app_before_forwarding() -> anyhow::Result<()> {
        use crate::network::{ACCESS_FILE, RunError, Target};
        let dir = TestDir::new();
        let s = &dir.store;
        let ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        s.save(crate::recovery::ENABLED, b"1\n")?;
        s.save(ACCESS_FILE, br#"{"network":"apps","enabled":true,"mode":"include","allow":["a.app"],"deny":[],"protect":true}"#)?;
        let mut retry = Some(Target::default());
        let run = |name: &str, _: &[&str]| match name {
            "cmd" => Ok("package:a.app uid:10042".into()),
            "iptables" => Err(RunError::with_output("permission denied")),
            _ => panic!("forwarding before protection: {name}"),
        };
        assert!(check_routes(&ctl, &mut retry, &run).is_err());
        assert!(retry.is_some());
        Ok(())
    }

    #[test]
    fn repair_session_rebuilds_after_netd_wipe() -> anyhow::Result<()> {
        use crate::network::{CAPTURE_FILE, Identity, RunError, Session, Target, read_session};
        use crate::recovery::INTERRUPTED;
        use std::cell::RefCell;

        let dir = TestDir::new();
        let target = Target {
            proxy_port: 17892,
            resolver_port: 11053,
            apps: vec![Identity {
                package: "a.app".into(),
                uid: 10001,
            }],
            tether: Some(Default::default()),
            ipv6: false,
            reject_ipv6: false,
            dns: String::new(),
            ..Target::default()
        };
        let stale = Session {
            target,
            offload: None,
            batch: true,
            id: "deadbeef".into(),
            boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
            count: 7,
            ready: true,
        };
        dir.store.save_json(CAPTURE_FILE, &stale)?;
        dir.store.save(INTERRUPTED, b"old")?;

        let installed = RefCell::new(false);
        let downstream = std::cell::Cell::new("");
        let chains = RefCell::new(Vec::<String>::new());
        let hooks = RefCell::new(Vec::<String>::new());
        let run = |tool: &str, args: &[&str]| -> Result<String, RunError> {
            match (tool, args) {
                ("cmd", _) => Ok("package:a.app uid:10001".into()),
                ("ip", ["-4", "rule", "del", ..]) => Err(RunError::with_output(
                    "RTNETLINK answers: No such file or directory",
                )),
                ("ip", ["-4", "route", "del", ..]) => {
                    Err(RunError::with_output("RTNETLINK answers: No such process"))
                }
                ("iptables", args) if args.contains(&"-D") => Err(RunError::with_output(
                    "iptables: No chain/target/match by that name.",
                )),
                ("iptables-restore", [body]) => {
                    if body.contains("-N CFR_") {
                        let mut c = chains.borrow_mut();
                        c.clear();
                        for line in body.lines() {
                            if line != "*mangle" && line != "COMMIT" {
                                c.push(line.to_owned());
                            }
                        }
                        Ok(String::new())
                    } else if body.contains("-F CFR_") && !body.contains("-X ") {
                        assert!(body.contains("_T -i ap0 -j CFR_"));
                        Ok(String::new())
                    } else {
                        Err(RunError::with_output(
                            "iptables-restore: chain does not exist",
                        ))
                    }
                }
                ("ip", ["-4", "rule", "add", ..]) => {
                    *installed.borrow_mut() = true;
                    Ok(String::new())
                }
                ("ip", ["-4", "route", "add", ..]) => Ok(String::new()),
                ("iptables", ["-w", "2", "-t", "mangle", "-I", chain, rest @ ..]) => {
                    hooks
                        .borrow_mut()
                        .insert(0, format!("-A {chain} {}", rest.join(" ")));
                    Ok(String::new())
                }
                ("ip", ["-4", "rule", "show"]) => {
                    let mut out = "0:\tfrom all lookup local\n".to_owned();
                    if *installed.borrow() {
                        out.push_str("9000:\tfrom all fwmark 0x6000000/0xf000000 lookup 17892\n");
                    }
                    out.push_str(downstream.get());
                    Ok(out)
                }
                ("ip", ["-4", "route", "show", "table", "all"]) => Ok(String::new()),
                ("ip", ["-4", "route", "show", "table", "17892"]) => {
                    Ok("local default dev lo proto 219 scope host\n".into())
                }
                ("ip", ["-4", "route", "get", "192.0.2.1", ..]) => {
                    Ok("local 192.0.2.1 dev lo table 17892\n".into())
                }
                ("iptables", [.., "-L", _]) => panic!("route events must not sample counters"),
                ("iptables", ["-w", "2", "-t", "mangle", "-S"]) => {
                    let mut out = chains.borrow().join("\n");
                    if !hooks.borrow().is_empty() {
                        out.push('\n');
                        out.push_str(&hooks.borrow().join("\n"));
                    }
                    Ok(out)
                }
                _ => Ok(String::new()),
            }
        };

        let ctl = Controller::new(dir.store.clone(), dir.store.path("bin/ctl"));
        dir.store.save(crate::recovery::ENABLED, b"1\n")?;
        dir.store.save(
            crate::network::ACCESS_FILE,
            br#"{"network":"apps","enabled":true,"mode":"include","allow":["a.app"],"deny":[],"tether":true}"#,
        )?;
        assert!(check_routes(&ctl, &mut None, &run)?);
        let fresh = read_session(&dir.store)?.expect("fresh session saved");
        assert!(fresh.ready);
        assert_ne!(fresh.id, "deadbeef");
        assert!(!dir.store.exists(INTERRUPTED));
        assert!(!check_routes(&ctl, &mut None, &run)?);
        downstream.set("21000: from all iif ap0 lookup wlan0\n");
        assert!(!check_routes(&ctl, &mut None, &run)?);
        let updated = read_session(&dir.store)?.unwrap();
        assert_eq!(updated.id, fresh.id);
        assert_eq!(updated.target.tether.unwrap().interfaces, ["ap0"]);
        Ok(())
    }
}

#[cfg(target_os = "android")]
impl Controller {
    // Wait for link address or routing-rule changes (including netd restarts),
    // never polling periodically. The monitor stays responsive to control.sock.
    fn watch_routes(&self) {
        use crate::{network, recovery::NETWORK_LOCK, settings::Preferences};
        const ROUTE_GROUPS: u32 = 0x10 | 0x80 | 0x100 | 0x40000;
        fn drain(fd: std::os::fd::RawFd, buf: &mut [u8]) {
            // SAFETY: valid owned netlink socket and mutable buffer.
            while unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) }
                > 0
            {}
        }
        let mut ctl = Controller::new(self.store.clone(), self.exe.clone());
        let _ = std::thread::Builder::new()
            .name("route-watch".into())
            .spawn(move || {
                // SAFETY: initialized netlink address and one owned descriptor.
                let mut events = unsafe {
                    let fd = libc::socket(
                        libc::AF_NETLINK,
                        libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                        libc::NETLINK_ROUTE,
                    );
                    if fd < 0 {
                        return;
                    }
                    let file = File::from_raw_fd(fd);
                    let mut addr: libc::sockaddr_nl = std::mem::zeroed();
                    addr.nl_family = libc::AF_NETLINK as _;
                    addr.nl_groups = ROUTE_GROUPS;
                    if libc::bind(
                        fd,
                        std::ptr::from_ref(&addr).cast(),
                        size_of_val(&addr) as _,
                    ) != 0
                    {
                        return;
                    }
                    file
                };
                let mut wifi = network::read_access(&ctl.store)
                    .and_then(|p| p.matched_wifi())
                    .ok()
                    .flatten();
                let mut before = default_sources(&network::system_run);
                let mut failures = 0;
                let mut lost_target = None;
                let mut buf = [0; 8192];
                loop {
                    let delay = route_delay(failures);
                    if delay.is_none() && !route_event(events.read(&mut buf)) {
                        return;
                    }
                    // Coalesce a burst on the first event. Retry without waiting for another.
                    std::thread::sleep(delay.unwrap_or(Duration::from_secs(1)));
                    drain(events.as_raw_fd(), &mut buf);
                    // A retry can also consume a Wi-Fi change during backoff.
                    let result = ctl
                        .check_wifi(&mut wifi, lost_target.is_some())
                        .and_then(|()| {
                            let _lock = ctl.store.lock(NETWORK_LOCK)?;
                            if ctl.pid().is_none() {
                                lost_target = None;
                                return Ok(false);
                            }
                            check_routes(&ctl, &mut lost_target, &network::system_run)
                        });
                    let ok = result.is_ok();
                    let repaired = result.unwrap_or(false);
                    if !ok {
                        drain(events.as_raw_fd(), &mut buf);
                    }
                    let after = default_sources(&network::system_run);
                    let ip_changed = !after.is_empty() && before != after;
                    if !ip_changed && ok && !repaired && failures == 0 {
                        continue;
                    }
                    failures = if ok {
                        0
                    } else if delay.is_some() {
                        failures + 1
                    } else {
                        1
                    };
                    let old = if ok && ip_changed {
                        std::mem::replace(&mut before, after)
                    } else {
                        Vec::new()
                    };
                    let mut stale = Vec::new();
                    if ok
                        && ip_changed
                        && ctl.store.exists(network::CAPTURE_FILE)
                        && let Ok(opts) = Preferences::load(&ctl.store)
                    {
                        ctl.opts = opts;
                        if let Ok(view) = ctl.get::<serde_json::Value>("/connections") {
                            for flow in view["connections"].as_array().into_iter().flatten() {
                                if let Some(src) = flow["metadata"]["sourceIP"].as_str()
                                    && old.iter().any(|ip| ip == src)
                                    && !before.iter().any(|ip| ip == src)
                                    && let Some(id) =
                                        flow["id"].as_str().and_then(|id| id.parse::<u64>().ok())
                                {
                                    stale.push(id);
                                }
                            }
                        }
                    }
                    let closed = ctl.close_connections(&stale);
                    let _ = ctl.store.save_json(
                        "route-event.json",
                        &serde_json::json!({
                            "time": now(),
                            "ok": ok,
                            "repaired": repaired,
                            "closed": closed
                        }),
                    );
                }
            });
    }
}
