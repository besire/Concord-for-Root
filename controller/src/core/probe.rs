//! User-initiated diagnostics through the same authenticated SOCKS listener.
//! The echo self-test may only send a challenge along a proven DIRECT route.
use super::local;
use crate::{
    ACTIVE, Controller,
    config::read_layout,
    http::{self, Socket},
    platform,
    settings::{CHECKPOINTS, PROXY_KEY, PROXY_USER},
    store::random_hex,
    subscription,
};
use anyhow::{Result, anyhow, bail, ensure};
use rustls::ClientConfig;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, TcpListener},
    os::fd::AsRawFd,
    sync::Arc,
    time::{Duration, Instant},
};
use url::Url;

fn direct_probe_route(rules: &[String]) -> bool {
    for line in rules {
        let mut parts: Vec<_> = line.split(',').map(str::trim).collect();
        if parts.len() == 4 && parts[3].eq_ignore_ascii_case("no-resolve") {
            parts.pop();
        }
        if let [kind, target] = parts.as_slice()
            && kind.eq_ignore_ascii_case("MATCH")
        {
            return *target == "DIRECT";
        }
        let [kind, value, target] = parts.as_slice() else {
            return false;
        };
        let direct = *target == "DIRECT";
        if kind.eq_ignore_ascii_case("IP-CIDR") {
            let Some((ip, num)) = value.split_once('/') else {
                return false;
            };
            let (Ok(addr), Ok(length)) = (ip.parse::<Ipv4Addr>(), num.parse::<u32>()) else {
                return false;
            };
            if length > 32 || num != length.to_string() {
                return false;
            }
            let mask = u32::MAX.checked_shl(32 - length).unwrap_or_default();
            if (addr.to_bits() ^ Ipv4Addr::LOCALHOST.to_bits()) & mask != 0 {
                continue;
            }
            return direct;
        }
        if kind.eq_ignore_ascii_case("NETWORK") && value.eq_ignore_ascii_case("udp") {
            continue;
        }
        if !direct {
            return false;
        }
    }
    false
}

fn socks(mut io: Socket, host: &str, port: u16, password: Option<&str>) -> Result<Socket> {
    let bad = "SOCKS5 回环请求失败，请检查核心状态";
    io.write_all(if password.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    })?;
    let mut method = [0; 2];
    io.read_exact(&mut method)?;
    match method {
        [5, 0] => (),
        [5, 2] if password.is_some() => {
            let password = password.unwrap().as_bytes();
            let mut auth = vec![1, PROXY_USER.len() as u8];
            auth.extend_from_slice(PROXY_USER.as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password);
            io.write_all(&auth)?;
            io.read_exact(&mut method)?;
            ensure!(method == [1, 0], bad);
        }
        _ => bail!(bad),
    }
    let mut req = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            req.extend_from_slice(&[3, u8::try_from(host.len())?]);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    io.write_all(&req)?;
    let mut head = [0; 4];
    io.read_exact(&mut head)?;
    ensure!(head[..3] == [5, 0, 0], bad);
    let len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0];
            io.read_exact(&mut n)?;
            n[0] as usize
        }
        _ => bail!(bad),
    };
    io.read_exact(&mut [0; 257][..len + 2])?;
    Ok(io)
}

fn readable(fd: &impl AsRawFd, cancel: &io::PipeReader, until: Instant) -> io::Result<bool> {
    let mut fds = [
        platform::poll(fd.as_raw_fd(), libc::POLLIN),
        platform::poll(cancel.as_raw_fd(), libc::POLLIN),
    ];
    Ok(platform::wait(
        &mut fds,
        Some(until.saturating_duration_since(Instant::now())),
    )? && fds[1].revents == 0)
}

struct EchoRequest {
    socket: Socket,
    cancel: io::PipeReader,
}

impl Read for EchoRequest {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !readable(&self.socket.stream, &self.cancel, self.socket.until)? {
            return Ok(0);
        }
        self.socket.read(buf)
    }
}

fn echo(
    listener: TcpListener,
    token: &str,
    until: Instant,
    cancel: io::PipeReader,
) -> io::Result<()> {
    if !readable(&listener, &cancel, until)? {
        return Ok(());
    }
    listener.set_nonblocking(true)?;
    let stream = listener.accept()?.0;
    let socket = Socket {
        stream,
        until: until.min(Instant::now() + Duration::from_secs(2)),
    };
    let mut reader = BufReader::new(EchoRequest { socket, cancel }).take(16 << 10);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let valid = line.split_ascii_whitespace().nth(1) == Some(&format!("/{token}"));
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line == "\r\n" {
            break;
        }
    }
    let out = &mut reader.get_mut().get_mut().socket;
    if valid {
        write!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{token}",
            token.len()
        )
    } else {
        out.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }
}

fn probe_request(
    socket: Socket,
    listener: TcpListener,
    token: &str,
) -> Result<http::Response<'static>> {
    let until = socket.until;
    let host = listener.local_addr()?.to_string();
    let (cancel, done) = io::pipe()?;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _ = echo(listener, token, until, cancel);
        });
        let reply = http::exchange(
            socket,
            "GET",
            &host,
            &format!("/{token}"),
            &[("Connection", "close")],
            &[],
        );
        // Closing the writer wakes poll even if the proxy never contacted
        // the listener or connected but sent only part of the request.
        drop(done);
        reply
    })
}

impl Controller {
    fn proxy_key(&self) -> Result<Option<String>> {
        if !self.opts.private_proxy {
            return Ok(None);
        }
        self.store
            .read_credential(PROXY_KEY)
            .map(Some)
            .map_err(|_| anyhow!("本机代理认证凭据不可用"))
    }

    fn mixed(
        &self,
        host: &str,
        port: u16,
        password: Option<&str>,
        until: Instant,
    ) -> Result<Socket> {
        let socket = Socket::connect(local(self.opts.ports.mixed), until)?;
        socks(socket, host, port, password)
    }

    /// A subscription must not send its request or local proxy credentials
    /// to a different process that acquired the port while we were waiting.
    pub(crate) fn subscription_socket(
        &self,
        pid: u32,
        host: &str,
        port: u16,
        until: Instant,
    ) -> Result<Socket> {
        let password = self.proxy_key()?;
        let socket = Socket::connect(local(self.opts.ports.mixed), until)?;
        ensure!(self.pid() == Some(pid) && self.owns(pid), "当前代理已变化");
        socks(socket, host, port, password.as_deref())
    }

    pub fn probe(&self) -> Result<()> {
        self.group()?;
        let mode = self.current_mode()?;
        if mode != "direct" {
            let data = self
                .store
                .read(ACTIVE)
                .map_err(|_| anyhow!("自检无法读取当前配置"))?;
            ensure!(
                mode == "rule"
                    && read_layout(&data).is_ok_and(|doc| direct_probe_route(&doc.rules)
                        || (doc.rules.iter().any(|r| r == "RULE-SET,private,DIRECT")
                            && crate::network::read_session(&self.store)
                                .is_ok_and(|s| s.is_some_and(|s| s.ready)))),
                "无法确认 127.0.0.1 走直连，已跳过自检。可切到直连模式后重试"
            );
        }
        let listener = TcpListener::bind(local(0)).map_err(|_| anyhow!("无法建立本机测试服务"))?;
        let address = listener.local_addr()?;
        let token = random_hex(16)?;
        let password = self.proxy_key()?;
        let failure = "SOCKS5 回环请求失败，请检查核心状态";
        let until = Instant::now() + Duration::from_secs(4);
        let socket = self
            .mixed("127.0.0.1", address.port(), password.as_deref(), until)
            .map_err(|_| anyhow!(failure))?;
        let reply = probe_request(socket, listener, &token).map_err(|_| anyhow!(failure))?;
        let mut body = Vec::new();
        ensure!(
            reply.status == 200
                && reply.body.take(64).read_to_end(&mut body).is_ok()
                && body == token.as_bytes(),
            "回环应答不匹配"
        );
        Ok(())
    }

    fn check_site(&self, site: &str, tls: Arc<ClientConfig>) -> Result<u64> {
        let url = Url::parse(site)?;
        let host = url.host_str().ok_or_else(|| anyhow!("缺少站点地址"))?;
        let password = self.proxy_key()?;
        let start = Instant::now();
        let until = start + Duration::from_millis(self.opts.timeout as u64);
        let socket = self.mixed(host, 443, password.as_deref(), until)?;
        let reply = subscription::get(socket, &url, "Go-http-client/1.1", tls)?;
        Ok(if reply.status == 204 {
            (start.elapsed().as_millis() as u64).max(1)
        } else {
            0
        })
    }
    pub fn checks(&self) -> Result<Value> {
        self.group()?;
        Ok(check_sites(subscription::trust, |site, tls| {
            self.check_site(site, tls)
        }))
    }
}

fn check_sites(
    load: impl FnOnce() -> Result<Arc<ClientConfig>>,
    measure: impl Fn(&str, Arc<ClientConfig>) -> Result<u64> + Sync,
) -> Value {
    let mut checks = json!({});
    // Resolve the system store once per command, before any worker starts
    // its SOCKS/TLS deadline. The next command will see updated trust roots.
    if let Ok(tls) = load() {
        std::thread::scope(|scope| {
            let sites = CHECKPOINTS.map(|(name, site)| {
                let tls = tls.clone();
                let measure = &measure;
                (
                    name,
                    scope.spawn(move || measure(site, tls).unwrap_or_default()),
                )
            });
            for (name, worker) in sites {
                checks[name] = worker.join().unwrap_or_default().into();
            }
        });
    } else {
        for (name, _) in CHECKPOINTS {
            checks[name] = 0.into();
        }
    }
    json!({"checks":checks})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_exchange_cancels_pending_echo() -> Result<()> {
        for partial in [false, true] {
            let listener = TcpListener::bind(local(0))?;
            let proxy = TcpListener::bind(local(0))?;
            let deadline = Instant::now() + Duration::from_secs(4);
            let socket = Socket::connect(proxy.local_addr()?, deadline)?;
            let peer = proxy.accept()?.0;
            let _idle = if partial {
                let mut idle = Socket::connect(listener.local_addr()?, deadline)?;
                idle.write_all(b"GET /test")?;
                Some(idle)
            } else {
                None
            };
            // EOF from the proxy before any response headers.
            peer.shutdown(std::net::Shutdown::Write)?;
            let start = Instant::now();
            assert!(probe_request(socket, listener, "test").is_err());
            assert!(start.elapsed() < Duration::from_secs(1));
        }
        Ok(())
    }

    #[test]
    fn shared_trust_precedes_all_site_timers() {
        use std::sync::OnceLock;
        let loaded = OnceLock::new();
        let tls = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let result = check_sites(
            || {
                loaded.set(Instant::now()).unwrap();
                Ok(tls.clone())
            },
            |_, config| {
                let start = Instant::now();
                assert!(start >= *loaded.get().unwrap());
                assert!(Arc::ptr_eq(&tls, &config));
                Ok(1)
            },
        );
        assert_eq!(
            result,
            json!({"checks":{"google":1,"cloudflare":1,"huawei":1}})
        );
        let result = check_sites(|| bail!("no roots"), |_, _| unreachable!());
        assert_eq!(
            result,
            json!({"checks":{"google":0,"cloudflare":0,"huawei":0}})
        );
    }

    #[test]
    fn probe_requires_direct_loopback() {
        let local = "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve";
        assert!(direct_probe_route(&crate::config::common_rules("Work")));
        for (want, rules) in [
            (
                true,
                vec!["IP-CIDR,192.0.2.0/24,Work", "NETWORK,udp,Work", local],
            ),
            (true, vec!["DOMAIN,one.test,DIRECT", "MATCH,DIRECT"]),
            (false, vec!["MATCH,Work", local]),
            (false, vec!["IP-CIDR,127.0.0.1/32,REJECT", local]),
            (false, vec!["NETWORK,tcp,Work", local]),
            (false, vec!["PROCESS-NAME,unknown,Work", local]),
            (false, vec![]),
        ] {
            let rules = rules.into_iter().map(String::from).collect::<Vec<_>>();
            assert_eq!(direct_probe_route(&rules), want, "{rules:?}");
        }
    }
}
