//! Authenticated Concord control plane. Never follow a redirect or return the
//! raw response to the panel. Every operation checks the live child again.
mod catalog;
mod connections;
mod control;
mod listeners;
mod planned;
mod probe;
mod verify;
pub use catalog::{Catalog, Selector};
pub use control::{CONTROL, owns_ports};

use crate::{
    Controller, OFFLINE,
    http::{self, Socket},
    pause,
    wire::json_bytes,
};
use anyhow::{Result, anyhow, bail, ensure};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::io::{BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const UNREACHABLE: &str = "本机控制接口暂时无法连接";
const NO_DELAY: &str = "测速未收到响应";

pub fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

impl Controller {
    fn api_socket(&self, timeout: Duration) -> Result<(Socket, String)> {
        let pid = self.pid().ok_or_else(|| anyhow!(OFFLINE))?;
        // Listeners may be briefly exchanged on a hot reload.
        for attempt in 0..=5 {
            if self.owns(pid) {
                break;
            }
            ensure!(
                attempt < 5 && self.pid() == Some(pid),
                "回环端口归属校验失败"
            );
            pause();
        }
        let key = self.store.read("secret").map_err(|_| anyhow!(OFFLINE))?;
        let socket = Socket::connect(local(self.opts.ports.api), Instant::now() + timeout)
            .map_err(|_| anyhow!(UNREACHABLE))?;
        Ok((socket, format!("Bearer {}", String::from_utf8_lossy(&key))))
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        data: Option<&Value>,
        timeout: Duration,
    ) -> Result<Box<dyn Read>> {
        let (socket, auth) = self.api_socket(timeout)?;
        let response = http::exchange(
            socket,
            method,
            &local(self.opts.ports.api).to_string(),
            path,
            &[
                ("Connection", "close"),
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            &data.map(json_bytes).unwrap_or_default(),
        )
        .map_err(|_| anyhow!(UNREACHABLE))?;
        let code = response.status;
        if !(200..300).contains(&code) {
            if path.contains("/delay?")
                && (code == 504 || code == 503 && path.starts_with("/proxies/"))
            {
                bail!(NO_DELAY);
            }
            bail!("核心拒绝操作");
        }
        Ok(response.body)
    }

    pub fn call(&self, method: &str, path: &str, data: Option<&Value>) -> Result<()> {
        self.request(method, path, data, Duration::from_secs(3))?;
        Ok(())
    }

    pub fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let timeout = if path.starts_with("/group/") {
            Duration::from_secs(32)
        } else if path.contains("/delay?") {
            Duration::from_millis((self.opts.timeout + 1800) as u64)
        } else {
            Duration::from_secs(3)
        };
        let response = self.request("GET", path, None, timeout)?;
        let mut decoder =
            serde_json::Deserializer::from_reader(BufReader::new(response.take(4 << 20)));
        Ok(T::deserialize(&mut decoder)?)
    }
}
