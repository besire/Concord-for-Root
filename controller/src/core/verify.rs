//! Validate the candidate offline, then compare the running engine with the
//! committed preferences. A non-info warning rejects the entire candidate.
use crate::{ACTIVE, Controller, OFFLINE, platform, settings::PROXY_USER};
use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use std::process::Command;
use std::time::Duration;

#[derive(Deserialize, Default)]
#[serde(default)]
struct Warning {
    level: String,
    code: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Report {
    warnings: Option<Vec<Warning>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct EngineState {
    authentication: Option<Vec<String>>,
    skip_auth_prefixes: Option<Vec<String>>,
    mixed_port: i64,
    allow_lan: bool,
    log_level: String,
    sniffing: bool,
    unified_delay: bool,
    tcp_concurrent: bool,
    keep_alive_idle: i64,
    keep_alive_interval: i64,
}

const INVALID: &str = "核心校验失败，请检查协议和节点字段";

fn check_warnings(data: &[u8]) -> Result<()> {
    let report: Report = serde_json::from_slice(data).map_err(|_| anyhow!(INVALID))?;
    for warning in report.warnings.unwrap_or_default() {
        ensure!(
            warning.level.eq_ignore_ascii_case("info"),
            "核心报告配置警告，未替换现有配置"
        );
    }
    Ok(())
}

impl Controller {
    pub fn validate(&self, name: &str) -> Result<()> {
        let mut command = Command::new(&self.core);
        command
            .current_dir(&self.store.root)
            .args(["-t", "--android", "-c", name]);
        let result = platform::run(&mut command, &[], Duration::from_secs(12))
            .map_err(|_| anyhow!(INVALID))?;
        ensure!(result.status.success(), INVALID);
        if matches!(name, "startup.yaml" | "transparent.yaml") {
            let report: Report =
                serde_json::from_slice(&result.stdout).map_err(|_| anyhow!(INVALID))?;
            ensure!(
                // Keep existing protocol information compatible. Runtime DNS and
                // listener injection must not introduce any diagnostics.
                report.warnings.is_some_and(|rows| rows
                    .iter()
                    .all(|w| w.code == "proxy_option" && w.level == "info")),
                "运行配置存在警告"
            );
        }
        check_warnings(&result.stdout)
    }

    pub fn verify_engine(&self) -> Result<()> {
        let state: EngineState = self.get("/configs")?;
        let engine = &self.opts.engine;
        if self.opts.private_proxy {
            ensure!(
                state.authentication.unwrap_or_default() == [PROXY_USER]
                    && state.skip_auth_prefixes.unwrap_or_default().is_empty(),
                "本机代理认证未生效，已拒绝启动"
            );
        }
        ensure!(
            !state.allow_lan
                && state.mixed_port == i64::from(self.opts.ports.mixed)
                && state.sniffing == engine.sniff
                && state.log_level == engine.level
                && state.unified_delay == engine.unified
                && state.tcp_concurrent == engine.concurrent
                && state.keep_alive_idle == engine.idle
                && state.keep_alive_interval == engine.interval,
            "核心参数读回不一致"
        );
        Ok(())
    }

    pub fn reload_service(&self) -> Result<()> {
        ensure!(self.pid().is_some(), OFFLINE);
        let bytes = self.store.read(ACTIVE)?;
        self.validate(ACTIVE)?;
        self.reload(&bytes)?;
        self.verify_mode(&bytes)?;
        self.verify_engine()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_warnings_and_malformed_validation() {
        assert!(check_warnings(br#"{"warnings":[{"level":"Info"}]}"#).is_ok());
        for input in [
            br#"{"warnings":[{"level":"warning"}]}"#.as_slice(),
            br#"{"warnings":[{}]}"#,
            b"{",
        ] {
            assert!(check_warnings(input).is_err());
        }
    }
}
