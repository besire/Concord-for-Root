use std::fmt;
use std::io::ErrorKind;
use std::process::Command;
use std::time::Duration;

use crate::platform;

/// A timeout may have happened *after* the kernel accepted the operation.
/// Output is available only to decide whether an inverse operation is absent.
#[derive(Debug)]
pub struct RunError {
    pub(super) output: String,
    pub(super) timed_out: bool,
    message: String,
}

impl RunError {
    pub(super) fn rejected(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            output: String::new(),
            timed_out: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_output(output: impl Into<String>) -> Self {
        Self {
            message: "test error".into(),
            output: output.into(),
            timed_out: false,
        }
    }

    pub(super) fn timeout() -> Self {
        Self {
            timed_out: true,
            ..Self::rejected("context deadline exceeded")
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RunError {}

pub type NetRun<'a> = dyn Fn(&str, &[&str]) -> Result<String, RunError> + 'a;

/// Only absolute Android tool paths with known argument conventions. The
/// caller never selects the program or supplies executable command text.
pub fn system_run(name: &str, args: &[&str]) -> Result<String, RunError> {
    let mut command = Command::new(format!("/system/bin/{name}"));
    let input = match (name, args) {
        ("iptables-restore" | "ip6tables-restore", [rules]) => {
            command.args(["-w", "2", "--noflush"]);
            rules.as_bytes()
        }
        ("device_config", [_, "connectivity", "override_tether_enable_bpf_offload", ..]) => {
            command = Command::new("/system/bin/cmd");
            command.arg("device_config").args(args);
            &[][..]
        }
        ("dumpsys", ["wifi"])
        | ("settings", ["get", "global", "private_dns_mode"])
        | ("settings", [_, "global", "tether_offload_disabled", ..])
        | ("cmd" | "ip" | "iptables" | "ip6tables", _) => {
            command.args(args);
            &[][..]
        }
        _ => return Err(RunError::rejected("应用规则参数错误")),
    };
    command.env_clear().envs([
        ("PATH", "/system/bin:/system/xbin"),
        ("LC_ALL", "C"),
        ("ANDROID_ROOT", "/system"),
        ("ANDROID_DATA", "/data"),
    ]);

    let failed = || RunError::rejected(format!("{name} 操作失败，请检查系统组件与权限"));
    let result = platform::run(&mut command, input, Duration::from_secs(5)).map_err(|err| {
        if err.kind() == ErrorKind::TimedOut {
            RunError::timeout()
        } else {
            failed()
        }
    })?;
    let mut output = String::from_utf8_lossy(&result.stdout).into_owned();
    output.push_str(&String::from_utf8_lossy(&result.stderr));
    if !result.status.success() {
        return Err(RunError { output, ..failed() });
    }
    Ok(output)
}
