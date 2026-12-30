use super::*;

fn wifi_name(dump: &str) -> Option<&str> {
    dump.lines().find_map(|line| {
        let line = line.trim_start();
        if let Some(name) = line.strip_prefix("Wifi is connected to \"") {
            return name.strip_suffix('"').filter(|s| !s.is_empty());
        }
        let info = line
            .strip_prefix("mWifiInfo SSID: \"")
            .or_else(|| line.strip_prefix("WifiInfo: SSID: \""))?;
        let (info, state) = info.split_once("Supplicant state: ").unwrap_or((info, ""));
        let (name, _) = info.rsplit_once("\", ")?;
        (!name.is_empty() && !state.starts_with("DISCONNECTED")).then_some(name)
    })
}

impl Controller {
    pub(crate) fn current_wifi(run: &NetRun<'_>) -> Result<Option<String>> {
        if let Ok(status) = run("cmd", &["wifi", "status"]) {
            if let Some(name) = wifi_name(&status) {
                return Ok(Some(name.to_owned()));
            }
            if status
                .lines()
                .any(|s| matches!(s, "Wifi is disabled" | "Wifi is not connected"))
            {
                return Ok(None);
            }
        }
        let dump = run("dumpsys", &["wifi"])?;
        if let Some(name) = wifi_name(&dump) {
            return Ok(Some(name.to_owned()));
        }
        if dump.lines().any(|s| {
            let s = s.trim_start();
            s == "Wi-Fi is disabled"
                || (s.starts_with("mWifiInfo SSID: ")
                    && s.contains("Supplicant state: DISCONNECTED"))
        }) {
            return Ok(None);
        }
        bail!("无法读取 Wi-Fi 名称")
    }
}

impl network::AccessPlan {
    pub(crate) fn matched_wifi(&self) -> Result<Option<String>> {
        if self.network != "apps" || self.wifi_pause.is_empty() {
            return Ok(None);
        }
        // No SSID (including cellular) leaves the mobile network filter in charge.
        Ok(Controller::current_wifi(&system_run)?
            .filter(|name| self.wifi_pause.contains(name) != self.wifi_only))
    }
}

// Only pause on entry. A manual resume lasts until the matched network changes.
#[cfg(any(target_os = "android", test))]
fn wifi_change(
    previous: Option<&str>,
    current: Option<&str>,
    paused: Option<&[u8]>,
) -> Option<bool> {
    match (current, paused) {
        (Some(_), None) if previous != current => Some(true),
        (None, Some(WIFI_PAUSE)) => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "android")]
impl Controller {
    pub(crate) fn check_wifi(
        &mut self,
        previous: &mut Option<String>,
        repair_pending: bool,
    ) -> Result<()> {
        let _command = self.store.lock(CONTROL_LOCK)?;
        let plan = network::read_access(&self.store)?;
        let Ok(current) = plan.matched_wifi() else {
            return Ok(());
        };
        let paused = self.store.optional(PAUSED)?;
        if let Some(pause) = wifi_change(previous.as_deref(), current.as_deref(), paused.as_deref())
            && self.store.exists(ENABLED)
            && !self.module_disabled()
            && self.pid().is_some()
        {
            self.load_state()?;
            if pause {
                if self.store.exists(network::CAPTURE_FILE) {
                    self.pause_service(WIFI_PAUSE)?;
                } else if repair_pending {
                    // The failed repair already detached. Cancel its pending retry.
                    self.store.save(PAUSED, WIFI_PAUSE)?;
                }
            } else {
                self.start_service(Start::Manual)?;
            }
        }
        *previous = current;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_info_keeps_the_exact_name_and_ignores_masked_addresses() {
        let dump = r#"rec[1]: SSID: "history", BSSID=00:00:00:00:00:00
  mWifiInfo SSID: " 家里, "客厅" 5G ", BSSID: 32:**:**:**:a0:a8, MAC: **:**:**:**:fd:a1, Security type: 2, Supplicant state: COMPLETED, Wi-Fi standard: 11ax, RSSI: -56"#;
        assert_eq!(wifi_name(dump), Some(" 家里, \"客厅\" 5G "));
        assert_eq!(
            wifi_name(
                "mWifiInfo SSID: \"家\", MAC: 02:00:00:00:00:00, Supplicant state: COMPLETED"
            ),
            Some("家")
        );
        assert_eq!(
            wifi_name(
                "mWifiInfo SSID: <unknown ssid>, BSSID: <none>, MAC: 02:00:00:00:00:00, Supplicant state: DISCONNECTED"
            ),
            None
        );
        assert_eq!(wifi_name(&dump.replace("COMPLETED", "DISCONNECTED")), None);
        assert_eq!(
            wifi_name("rec[2]: mWifiInfo SSID: \"history\", BSSID: 02:00:00:00:00:00"),
            None
        );
    }

    #[test]
    fn wifi_status_and_background_command_failure() -> Result<()> {
        // Surfing #333: Android 17 masks MAC addresses and cmd may fail under KernelSU.
        let status = r#"Wifi is enabled
Wifi is connected to "HOME_5G"
WifiInfo: SSID: "HOME_5G", BSSID: 02:**:**:**:dd:09, MAC: 02:**:**:**:aa:ff, Security type: 2, Supplicant state: COMPLETED, Wi-Fi standard: 11ax, RSSI: -56"#;
        assert_eq!(wifi_name(status.lines().last().unwrap()), Some("HOME_5G"));
        assert_eq!(
            wifi_name("Wifi is connected to \"家里, \"客厅\" 5G\""),
            Some("家里, \"客厅\" 5G")
        );
        assert_eq!(
            Controller::current_wifi(&|cmd, _| {
                assert_eq!(cmd, "cmd");
                Ok(status.into())
            })?
            .as_deref(),
            Some("HOME_5G")
        );
        let dump = r#"mWifiInfo SSID: <unknown ssid>, BSSID: <none>, Supplicant state: DISCONNECTED
mWifiInfo SSID: "HOME_5G", BSSID: 02:**:**:**:dd:09, MAC: 02:**:**:**:aa:ff, Security type: 2, Supplicant state: COMPLETED, Wi-Fi standard: 11ax, RSSI: -57"#;
        let failed = "cmd: Failure calling service wifi: Failed transaction (2147483646)";
        for error in [true, false] {
            let name = Controller::current_wifi(&|cmd, _| {
                if cmd == "cmd" {
                    if error {
                        return Err(network::RunError::with_output(failed));
                    }
                    return Ok(failed.into());
                }
                Ok(dump.into())
            })?;
            assert_eq!(name.as_deref(), Some("HOME_5G"));
        }
        Ok(())
    }

    #[test]
    fn wifi_disconnected_and_unreadable_are_distinct() -> Result<()> {
        let masked = "WifiInfo: SSID: <unknown ssid>, Supplicant state: COMPLETED";
        assert!(Controller::current_wifi(&|_, _| Ok(masked.into())).is_err());
        for status in ["Wifi is disabled", "Wifi is not connected"] {
            let name = Controller::current_wifi(&|cmd, _| {
                Ok(if cmd == "cmd" {
                    status
                } else {
                    "mWifiInfo SSID: \"old\", Supplicant state: COMPLETED"
                }
                .into())
            })?;
            assert_eq!(name, None);
        }
        Ok(())
    }

    #[test]
    fn wifi_entry_exit_and_manual_override() {
        let home = Some("家");
        assert_eq!(wifi_change(None, home, None), Some(true));
        assert_eq!(wifi_change(home, home, Some(WIFI_PAUSE)), None);
        assert_eq!(wifi_change(home, None, Some(WIFI_PAUSE)), Some(false));
        assert_eq!(wifi_change(None, home, Some(b"1")), None);
        assert_eq!(wifi_change(home, None, Some(b"1")), None);
        assert_eq!(wifi_change(home, home, None), None);
        assert_eq!(wifi_change(home, Some("公司"), None), Some(true));
        assert_eq!(wifi_change(home, None, None), None);
    }
}
