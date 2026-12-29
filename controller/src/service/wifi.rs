use super::*;

fn wifi_name(dump: &str) -> Option<&str> {
    dump.lines().find_map(|line| {
        let info = line.trim_start().strip_prefix("mWifiInfo SSID: \"")?;
        let (name, fields) = info.rsplit_once("\", ")?;
        (!name.is_empty() && !fields.contains("Supplicant state: DISCONNECTED")).then_some(name)
    })
}

impl Controller {
    pub(crate) fn current_wifi() -> Result<Option<String>> {
        Ok(wifi_name(&system_run("dumpsys", &["wifi"])?).map(str::to_owned))
    }
}

impl network::AccessPlan {
    pub(crate) fn matched_wifi(&self) -> Result<Option<String>> {
        if self.network != "apps" || self.wifi_pause.is_empty() {
            return Ok(None);
        }
        Ok(Controller::current_wifi()?.filter(|name| self.wifi_pause.contains(name)))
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
