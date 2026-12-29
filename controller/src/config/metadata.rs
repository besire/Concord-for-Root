//! A subscription URL remains private in the library. Only reviewed display
//! fields and bounded numeric quota values are allowed in status responses.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DataPlan {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

pub fn read_quota(header: &str) -> Option<DataPlan> {
    let mut plan = DataPlan::default();
    for token in header.split(';') {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        let Ok(n) = value.trim().parse::<i64>() else {
            continue;
        };
        if !(0..=(1_i64 << 53) - 1).contains(&n) {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => plan.upload = n,
            "download" => plan.download = n,
            "total" => plan.total = n,
            "expire" if n < 253_402_300_800 => plan.expire = n,
            _ => {}
        }
    }
    (plan.total != 0 || plan.expire != 0).then_some(plan)
}

pub(super) fn check_meta(name: &str, agent: &str) -> Result<()> {
    fn text(s: &str, max: usize) -> bool {
        s.chars().count() <= max && !s.contains(char::is_control) && !s.contains("://")
    }
    ensure!(text(name, 60), "请使用简短的配置名称");
    ensure!(
        agent.is_ascii() && text(agent, 180),
        "请求标识需为一行可见的英文字符"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_limits_and_metadata() {
        assert_eq!(
            read_quota("upload=5;download=2;expire=253402300800;total=-9"),
            None
        );
        assert_eq!(
            read_quota(
                "Upload=9; DOWNLOAD = 7; total=123;total=9007199254740992; expire=2000000000;upload=-4"
            ),
            Some(DataPlan {
                upload: 9,
                download: 7,
                total: 123,
                expire: 2000000000
            })
        );
        assert!(check_meta(&"字".repeat(60), &"a".repeat(180)).is_ok());
        assert!(check_meta(&"字".repeat(61), "").is_err());
        for agent in ["x\r\nY", "https://example.test", "例", &"a".repeat(181)] {
            assert!(check_meta("本地", agent).is_err());
        }
    }
}
