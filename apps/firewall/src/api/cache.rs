use std::env::{self, VarError};
use std::time::{Duration, Instant};

use palladium_firewall::contract::v2::CachePolicy;

const ENABLED: &str = "PALLADIUM_CACHE_ENABLED";
const STATUS: &str = "PALLADIUM_CACHE_STATUS_TTL_SECONDS";
const RULES: &str = "PALLADIUM_CACHE_RULES_TTL_SECONDS";
const ACTIVITY: &str = "PALLADIUM_CACHE_ACTIVITY_TTL_SECONDS";
const MEMORY: &str = "PALLADIUM_CACHE_MAX_MEMORY_MB";
const MEBIBYTE: usize = 1024 * 1024;

pub fn from_env() -> Result<CachePolicy, String> {
    parse(|name| match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(format!("{name} must contain UTF-8 text.")),
    })
}

fn parse(
    mut read: impl FnMut(&str) -> Result<Option<String>, String>,
) -> Result<CachePolicy, String> {
    let mut policy = CachePolicy::default();
    if let Some(value) = read(ENABLED)? {
        policy.enabled = value
            .parse()
            .map_err(|_| format!("{ENABLED} must be true or false."))?;
    }
    for (name, ttl) in [
        (STATUS, &mut policy.status_ttl_seconds),
        (RULES, &mut policy.rules_ttl_seconds),
        (ACTIVITY, &mut policy.activity_ttl_seconds),
    ] {
        if let Some(value) = read(name)? {
            let seconds = unsigned(name, &value)?;
            Instant::now()
                .checked_add(Duration::from_secs(seconds))
                .ok_or_else(|| format!("{name} exceeds this host's timer range."))?;
            *ttl = seconds;
        }
    }
    if let Some(value) = read(MEMORY)? {
        let megabytes = unsigned(MEMORY, &value)?;
        let bytes = usize::try_from(megabytes)
            .ok()
            .and_then(|amount| amount.checked_mul(MEBIBYTE))
            .filter(|bytes| *bytes != 0);
        if bytes.is_none() {
            return Err(format!(
                "{MEMORY} must be a positive memory limit that fits this host."
            ));
        }
        policy.max_memory_mb = megabytes;
    }
    Ok(policy)
}

fn unsigned(name: &str, value: &str) -> Result<u64, String> {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        value
            .parse()
            .map_err(|_| format!("{name} exceeds the supported range."))
    } else {
        Err(format!("{name} must be a whole nonnegative number."))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn values(settings: &[(&str, &str)]) -> Result<CachePolicy, String> {
        let entries: BTreeMap<_, _> = settings.iter().copied().collect();
        parse(|name| Ok(entries.get(name).map(ToString::to_string)))
    }

    #[test]
    fn config_defaults_match_consumers_and_overrides_are_independent() {
        let policy = values(&[]).unwrap();
        assert!(policy.enabled);
        assert_eq!(
            [
                policy.status_ttl_seconds,
                policy.rules_ttl_seconds,
                policy.activity_ttl_seconds,
            ],
            [3600, 3600, 3600]
        );
        assert_eq!(policy.max_memory_mb, 64);

        let policy = values(&[
            (ENABLED, "false"),
            (RULES, "0"),
            (ACTIVITY, "60"),
            (MEMORY, "16"),
        ])
        .unwrap();
        assert!(!policy.enabled);
        assert_eq!(policy.status_ttl_seconds, 3600);
        assert_eq!(policy.rules_ttl_seconds, 0);
        assert_eq!(policy.activity_ttl_seconds, 60);
        assert_eq!(policy.max_memory_mb, 16);
    }

    #[test]
    fn rejects_invalid_and_overflowing_inputs_by_setting_name() {
        for (name, value) in [
            (ENABLED, "yes"),
            (STATUS, "-1"),
            (ACTIVITY, "0.5"),
            (RULES, "18446744073709551615"),
            (MEMORY, "18446744073709551615"),
            (MEMORY, "0"),
        ] {
            assert!(values(&[(name, value)]).unwrap_err().contains(name));
        }
    }
}
