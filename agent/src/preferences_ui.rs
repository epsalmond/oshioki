//! Cross-platform form translation and macOS [`PreferencesHost`] backing the
//! native macOS Safety Filter & Session Openers editor.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::BTreeMap;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use anyhow::{Context as _, Result, bail};
use oshioki_agent::approval_view::quote_argv;
use oshioki_agent::openers::{OpenerEntry, OpenersConfig, find_rex_binary};
use oshioki_agent::safety_filter::{
    FilterPolicy, FilterProvider, HostFilterConfig, HostPolicyOverride, JevThresholds,
    SafetyFilterConfig, api_key_is_configured, store_api_key_in_keychain,
};
use oshioki_agent::{Identity, LoadedSettings};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreferencesForm {
    pub provider_code: u16,
    pub default_policy_code: u16,
    pub name: String,
    pub endpoint: String,
    pub model: String,
    pub api_key_ref: String,
    #[serde(default)]
    pub api_key_stored: bool,
    pub command_line: String,
    pub timeout_ms_text: String,
    pub block_deny_text: String,
    pub injection_deny_text: String,
    pub reason_mismatch_deny_text: String,
    pub prompt: String,
    pub hosts_text: String,
    pub openers_enabled: bool,
    pub rex_status: String,
    pub openers_json: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub load_warning: String,
}

pub fn load_form_json(
    state_dir: &Path,
    identity: Option<&Identity>,
    min_generation: u64,
) -> String {
    let mut warnings = Vec::new();
    let (filter_cfg, openers_cfg) = if let Some(id) = identity {
        match id.load_verified_settings(state_dir, min_generation) {
            LoadedSettings::Unconfigured => {
                (SafetyFilterConfig::default(), OpenersConfig::default())
            }
            LoadedSettings::Untrusted => {
                // Never pre-fill tampered/unverified files into the form so
                // clicking Save cannot accidentally sign attacker-edited rules.
                warnings.push(
                    "Settings on disk failed signature verification and were NOT loaded. Re-enter desired settings and click Save to sign fresh config."
                        .to_owned(),
                );
                (SafetyFilterConfig::default(), OpenersConfig::default())
            }
            LoadedSettings::Verified(bytes) | LoadedSettings::UnsignedSoftware(bytes) => {
                let f = match bytes.filter_bytes.as_deref() {
                    Some(raw) => match SafetyFilterConfig::from_verified_bytes(raw) {
                        Ok(cfg) => cfg,
                        Err(error) => {
                            warnings.push(format!("safety-filter.json failed to load ({error:#})"));
                            SafetyFilterConfig::default()
                        }
                    },
                    None => SafetyFilterConfig::default(),
                };
                let o = match bytes.openers_bytes.as_deref() {
                    Some(raw) => match OpenersConfig::from_verified_bytes(raw) {
                        Ok(cfg) => cfg,
                        Err(error) => {
                            warnings.push(format!("openers.json failed to load ({error:#})"));
                            OpenersConfig::default()
                        }
                    },
                    None => OpenersConfig::default(),
                };
                (f, o)
            }
        }
    } else {
        let f = match SafetyFilterConfig::load(state_dir) {
            Ok(cfg) => cfg,
            Err(error) => {
                warnings.push(format!("safety-filter.json failed to load ({error:#})"));
                SafetyFilterConfig::default()
            }
        };
        let o = match OpenersConfig::load(state_dir) {
            Ok(cfg) => cfg,
            Err(error) => {
                warnings.push(format!("openers.json failed to load ({error:#})"));
                OpenersConfig::default()
            }
        };
        (f, o)
    };
    let rex_status = match find_rex_binary() {
        Some(path) => format!(
            "Built-in Rex opener: detected ({}); remote hosts require an opener_host above",
            path.display()
        ),
        None => "Built-in Rex opener: not detected on PATH".to_owned(),
    };
    let form = PreferencesForm {
        provider_code: filter_cfg.filter.provider.to_code(),
        default_policy_code: filter_cfg.filter.default_policy.to_code(),
        name: filter_cfg.filter.name.clone(),
        endpoint: filter_cfg.filter.endpoint.clone(),
        model: filter_cfg.filter.model.clone(),
        api_key_ref: filter_cfg.filter.api_key_ref.clone().unwrap_or_default(),
        api_key_stored: api_key_is_configured(filter_cfg.filter.api_key_ref.as_deref()),
        command_line: format_command_argv(&filter_cfg.filter.command),
        timeout_ms_text: filter_cfg.filter.timeout_ms.to_string(),
        block_deny_text: format!("{:.2}", filter_cfg.filter.thresholds.block_deny),
        injection_deny_text: format!("{:.2}", filter_cfg.filter.thresholds.injection_deny),
        reason_mismatch_deny_text: format!(
            "{:.2}",
            filter_cfg.filter.thresholds.reason_mismatch_deny
        ),
        prompt: filter_cfg.filter.prompt.clone(),
        hosts_text: format_hosts_text(&filter_cfg.hosts),
        openers_enabled: openers_cfg.enabled,
        rex_status,
        openers_json: serde_json::to_string_pretty(&openers_cfg.openers)
            .unwrap_or_else(|_| "{}".to_owned()),
        load_warning: warnings.join(" · "),
    };
    serde_json::to_string(&form).unwrap_or_else(|_| "{}".to_owned())
}

/// Formats `argv` into a single editable line without losing whitespace inside
/// arguments.
pub fn format_command_argv(argv: &[String]) -> String {
    quote_argv(argv)
}

/// Parses a single-line command field back into `argv` without invoking a
/// shell. Accepts either a JSON array of strings (`["/path/with space", "-f"]`)
/// or POSIX-style single/double-quoted tokens.
pub fn parse_command_argv(input: &str) -> Result<Vec<String>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let parsed: Vec<String> = serde_json::from_str(trimmed)
            .context("command starting with '[' must be a JSON array of strings")?;
        return Ok(parsed);
    }
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(inner);
                }
                if !closed {
                    bail!("unterminated single quote in command field");
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(inner) = chars.next() {
                    if inner == '"' {
                        closed = true;
                        break;
                    }
                    if inner == '\\'
                        && let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\')
                    {
                        current.push(next);
                        let _ = chars.next();
                        continue;
                    }
                    current.push(inner);
                }
                if !closed {
                    bail!("unterminated double quote in command field");
                }
            }
            '\\' => {
                in_token = true;
                let Some(escaped) = chars.next() else {
                    bail!("trailing backslash in command field");
                };
                current.push(escaped);
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }
    if in_token {
        args.push(current);
    }
    Ok(args)
}

fn parse_threshold_field(raw: &str, label: &str) -> Result<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{label} threshold must not be blank");
    }
    trimmed
        .parse::<f64>()
        .with_context(|| format!("{label} threshold must be a number (got {trimmed:?})"))
}

pub fn parse_form_configs(form_json: &str) -> Result<(SafetyFilterConfig, OpenersConfig)> {
    let form: PreferencesForm =
        serde_json::from_str(form_json).context("invalid preferences form payload")?;
    let provider =
        FilterProvider::from_code(form.provider_code).context("unknown filter provider")?;
    let default_policy =
        FilterPolicy::from_code(form.default_policy_code).context("unknown default policy")?;
    let name = if form.name.trim().is_empty() {
        provider.default_name().to_owned()
    } else {
        form.name.trim().to_owned()
    };
    let api_key_ref = {
        let trimmed = form.api_key_ref.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };
    let command = parse_command_argv(&form.command_line)?;
    let timeout_ms: u64 = form
        .timeout_ms_text
        .trim()
        .parse()
        .context("timeout must be a whole number of milliseconds")?;
    let block_deny = parse_threshold_field(&form.block_deny_text, "block_deny")?;
    let injection_deny = parse_threshold_field(&form.injection_deny_text, "injection_deny")?;
    let reason_mismatch_deny =
        parse_threshold_field(&form.reason_mismatch_deny_text, "reason_mismatch_deny")?;
    let hosts = parse_hosts_text(&form.hosts_text)?;
    let mut filter_cfg = SafetyFilterConfig::default();
    filter_cfg.filter.name = name;
    filter_cfg.filter.provider = provider;
    form.endpoint
        .trim()
        .clone_into(&mut filter_cfg.filter.endpoint);
    form.model.trim().clone_into(&mut filter_cfg.filter.model);
    filter_cfg.filter.api_key_ref = api_key_ref;
    filter_cfg.filter.command = command;
    form.prompt.trim().clone_into(&mut filter_cfg.filter.prompt);
    filter_cfg.filter.timeout_ms = timeout_ms;
    filter_cfg.filter.default_policy = default_policy;
    filter_cfg.filter.thresholds = JevThresholds {
        block_deny,
        injection_deny,
        reason_mismatch_deny,
    };
    filter_cfg.hosts = hosts;
    filter_cfg.validate()?;

    let openers_raw = form.openers_json.trim();
    let openers: BTreeMap<String, OpenerEntry> = if openers_raw.is_empty() {
        BTreeMap::new()
    } else {
        serde_json::from_str(openers_raw).context("custom openers must be a JSON object")?
    };
    let openers_cfg = OpenersConfig {
        version: 1,
        enabled: form.openers_enabled,
        openers,
    };
    openers_cfg.validate()?;
    Ok((filter_cfg, openers_cfg))
}

pub fn save_form_json(
    state_dir: &Path,
    identity: Option<&Identity>,
    min_generation: u64,
    form_json: &str,
    api_key: &str,
) -> (String, Option<u64>) {
    match save_form_inner(state_dir, identity, min_generation, form_json, api_key) {
        Ok((msg, generation)) => (msg, generation),
        Err(error) => (format!("Save failed: {error:#}"), None),
    }
}

fn save_form_inner(
    state_dir: &Path,
    identity: Option<&Identity>,
    min_generation: u64,
    form_json: &str,
    api_key: &str,
) -> Result<(String, Option<u64>)> {
    let (mut filter_cfg, openers_cfg) = parse_form_configs(form_json)?;
    let key_account = if api_key.is_empty() {
        None
    } else {
        let account = match filter_cfg.filter.api_key_ref.as_deref() {
            Some(existing) if existing.starts_with("keychain:") => existing
                .strip_prefix("keychain:")
                .unwrap_or("oshioki-filter-jev")
                .to_owned(),
            _ => {
                let default_account = format!("oshioki-filter-{}", filter_cfg.filter.name);
                filter_cfg.filter.api_key_ref = Some(format!("keychain:{default_account}"));
                default_account
            }
        };
        Some(account)
    };
    let filter_bytes = filter_cfg.to_pretty_bytes()?;
    let openers_bytes = openers_cfg.to_pretty_bytes()?;
    if let Some(id) = identity {
        // Sign BEFORE modifying any files on disk or Keychain so a dismissed
        // Touch ID prompt leaves the existing verified config untouched.
        let generation = id.save_signed_settings(
            state_dir,
            Some(&filter_bytes),
            Some(&openers_bytes),
            min_generation,
        )?;
        if let Some(account) = key_account {
            store_api_key_in_keychain(&account, api_key)?;
        }
        Ok((
            "Saved and signed safety filter & openers configuration.".to_owned(),
            Some(generation),
        ))
    } else {
        if let Some(account) = key_account {
            store_api_key_in_keychain(&account, api_key)?;
        }
        filter_cfg.save(state_dir)?;
        openers_cfg.save(state_dir)?;
        Ok((
            "Saved configuration (unsigned — pair this device first to sign settings).".to_owned(),
            None,
        ))
    }
}

pub fn format_hosts_text(hosts: &BTreeMap<String, HostFilterConfig>) -> String {
    let mut lines = Vec::new();
    for (host, cfg) in hosts {
        let policy = match cfg.policy {
            HostPolicyOverride::Default => "default",
            HostPolicyOverride::Off => "off",
            HostPolicyOverride::Annotate => "annotate",
            HostPolicyOverride::AutoDeny => "auto_deny",
        };
        match cfg.opener_host.as_deref() {
            Some(alias) if !alias.is_empty() => lines.push(format!("{host} = {policy}, {alias}")),
            _ => lines.push(format!("{host} = {policy}")),
        }
    }
    lines.join("\n")
}

pub fn parse_hosts_text(text: &str) -> Result<BTreeMap<String, HostFilterConfig>> {
    let mut out = BTreeMap::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((host_raw, rhs_raw)) = line.split_once('=') else {
            bail!(
                "per-host override line {} must look like 'host = policy [, opener_host]'",
                index + 1
            );
        };
        let host = host_raw.trim();
        if host.is_empty() {
            bail!("per-host override line {} is missing a hostname", index + 1);
        }
        let mut parts = rhs_raw.splitn(2, ',');
        let policy_str = parts.next().unwrap_or_default().trim();
        let policy = match policy_str {
            "default" => HostPolicyOverride::Default,
            "off" => HostPolicyOverride::Off,
            "annotate" => HostPolicyOverride::Annotate,
            "auto_deny" | "auto-deny" => HostPolicyOverride::AutoDeny,
            other => bail!(
                "line {}: unknown policy {other:?} (use default, off, annotate, or auto_deny)",
                index + 1
            ),
        };
        let opener_host = parts
            .next()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        out.insert(
            host.to_owned(),
            HostFilterConfig {
                policy,
                opener_host,
            },
        );
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
pub struct MacPreferencesHost {
    state_dir: std::path::PathBuf,
    identity_path: std::path::PathBuf,
    identity: Option<Arc<Identity>>,
    settings_generation: Arc<AtomicU64>,
    runtime: tokio::runtime::Handle,
}

#[cfg(target_os = "macos")]
impl MacPreferencesHost {
    pub fn new(
        state_dir: std::path::PathBuf,
        identity_path: std::path::PathBuf,
        identity: Option<Arc<Identity>>,
        settings_generation: Arc<AtomicU64>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            state_dir,
            identity_path,
            identity,
            settings_generation,
            runtime,
        }
    }
}

#[cfg(target_os = "macos")]
impl oshioki_enclave::PreferencesHost for MacPreferencesHost {
    fn load_json(&self) -> String {
        let min_gen = self.settings_generation.load(Ordering::Acquire);
        load_form_json(&self.state_dir, self.identity.as_deref(), min_gen)
    }

    fn save_json(&self, form_json: &str, api_key: &str) -> String {
        // Serialize settings Touch ID against any active approval prompt so
        // they cannot collide on the biometric sensor.
        let _lock = if self
            .identity
            .as_ref()
            .is_some_and(|id| id.signer_kind() == oshioki_agent::SignerKind::Enclave)
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            match self.runtime.block_on(oshioki_agent::prompt_lock::wait(
                &self.identity_path,
                deadline,
            )) {
                Ok(guard) => Some(guard),
                Err(error) => return format!("Save failed: {error:#}"),
            }
        } else {
            None
        };
        let min_gen = self.settings_generation.load(Ordering::Acquire);
        let (msg, new_gen) = save_form_json(
            &self.state_dir,
            self.identity.as_deref(),
            min_gen,
            form_json,
            api_key,
        );
        if let Some(generation) = new_gen {
            self.settings_generation
                .fetch_max(generation, Ordering::AcqRel);
            if let Some(id) = &self.identity {
                oshioki_agent::write_settings_generation_floor(&id.fingerprint(), generation);
            }
        }
        msg
    }

    fn test_json(&self, form_json: &str, api_key: &str) -> String {
        let (filter_cfg, _) = match parse_form_configs(form_json) {
            Ok(parsed) => parsed,
            Err(error) => return format!("Config error: {error:#}"),
        };
        let key_override = (!api_key.is_empty()).then_some(api_key);
        match self
            .runtime
            .block_on(oshioki_agent::safety_filter::test_filter_with_key(
                &filter_cfg,
                key_override,
            )) {
            Ok(eval) => format!(
                "{} ({} ms): {}",
                eval.verdict.label(),
                eval.elapsed_ms,
                eval.summary
            ),
            Err(error) => format!("Test failed: {error:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_text_round_trips_policies_and_opener_aliases() {
        let text = "# comment\nprod-web = auto_deny, prod-web-ssh\nstaging = annotate\n";
        let parsed = parse_hosts_text(text).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["prod-web"].policy, HostPolicyOverride::AutoDeny);
        assert_eq!(
            parsed["prod-web"].opener_host.as_deref(),
            Some("prod-web-ssh")
        );
        assert_eq!(parsed["staging"].policy, HostPolicyOverride::Annotate);
        assert_eq!(parsed["staging"].opener_host, None);

        let rendered = format_hosts_text(&parsed);
        let reparsed = parse_hosts_text(&rendered).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn load_and_save_form_round_trip_on_disk() {
        let dir =
            std::env::temp_dir().join(format!("oshioki-prefs-ui-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let identity = Identity::from_material([0x11; 32], [0x12; 32], [0x13; 32]).unwrap();
        let initial = load_form_json(&dir, Some(&identity), 0);
        let mut form: PreferencesForm = serde_json::from_str(&initial).unwrap();
        assert!(!form.openers_enabled);
        form.provider_code = FilterProvider::Command.to_code();
        form.default_policy_code = FilterPolicy::Annotate.to_code();
        form.name = "custom".to_owned();
        form.command_line = "'/path/with space/filter.sh' --flag 'value with space'".to_owned();
        form.timeout_ms_text = "10000".to_owned();
        form.hosts_text = "db-01 = auto_deny, db-01-alias".to_owned();
        form.openers_enabled = true;
        form.openers_json =
            r#"{"wezterm":{"label":"WezTerm","enabled":true,"command":["/usr/local/bin/wezterm"]}}"#
                .to_owned();
        let (msg, new_gen) = save_form_json(
            &dir,
            Some(&identity),
            0,
            &serde_json::to_string(&form).unwrap(),
            "",
        );
        assert!(msg.starts_with("Saved"), "unexpected save message: {msg}");
        let gen1 = new_gen.expect("expected signed generation");
        assert_eq!(gen1, 1);
        assert_eq!(
            identity.verify_settings_manifest(&dir, gen1),
            oshioki_agent::SettingsTrust::Verified
        );

        let reloaded_filter = SafetyFilterConfig::load(&dir).unwrap();
        assert_eq!(reloaded_filter.filter.provider, FilterProvider::Command);
        assert_eq!(
            reloaded_filter.filter.command,
            vec!["/path/with space/filter.sh", "--flag", "value with space"]
        );
        assert_eq!(
            reloaded_filter.policy_for_host("db-01"),
            FilterPolicy::AutoDeny
        );
        assert_eq!(
            reloaded_filter.explicit_opener_host("db-01").as_deref(),
            Some("db-01-alias")
        );
        let reloaded_openers = OpenersConfig::load(&dir).unwrap();
        assert!(reloaded_openers.enabled);
        assert!(reloaded_openers.openers.contains_key("wezterm"));

        // Blank threshold text is rejected instead of turning into 0.0.
        let mut bad_form = form.clone();
        bad_form.block_deny_text.clear();
        assert!(parse_form_configs(&serde_json::to_string(&bad_form).unwrap()).is_err());

        // Tampered JSON on disk is NOT loaded into the form (N3: prevents
        // accidentally signing attacker-edited config on recovery).
        std::fs::write(SafetyFilterConfig::path(&dir), "{broken").unwrap();
        let tampered_loaded: PreferencesForm =
            serde_json::from_str(&load_form_json(&dir, Some(&identity), gen1)).unwrap();
        assert!(
            tampered_loaded
                .load_warning
                .contains("failed signature verification")
        );
        assert!(!tampered_loaded.openers_enabled);
        assert_eq!(
            tampered_loaded.default_policy_code,
            FilterPolicy::Off.to_code()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
