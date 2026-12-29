//! CLI management commands for safety filters and session openers:
//! `oshioki-agent filter ...` and `oshioki-agent openers ...`.

use std::io::{self, IsTerminal as _, Write as _};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::{Subcommand, ValueEnum};

use oshioki_agent::{
    Identity, LoadedSettings, SettingsTrust, SignerKind,
    openers::{OpenerEntry, OpenersConfig, find_rex_binary},
    safety_filter::{
        FilterPolicy, FilterProvider, HostFilterConfig, HostPolicyOverride, SafetyFilterConfig,
        store_api_key_in_keychain, test_filter,
    },
};

const SIGN_LOCK_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ProviderArg {
    Jev,
    ClaudeCli,
    Command,
    Http,
}

impl From<ProviderArg> for FilterProvider {
    fn from(arg: ProviderArg) -> Self {
        match arg {
            ProviderArg::Jev => Self::Jev,
            ProviderArg::ClaudeCli => Self::ClaudeCli,
            ProviderArg::Command => Self::Command,
            ProviderArg::Http => Self::Http,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum PolicyArg {
    Off,
    Annotate,
    AutoDeny,
}

impl From<PolicyArg> for FilterPolicy {
    fn from(arg: PolicyArg) -> Self {
        match arg {
            PolicyArg::Off => Self::Off,
            PolicyArg::Annotate => Self::Annotate,
            PolicyArg::AutoDeny => Self::AutoDeny,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum HostPolicyArg {
    Default,
    Off,
    Annotate,
    AutoDeny,
}

impl From<HostPolicyArg> for HostPolicyOverride {
    fn from(arg: HostPolicyArg) -> Self {
        match arg {
            HostPolicyArg::Default => Self::Default,
            HostPolicyArg::Off => Self::Off,
            HostPolicyArg::Annotate => Self::Annotate,
            HostPolicyArg::AutoDeny => Self::AutoDeny,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum FilterCommand {
    /// Print the current safety filter configuration and per-host policies.
    Status,
    /// Configure the safety filter adapter and default policy.
    Setup {
        /// Adapter preset to configure.
        #[arg(long, value_enum)]
        provider: Option<ProviderArg>,
        /// Display name shown in approval banners and feedback.
        #[arg(long)]
        name: Option<String>,
        /// HTTP endpoint URL (for Jev or custom HTTP adapters).
        #[arg(long)]
        endpoint: Option<String>,
        /// Model name (for Jev or Claude CLI).
        #[arg(long)]
        model: Option<String>,
        /// API key reference (`keychain:<account>` or `env:<VAR>`).
        #[arg(long)]
        api_key_ref: Option<String>,
        /// Executable and arguments for `command` / CLI adapters.
        #[arg(long, num_args = 1..)]
        command: Option<Vec<String>>,
        /// Review prompt for `claude-cli`.
        #[arg(long)]
        prompt: Option<String>,
        /// Evaluation timeout in milliseconds (500..=30000).
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Default policy across all hosts.
        #[arg(long, value_enum)]
        policy: Option<PolicyArg>,
    },
    /// Set a per-host safety filter policy or session opener alias.
    Host {
        /// Remote hostname as reported in Oshioki requests.
        host: String,
        /// Per-host safety filter override.
        #[arg(long, value_enum)]
        policy: Option<HostPolicyArg>,
        /// Optional alias passed to session openers (e.g. `rex -S <alias>`).
        #[arg(long)]
        opener_host: Option<String>,
    },
    /// Store the safety filter API key in the macOS login keychain (reads from stdin).
    SetKey {
        /// Keychain account name (default: `oshioki-filter-jev`).
        #[arg(long, default_value = "oshioki-filter-jev")]
        account: String,
    },
    /// Run the configured safety filter against a harmless sample sudo command.
    Test,
}

#[derive(Debug, Subcommand)]
pub(crate) enum OpenersCommand {
    /// List configured and auto-detected session openers.
    List,
    /// Enable or disable session openers globally.
    Enable {
        /// Set false to disable all opener buttons.
        #[arg(long, default_value_t = true)]
        enabled: bool,
    },
    /// Register or update a custom session opener for an origin kind.
    Add {
        /// Origin kind identifier (e.g. `wezterm`, `tmux`, `kitty`, `custom`).
        kind: String,
        /// Button label (`Open in <label>`).
        #[arg(long)]
        label: String,
        /// Executable and arguments (`execve`, no shell; JSON payload on stdin).
        #[arg(required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Remove a custom opener entry (built-in Rex can be disabled with `--disable-rex`).
    Remove { kind: String },
}

struct LoadedCliSettings {
    identity: Option<Identity>,
    min_gen: u64,
    filter: SafetyFilterConfig,
    openers: OpenersConfig,
    raw_filter: Option<Vec<u8>>,
    raw_openers: Option<Vec<u8>>,
}

/// Loads settings for a mutating CLI verb. When paired, verifies the on-disk
/// manifest first and refuses to silently bless tampered files (B3).
fn load_verified_for_mutation(identity_path: &Path, state_dir: &Path) -> Result<LoadedCliSettings> {
    if !identity_path.exists() {
        return Ok(LoadedCliSettings {
            identity: None,
            min_gen: 0,
            filter: SafetyFilterConfig::load(state_dir)?,
            openers: OpenersConfig::load(state_dir)?,
            raw_filter: None,
            raw_openers: None,
        });
    }
    let identity = Identity::load(identity_path)?;
    let min_gen = oshioki_agent::read_settings_generation_floor(&identity.fingerprint());
    match identity.load_verified_settings(state_dir, min_gen) {
        LoadedSettings::Unconfigured => Ok(LoadedCliSettings {
            identity: Some(identity),
            min_gen,
            filter: SafetyFilterConfig::default(),
            openers: OpenersConfig::default(),
            raw_filter: None,
            raw_openers: None,
        }),
        LoadedSettings::Verified(bytes) | LoadedSettings::UnsignedSoftware(bytes) => {
            let filter = match bytes.filter_bytes.as_deref() {
                Some(raw) => SafetyFilterConfig::from_verified_bytes(raw)?,
                None => SafetyFilterConfig::default(),
            };
            let openers = match bytes.openers_bytes.as_deref() {
                Some(raw) => OpenersConfig::from_verified_bytes(raw)?,
                None => OpenersConfig::default(),
            };
            Ok(LoadedCliSettings {
                identity: Some(identity),
                min_gen: min_gen.max(bytes.generation),
                filter,
                openers,
                raw_filter: bytes.filter_bytes,
                raw_openers: bytes.openers_bytes,
            })
        }
        LoadedSettings::Untrusted => {
            bail!(
                "refusing to edit and re-sign untrusted settings in {} (modified outside Oshioki); \
                 open `oshioki-agent preferences` to enter fresh settings and sign them with Touch ID",
                state_dir.display()
            );
        }
    }
}

async fn commit_filter_mutation(
    identity_path: &Path,
    state_dir: &Path,
    loaded: LoadedCliSettings,
) -> Result<()> {
    let filter_bytes = loaded.filter.to_pretty_bytes()?;
    let Some(identity) = loaded.identity else {
        loaded.filter.save(state_dir)?;
        eprintln!(
            "Note: no device identity at {}; after pairing, open `oshioki-agent preferences` and click Save to sign your settings with Touch ID.",
            identity_path.display()
        );
        return Ok(());
    };
    let new_gen = if identity.signer_kind() == SignerKind::Enclave {
        let deadline = tokio::time::Instant::now() + SIGN_LOCK_TIMEOUT;
        let _lock = oshioki_agent::prompt_lock::wait(identity_path, deadline).await?;
        identity
            .save_signed_settings(
                state_dir,
                Some(&filter_bytes),
                loaded.raw_openers.as_deref(),
                loaded.min_gen,
            )
            .context("sign agent settings with Touch ID")?
    } else {
        identity
            .save_signed_settings(
                state_dir,
                Some(&filter_bytes),
                loaded.raw_openers.as_deref(),
                loaded.min_gen,
            )
            .context("sign agent settings")?
    };
    oshioki_agent::write_settings_generation_floor(&identity.fingerprint(), new_gen);
    Ok(())
}

async fn commit_openers_mutation(
    identity_path: &Path,
    state_dir: &Path,
    loaded: LoadedCliSettings,
) -> Result<()> {
    let openers_bytes = loaded.openers.to_pretty_bytes()?;
    let Some(identity) = loaded.identity else {
        loaded.openers.save(state_dir)?;
        eprintln!(
            "Note: no device identity at {}; after pairing, open `oshioki-agent preferences` and click Save to sign your settings with Touch ID.",
            identity_path.display()
        );
        return Ok(());
    };
    let new_gen = if identity.signer_kind() == SignerKind::Enclave {
        let deadline = tokio::time::Instant::now() + SIGN_LOCK_TIMEOUT;
        let _lock = oshioki_agent::prompt_lock::wait(identity_path, deadline).await?;
        identity
            .save_signed_settings(
                state_dir,
                loaded.raw_filter.as_deref(),
                Some(&openers_bytes),
                loaded.min_gen,
            )
            .context("sign agent settings with Touch ID")?
    } else {
        identity
            .save_signed_settings(
                state_dir,
                loaded.raw_filter.as_deref(),
                Some(&openers_bytes),
                loaded.min_gen,
            )
            .context("sign agent settings")?
    };
    oshioki_agent::write_settings_generation_floor(&identity.fingerprint(), new_gen);
    Ok(())
}

fn format_trust_label(identity_path: &Path, state_dir: &Path) -> &'static str {
    let Ok(identity) = Identity::load(identity_path) else {
        return "unpaired";
    };
    let min_gen = oshioki_agent::read_settings_generation_floor(&identity.fingerprint());
    match identity.verify_settings_manifest(state_dir, min_gen) {
        SettingsTrust::Unconfigured => "unconfigured",
        SettingsTrust::Verified => "signed (verified)",
        SettingsTrust::UnsignedSoftware => "unsigned (software key)",
        SettingsTrust::Untrusted => "UNTRUSTED (modified outside Oshioki — re-save to sign)",
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn run_filter(
    identity_path: &Path,
    state_dir: &Path,
    command: FilterCommand,
) -> Result<()> {
    match command {
        FilterCommand::Status => {
            let config = SafetyFilterConfig::load(state_dir)?;
            println!(
                "config: {}\nintegrity: {}\nprovider: {} ({})\ndefault policy: {}\ntimeout: {}ms",
                SafetyFilterConfig::path(state_dir).display(),
                format_trust_label(identity_path, state_dir),
                config.filter.provider.label(),
                config.filter.name,
                config.filter.default_policy.label(),
                config.filter.timeout_ms,
            );
            if !config.filter.endpoint.is_empty()
                && matches!(
                    config.filter.provider,
                    FilterProvider::Jev | FilterProvider::Http
                )
            {
                println!("endpoint: {}", config.filter.endpoint);
            }
            if !config.filter.model.is_empty() {
                println!("model: {}", config.filter.model);
            }
            if let Some(key_ref) = &config.filter.api_key_ref {
                println!("api_key_ref: {key_ref}");
            }
            if !config.hosts.is_empty() {
                println!("hosts:");
                for (host, entry) in &config.hosts {
                    let alias = entry
                        .opener_host
                        .as_deref()
                        .map_or_else(String::new, |a| format!(" (opener_host={a})"));
                    println!("  {host}: {}{alias}", entry.policy.label());
                }
            }
            Ok(())
        }
        FilterCommand::Setup {
            provider,
            name,
            endpoint,
            model,
            api_key_ref,
            command,
            prompt,
            timeout_ms,
            policy,
        } => {
            let mut loaded = load_verified_for_mutation(identity_path, state_dir)?;
            if let Some(provider) = provider {
                loaded.filter.apply_provider_preset(provider.into());
            }
            if let Some(name) = name {
                loaded.filter.filter.name = name;
            }
            if let Some(endpoint) = endpoint {
                loaded.filter.filter.endpoint = endpoint;
            }
            if let Some(model) = model {
                loaded.filter.filter.model = model;
            }
            if let Some(api_key_ref) = api_key_ref {
                loaded.filter.filter.api_key_ref = if api_key_ref.is_empty() {
                    None
                } else {
                    Some(api_key_ref)
                };
            }
            if let Some(command) = command {
                loaded.filter.filter.command = command;
            }
            if let Some(prompt) = prompt {
                loaded.filter.filter.prompt = prompt;
            }
            if let Some(timeout_ms) = timeout_ms {
                loaded.filter.filter.timeout_ms = timeout_ms;
            }
            if let Some(policy) = policy {
                loaded.filter.filter.default_policy = policy.into();
            }
            commit_filter_mutation(identity_path, state_dir, loaded).await?;
            println!(
                "Saved safety filter config to {}",
                SafetyFilterConfig::path(state_dir).display()
            );
            Ok(())
        }
        FilterCommand::Host {
            host,
            policy,
            opener_host,
        } => {
            let mut loaded = load_verified_for_mutation(identity_path, state_dir)?;
            let entry = loaded
                .filter
                .hosts
                .entry(host.clone())
                .or_insert_with(HostFilterConfig::default);
            if let Some(policy) = policy {
                entry.policy = policy.into();
            }
            if let Some(alias) = opener_host {
                entry.opener_host = (!alias.is_empty()).then_some(alias);
            }
            commit_filter_mutation(identity_path, state_dir, loaded).await?;
            println!(
                "Updated host '{host}' in {}",
                SafetyFilterConfig::path(state_dir).display()
            );
            Ok(())
        }
        FilterCommand::SetKey { account } => {
            if io::stdin().is_terminal() {
                eprint!("Paste API key and press Enter: ");
                io::stderr().flush()?;
            }
            let mut secret = String::new();
            io::stdin()
                .read_line(&mut secret)
                .context("read API key from stdin")?;
            let trimmed = secret.trim();
            if trimmed.is_empty() {
                bail!("API key must not be empty");
            }
            let mut loaded = load_verified_for_mutation(identity_path, state_dir)?;
            loaded.filter.filter.api_key_ref = Some(format!("keychain:{account}"));
            commit_filter_mutation(identity_path, state_dir, loaded).await?;
            store_api_key_in_keychain(&account, trimmed)?;
            println!("Stored API key in login keychain under account '{account}'.");
            Ok(())
        }
        FilterCommand::Test => {
            let config = SafetyFilterConfig::load(state_dir)?;
            let eval = test_filter(&config).await?;
            println!(
                "verdict: {} ({}ms)\nsummary: {}",
                eval.verdict.label(),
                eval.elapsed_ms,
                eval.summary
            );
            for signal in &eval.signals {
                println!("  {}: {}", signal.label, signal.value);
            }
            if let Some(feedback) = &eval.feedback {
                println!("feedback: {feedback}");
            }
            Ok(())
        }
    }
}

pub(crate) async fn run_openers(
    identity_path: &Path,
    state_dir: &Path,
    command: OpenersCommand,
) -> Result<()> {
    match command {
        OpenersCommand::List => {
            let config = OpenersConfig::load(state_dir)?;
            println!(
                "config: {}\nintegrity: {}\nenabled: {}",
                OpenersConfig::path(state_dir).display(),
                format_trust_label(identity_path, state_dir),
                config.enabled
            );
            match find_rex_binary() {
                Some(path) => println!("built-in rex: detected ({})", path.display()),
                None => println!("built-in rex: not installed"),
            }
            for (kind, entry) in &config.openers {
                println!(
                    "  {kind}: {} [{}] {:?}",
                    entry.label,
                    if entry.enabled { "enabled" } else { "disabled" },
                    entry.command
                );
            }
            Ok(())
        }
        OpenersCommand::Enable { enabled } => {
            let mut loaded = load_verified_for_mutation(identity_path, state_dir)?;
            loaded.openers.enabled = enabled;
            commit_openers_mutation(identity_path, state_dir, loaded).await?;
            println!(
                "Session openers {} in {}",
                if enabled { "enabled" } else { "disabled" },
                OpenersConfig::path(state_dir).display()
            );
            Ok(())
        }
        OpenersCommand::Add {
            kind,
            label,
            command,
        } => {
            let mut loaded = load_verified_for_mutation(identity_path, state_dir)?;
            loaded.openers.openers.insert(
                kind.clone(),
                OpenerEntry {
                    label,
                    enabled: true,
                    command,
                },
            );
            commit_openers_mutation(identity_path, state_dir, loaded).await?;
            println!(
                "Saved opener '{kind}' in {}",
                OpenersConfig::path(state_dir).display()
            );
            Ok(())
        }
        OpenersCommand::Remove { kind } => {
            let mut loaded = load_verified_for_mutation(identity_path, state_dir)?;
            if loaded.openers.openers.remove(&kind).is_some() {
                commit_openers_mutation(identity_path, state_dir, loaded).await?;
                println!("Removed opener '{kind}'.");
            } else {
                println!("No custom opener named '{kind}'.");
            }
            Ok(())
        }
    }
}
