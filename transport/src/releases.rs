//! Explicit, read-only update discovery. Never run on the approval path.
use std::path::PathBuf;

use anyhow::{Context as _, Result, ensure};
use semver::Version;
use serde_json::Value;

const LATEST: &str = "https://api.github.com/repos/epsalmond/oshioki/releases/latest";
const RELEASES: &str = "https://github.com/epsalmond/oshioki/releases";

/// Use the system curl with its normal TLS trust store. No user curlrc,
/// credentials, redirects, shell or auto-install. Bound time and response size.
pub async fn get_https(url: &str) -> Result<Vec<u8>> {
    #[cfg(windows)]
    let curl = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot is unset")?)
        .join(r"System32\curl.exe");
    #[cfg(not(windows))]
    let curl = PathBuf::from("/usr/bin/curl");
    let output = tokio::process::Command::new(curl)
        .args([
            "-q",
            "--proto",
            "=https",
            "--globoff",
            "--fail",
            "--silent",
            "--max-time",
            "10",
            "--max-filesize",
            "1048576",
            "--url",
            url,
        ])
        .kill_on_drop(true)
        .output()
        .await
        .context("could not start system curl")?;
    ensure!(output.status.success(), "HTTPS request failed");
    Ok(output.stdout)
}

fn notice(current: &str, response: &[u8]) -> Result<String> {
    let latest: Value = serde_json::from_slice(response)?;
    ensure!(
        latest["draft"] == false && latest["prerelease"] == false,
        "expected a published stable release"
    );
    let version = latest["tag_name"]
        .as_str()
        .and_then(|s| s.strip_prefix('v'))
        .context("missing release tag")?;
    let version = Version::parse(version).map_err(|_| anyhow::anyhow!("invalid release tag"))?;
    ensure!(
        version.pre.is_empty() && version.build.is_empty(),
        "expected a stable version"
    );
    let installed = Version::parse(current)?;
    if version > installed {
        Ok(format!(
            "Oshioki {installed} installed. Update available: {version}\n{RELEASES}/tag/v{version}\nCheck the upgrade range before installing."
        ))
    } else {
        Ok(format!(
            "Oshioki {installed} installed. Latest published release: {version}."
        ))
    }
}

pub async fn check() -> Result<()> {
    let response = get_https(LATEST)
        .await
        .with_context(|| format!("cannot check for updates; see {RELEASES}"))?;
    println!("{}", notice(env!("CARGO_PKG_VERSION"), &response)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"tag_name":tag,"draft":false,"prerelease":false}))
            .unwrap()
    }

    #[test]
    fn compares_stable_versions_numerically_and_never_suggests_a_downgrade() {
        assert!(
            notice("0.6.9", &release("v0.6.10"))
                .unwrap()
                .contains("Update available: 0.6.10")
        );
        for tag in ["v0.6.10", "v0.6.9"] {
            assert!(
                !notice("0.6.10", &release(tag))
                    .unwrap()
                    .contains("Update available")
            );
        }
    }

    #[test]
    fn malformed_or_unpublished_responses_are_not_an_all_clear() {
        for response in [
            release("v1.2.3-rc.1"),
            release("v1.2.3+build"),
            release("v1.0.0\ntext"),
            br#"{"tag_name":"v1.0.0","draft":true,"prerelease":false}"#.to_vec(),
            br#"{"tag_name":"v1.0.0","draft":false,"prerelease":true}"#.to_vec(),
            b"{}".to_vec(),
        ] {
            assert!(notice("0.6.1", &response).is_err());
        }
    }
}
