//! macOS manual approval window demo. --render never creates a key or window.

#[cfg(any(target_os = "macos", test))]
const SAMPLE_NAMES: [&str; 5] = ["short", "windows", "long", "escaped", "sudo"];

#[cfg(any(target_os = "macos", test))]
fn select_samples(names: &[std::ffi::OsString]) -> anyhow::Result<Vec<&'static str>> {
    if names.is_empty() {
        return Ok(SAMPLE_NAMES.to_vec());
    }
    names
        .iter()
        .map(|name| {
            SAMPLE_NAMES
                .into_iter()
                .find(|sample| name == *sample)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "unknown sample {}. Use short, windows, long, escaped, or sudo",
                        name.to_string_lossy().escape_debug()
                    )
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{SAMPLE_NAMES, select_samples};

    #[test]
    fn sample_selection_defaults_to_all_and_preserves_order_and_repeats() {
        assert_eq!(select_samples(&[]).unwrap(), SAMPLE_NAMES);
        let requested = ["long".into(), "short".into(), "long".into()];
        assert_eq!(
            select_samples(&requested).unwrap(),
            ["long", "short", "long"]
        );
        assert!(select_samples(&["typo".into()]).is_err());
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("the approval window demo requires macOS");
}

#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    use std::{env, path::Path};

    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag, path] if flag == "--render" => demo::render(Path::new(path)),
        names => {
            let selected = select_samples(names)?;
            oshioki_enclave::run_app(move || demo::interactive(&selected))
        }
    }
}

#[cfg(target_os = "macos")]
mod demo {
    use std::{fs, io::Write as _, path::Path};

    use anyhow::{Result, bail, ensure};
    use oshioki_agent::approval_view::ApprovalView;
    use oshioki_enclave::{ApprovalSignError, EnclaveSigner, ReviewText};
    use oshioki_protocol::{
        AUTH_REQUEST_TYPE, AUTH_WIRE_VERSION, AuthInvocationV1, AuthRequestV1, EnvEntryV1,
        RequestV1, SubmittedAuthContextV1, TrustedAuthContextV1, VERSION_V1, approve_challenge,
        auth_challenge, encode_base64url,
    };
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};

    struct Sample {
        name: &'static str,
        text: ReviewText,
        challenge: fn(&[u8]) -> [u8; 32],
        raw: Vec<u8>,
    }

    fn samples(now: i64) -> Result<Vec<Sample>> {
        let invocation = [
            ("short", "/usr/bin/id", vec!["-u".into()]),
            (
                "windows",
                r"C:\Windows\System32\whoami.exe",
                vec!["/all".into()],
            ),
            (
                "long",
                "/bin/echo",
                (0..280).map(|i| format!("argument {i:03}")).collect(),
            ),
            (
                "escaped",
                "/bin/echo",
                vec!["control\x1b bidi\u{202e} zero\u{200b}width".into()],
            ),
        ];
        let nonce = encode_base64url(&[7; 16]);
        let mut samples = Vec::new();
        for (name, command, arguments) in invocation {
            let request = RequestV1 {
                version: VERSION_V1,
                request_id: format!("sample-{name}"),
                nonce: nonce.clone(),
                host: if name == "windows" {
                    "win11-vm"
                } else {
                    "build-host"
                }
                .into(),
                user: "epsal".into(),
                uid: 501,
                runas_uid: 0,
                cwd: if name == "windows" {
                    r"C:\Windows"
                } else {
                    "/var/tmp"
                }
                .into(),
                tty: None,
                command: command.into(),
                argv: std::iter::once(command.to_owned())
                    .chain(arguments)
                    .collect(),
                pid_chain: vec!["sudo (2406)".into(), "bash (2383)".into()],
                env: vec![
                    EnvEntryV1 {
                        name: "PATH".into(),
                        value: "/usr/bin:/bin".into(),
                    },
                    EnvEntryV1 {
                        name: "LANG".into(),
                        value: "en_US.UTF-8".into(),
                    },
                ],
                session: Some("Build review".into()),
                issued_at: now,
                expires_at: now + 60,
            };
            request.validate()?;
            samples.push(Sample {
                name,
                text: ApprovalView::command(&request).into(),
                challenge: approve_challenge,
                raw: serde_json::to_vec(&request)?,
            });
        }
        samples.push(sudo_sample(now, nonce)?);
        Ok(samples)
    }

    fn sudo_sample(now: i64, nonce: String) -> Result<Sample> {
        let auth = AuthRequestV1 {
            message_type: AUTH_REQUEST_TYPE.into(),
            version: AUTH_WIRE_VERSION,
            request_id: "sample-sudo".into(),
            nonce,
            issued_at: now,
            expires_at: now + 60,
            trusted: TrustedAuthContextV1 {
                host: "build-host".into(),
                service: "sudo".into(),
                pam_user: "epsal".into(),
                pam_uid: 501,
                invoking_uid: 501,
                invoking_user: Some("epsal".into()),
                tty: Some("/dev/ttys003".into()),
            },
            submitted: SubmittedAuthContextV1 {
                session: Some("Build review".into()),
                agent_label: None,
                invocation: AuthInvocationV1::Truncated {
                    command: Some("/usr/bin/install".into()),
                    argv: vec!["/usr/bin/install".into(), "-m".into(), "0755".into()],
                    cwd: Some("/var/tmp".into()),
                    omitted_args: Some(2),
                },
            },
        };
        Ok(Sample {
            name: "sudo",
            text: ApprovalView::authentication(&auth).into(),
            challenge: auth_challenge,
            raw: auth.raw_json()?,
        })
    }

    pub fn render(dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        for sample in samples(now())? {
            for (style, dark) in [("light", false), ("dark", true)] {
                let name = format!("{}-{style}.png", sample.name);
                oshioki_enclave::render_review(&sample.text, &dir.join(name), dark)?;
            }
        }
        Ok(())
    }

    pub fn interactive(selected: &[&str]) -> Result<()> {
        ensure!(oshioki_enclave::app_running(), "AppKit could not start");
        let key = EnclaveSigner::create()?;
        let verifier = VerifyingKey::from_sec1_bytes(key.public_key_sec1())?;
        let mut summary = Vec::with_capacity(selected.len());
        let mut failures = 0;
        // Each occurrence gets a fresh deadline, including repeated names.
        for name in selected {
            let issued_at = now();
            let sample = samples(issued_at)?
                .into_iter()
                .find(|sample| sample.name == *name)
                .expect("every supported name has a demo sample");
            println!("Showing {}", sample.name);
            std::io::stdout().flush()?;
            match approve_sample(&key, &verifier, &sample, issued_at + 60) {
                Ok(outcome) => summary.push(format!("{}: {outcome}", sample.name)),
                Err(error) => {
                    failures += 1;
                    summary.push(format!("{}: failed: {error:#}", sample.name));
                }
            }
        }
        for outcome in summary {
            println!("{outcome}");
        }
        ensure!(failures == 0, "{failures} sample(s) failed");
        Ok(())
    }

    fn approve_sample(
        key: &EnclaveSigner,
        verifier: &VerifyingKey,
        sample: &Sample,
        expires_at: i64,
    ) -> Result<&'static str> {
        let bytes = (sample.challenge)(&sample.raw);
        match key.sign_review(&bytes, &sample.text, expires_at, key.canceller().begin()) {
            Ok(der) => {
                let signature = Signature::from_der(&der)?;
                verifier.verify(&bytes, &signature)?;
                let mut altered = sample.raw.clone();
                altered.push(b' ');
                ensure!(
                    verifier
                        .verify(&(sample.challenge)(&altered), &signature)
                        .is_err()
                );
                Ok("verified against exact request bytes with further authentication UI disabled")
            }
            Err(ApprovalSignError::Denied) => Ok("denied"),
            Err(ApprovalSignError::Expired) => Ok("expired"),
            Err(error) => bail!("{error:?}"),
        }
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }
}
