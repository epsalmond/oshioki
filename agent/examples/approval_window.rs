//! macOS manual approval window demo. --render never creates a key or window.

#[cfg(any(target_os = "macos", test))]
const SAMPLE_NAMES: [&str; 10] = [
    "short",
    "windows",
    "long",
    "escaped",
    "sudo",
    "sudoedit",
    "sudoedit-long",
    "agent-caution",
    "agent-ok",
    "agent-checking",
];

#[cfg(any(target_os = "macos", test))]
fn select_sample(names: &[std::ffi::OsString]) -> anyhow::Result<&'static str> {
    match names {
        [] => Ok("short"),
        [name] => SAMPLE_NAMES
            .into_iter()
            .find(|sample| name == *sample)
            .ok_or_else(|| {
                anyhow::anyhow!("unknown sample {}", name.to_string_lossy().escape_debug())
            }),
        _ => anyhow::bail!(
            "choose one sample: short, windows, long, escaped, sudo, sudoedit, sudoedit-long, agent-caution, agent-ok, or agent-checking"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::select_sample;

    #[test]
    fn interactive_demo_opens_one_sample() {
        assert_eq!(select_sample(&[]).unwrap(), "short");
        assert_eq!(select_sample(&["long".into()]).unwrap(), "long");
        assert_eq!(select_sample(&["sudoedit".into()]).unwrap(), "sudoedit");
        assert_eq!(
            select_sample(&["sudoedit-long".into()]).unwrap(),
            "sudoedit-long"
        );
        assert_eq!(
            select_sample(&["agent-caution".into()]).unwrap(),
            "agent-caution"
        );
        assert!(select_sample(&["typo".into()]).is_err());
        assert!(select_sample(&["short".into(), "long".into()]).is_err());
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
            let selected = select_sample(names)?;
            oshioki_enclave::run_app(move || demo::interactive(selected))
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

    fn add_archive_context(request: &mut RequestV1) {
        use oshioki_protocol::v1::{EXECUTION_VERSION, ExecutionContext};
        request.version = EXECUTION_VERSION;
        request.execution = Some(ExecutionContext {
            caller_cwd: Some("/home/codex".into()),
            runas_gid: Some(20),
            runas_groups: Some(vec![20, 80]),
            chroot: Some("/archive".into()),
            ..ExecutionContext::default()
        });
    }

    #[allow(clippy::too_many_lines)]
    fn samples(now: i64) -> Result<Vec<Sample>> {
        let nonce = encode_base64url(&[7; 16]);
        let mut samples = command_samples(now, &nonce)?;
        samples.push(sudo_sample(now, nonce.clone())?);
        samples.push(sudoedit_sample(now, nonce.clone())?);
        samples.push(sudoedit_long_sample(now, nonce.clone())?);
        samples.extend(agent_samples(now, &nonce)?);
        Ok(samples)
    }

    fn command_samples(now: i64, nonce: &str) -> Result<Vec<Sample>> {
        let long_arguments = [
            "-a",
            "--numeric-ids",
            "--itemize-changes",
            "--compress",
            "--partial",
            "--protect-args",
            "--exclude=.cache/",
            "--exclude=node_modules/",
            "--exclude=target/",
            "--exclude=.git/",
            "--exclude=logs/",
        ];
        let invocation = [
            (
                "short",
                "/usr/bin/systemctl",
                vec!["restart".into(), "caddy".into()],
            ),
            (
                "windows",
                r"C:\Windows\System32\whoami.exe",
                vec!["/all".into()],
            ),
            (
                "long",
                "/usr/bin/rsync",
                long_arguments
                    .into_iter()
                    .map(str::to_owned)
                    .chain([
                        format!("--exclude={}", "x".repeat(512)),
                        "/srv/projects/".into(),
                        "/srv/archive/".into(),
                    ])
                    .collect(),
            ),
            (
                "escaped",
                "/usr/bin/printf",
                vec![r"%s\n".into(), "build\u{200b}ready\u{202e}\x1b".into()],
            ),
        ];
        let mut samples = Vec::new();
        for (name, command, arguments) in invocation {
            let (host, cwd, label) = match name {
                "short" => ("nas", "/etc/caddy", "Restart web proxy"),
                "long" => ("nas", "/srv", "Archive projects"),
                "windows" => ("win11-vm", r"C:\Windows", "Check access"),
                _ => ("nas", "/var/tmp", "Check build output"),
            };
            let mut request = RequestV1 {
                version: VERSION_V1,
                request_id: format!("sample-{name}"),
                nonce: nonce.to_owned(),
                host: host.into(),
                user: "codex".into(),
                uid: 501,
                runas_uid: 0,
                execution: None,
                cwd: cwd.into(),
                tty: None,
                command: command.into(),
                argv: std::iter::once(command.to_owned())
                    .chain(arguments)
                    .collect(),
                pid_chain: if name == "windows" {
                    vec!["PowerShell (2406)".into(), "codex (2383)".into()]
                } else {
                    vec!["sudo (2406)".into(), "codex (2383)".into()]
                },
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
                session: Some(label.into()),
                reason: None,
                origin: None,
                supports_filter_deny: false,
                issued_at: now,
                expires_at: now + 60,
            };
            if name == "long" {
                add_archive_context(&mut request);
            }
            request.validate()?;
            samples.push(Sample {
                name,
                text: ApprovalView::command(&request).into(),
                challenge: approve_challenge,
                raw: serde_json::to_vec(&request)?,
            });
        }
        Ok(samples)
    }

    fn sudoedit_sample(now: i64, nonce: String) -> Result<Sample> {
        use oshioki_protocol::v1::{EDIT_VERSION, EditContext, ExecutionContext};
        let request = RequestV1 {
            version: EDIT_VERSION,
            request_id: "sample-sudoedit".into(),
            nonce,
            host: "nas".into(),
            user: "codex".into(),
            uid: 501,
            runas_uid: 0,
            execution: Some(ExecutionContext {
                edit: Some(EditContext {
                    files: vec!["/etc/sudoers".into()],
                    editor_argv: vec!["/usr/bin/less".into()],
                    follow_symlinks: false,
                }),
                ..ExecutionContext::default()
            }),
            cwd: "/home/codex".into(),
            tty: None,
            command: "/usr/bin/less".into(),
            argv: vec!["/usr/bin/less".into(), "--".into(), "/etc/sudoers".into()],
            pid_chain: vec!["sudoedit (2410)".into(), "codex (2383)".into()],
            env: vec![
                EnvEntryV1 {
                    name: "SUDO_EDITOR".into(),
                    value: "/usr/bin/less".into(),
                },
                EnvEntryV1 {
                    name: "LANG".into(),
                    value: "en_US.UTF-8".into(),
                },
            ],
            session: Some("Check sudoers".into()),
            reason: None,
            origin: None,
            supports_filter_deny: false,
            issued_at: now,
            expires_at: now + 60,
        };
        request.validate()?;
        Ok(Sample {
            name: "sudoedit",
            text: ApprovalView::command(&request).into(),
            challenge: approve_challenge,
            raw: serde_json::to_vec(&request)?,
        })
    }

    fn sudoedit_long_sample(now: i64, nonce: String) -> Result<Sample> {
        use oshioki_protocol::v1::{EDIT_VERSION, EditContext, ExecutionContext};
        let editor_argv = vec!["/usr/bin/vim".into(), "-u".into(), "NONE".into()];
        let files: Vec<String> = (1..=14)
            .map(|n| format!("/etc/nginx/sites-available/service-{n:02}.conf"))
            .chain(["/etc/sudoers".into()])
            .collect();
        let argv = editor_argv
            .iter()
            .cloned()
            .chain(std::iter::once("--".to_owned()))
            .chain(files.iter().cloned())
            .collect();
        let request = RequestV1 {
            version: EDIT_VERSION,
            request_id: "sample-sudoedit-long".into(),
            nonce,
            host: "web-01".into(),
            user: "codex".into(),
            uid: 501,
            runas_uid: 33,
            execution: Some(ExecutionContext {
                runas_gid: Some(33),
                edit: Some(EditContext {
                    files,
                    editor_argv,
                    follow_symlinks: true,
                }),
                ..ExecutionContext::default()
            }),
            cwd: "/etc/nginx".into(),
            tty: None,
            command: "/usr/bin/vim".into(),
            argv,
            pid_chain: vec!["sudoedit (2419)".into(), "codex (2383)".into()],
            env: vec![
                EnvEntryV1 {
                    name: "SUDO_EDITOR".into(),
                    value: "/usr/bin/vim -u NONE".into(),
                },
                EnvEntryV1 {
                    name: "LANG".into(),
                    value: "en_US.UTF-8".into(),
                },
            ],
            session: Some("Update nginx sites".into()),
            reason: None,
            origin: None,
            supports_filter_deny: false,
            issued_at: now,
            expires_at: now + 60,
        };
        request.validate()?;
        Ok(Sample {
            name: "sudoedit-long",
            text: ApprovalView::command(&request).into(),
            challenge: approve_challenge,
            raw: serde_json::to_vec(&request)?,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn agent_samples(now: i64, nonce: &str) -> Result<Vec<Sample>> {
        use oshioki_agent::safety_filter::{FilterEvaluation, FilterSignal, FilterVerdict};
        use oshioki_protocol::OriginRefV1;

        let make_req = |id: &str,
                        host: &str,
                        cwd: &str,
                        command: &str,
                        args: &[&str],
                        reason: &str,
                        origin_kind: &str,
                        origin_target: &str|
         -> Result<RequestV1> {
            let req = RequestV1 {
                version: VERSION_V1,
                request_id: id.into(),
                nonce: nonce.to_owned(),
                host: host.into(),
                user: "codex".into(),
                uid: 501,
                runas_uid: 0,
                execution: None,
                cwd: cwd.into(),
                tty: None,
                command: command.into(),
                argv: std::iter::once(command.to_owned())
                    .chain(args.iter().map(|s| (*s).to_owned()))
                    .collect(),
                pid_chain: vec!["sudo (2406)".into(), "codex (2383)".into()],
                env: vec![EnvEntryV1 {
                    name: "PATH".into(),
                    value: "/usr/bin:/bin".into(),
                }],
                session: Some("Deploy helper".into()),
                reason: Some(reason.into()),
                origin: Some(OriginRefV1 {
                    kind: origin_kind.into(),
                    target: origin_target.into(),
                }),
                supports_filter_deny: true,
                issued_at: now,
                expires_at: now + 60,
            };
            req.validate()?;
            Ok(req)
        };

        let caution_req = make_req(
            "sample-agent-caution",
            "web-01",
            "/etc/caddy",
            "/usr/bin/systemctl",
            &["restart", "caddy"],
            "Restart caddy after renewing the internal TLS certificate and validating Caddyfile syntax.",
            "rex",
            "block:01a2ba93-8f93-77e0-8247-54575521644e",
        )?;
        let caution_eval = FilterEvaluation {
            filter_name: "jev".into(),
            verdict: FilterVerdict::Warn,
            summary: "Restarts a live network service; verify the unit name before approving."
                .into(),
            feedback: None,
            signals: vec![
                FilterSignal {
                    label: "risk".into(),
                    value: "caution (0.68)".into(),
                },
                FilterSignal {
                    label: "matches".into(),
                    value: "0.94".into(),
                },
            ],
            elapsed_ms: 190,
            deterministic: true,
        };
        let caution_view = ApprovalView::command(&caution_req)
            .with_opener_label("Rex")
            .with_filter_evaluation(&caution_eval);

        let ok_req = make_req(
            "sample-agent-ok",
            "web-01",
            "/etc/nginx",
            "/usr/bin/systemctl",
            &["reload", "nginx"],
            "Gracefully reload nginx after testing upstream configuration with nginx -t.",
            "rex",
            "block:01a2ba93-8f93-77e0-8247-54575521644e",
        )?;
        let ok_eval = FilterEvaluation {
            filter_name: "jev".into(),
            verdict: FilterVerdict::Ok,
            summary: "Graceful service reload aligns with the stated reason.".into(),
            feedback: None,
            signals: vec![
                FilterSignal {
                    label: "risk".into(),
                    value: "allow (0.96)".into(),
                },
                FilterSignal {
                    label: "matches".into(),
                    value: "0.98".into(),
                },
            ],
            elapsed_ms: 142,
            deterministic: true,
        };
        let ok_view = ApprovalView::command(&ok_req)
            .with_opener_label("Rex")
            .with_filter_evaluation(&ok_eval);

        let checking_req = make_req(
            "sample-agent-checking",
            "dev-box",
            "/srv/app",
            "/usr/bin/apt-get",
            &["install", "-y", "ripgrep"],
            "Install ripgrep so the investigation can search build logs quickly.",
            "wezterm",
            "pane-14",
        )?;
        let checking_view = ApprovalView::command(&checking_req)
            .with_opener_label("WezTerm")
            .with_filter_checking("claude");

        Ok(vec![
            Sample {
                name: "agent-caution",
                text: caution_view.into(),
                challenge: approve_challenge,
                raw: serde_json::to_vec(&caution_req)?,
            },
            Sample {
                name: "agent-ok",
                text: ok_view.into(),
                challenge: approve_challenge,
                raw: serde_json::to_vec(&ok_req)?,
            },
            Sample {
                name: "agent-checking",
                text: checking_view.into(),
                challenge: approve_challenge,
                raw: serde_json::to_vec(&checking_req)?,
            },
        ])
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
                host: "nas".into(),
                service: "sudo".into(),
                pam_user: "codex".into(),
                pam_uid: 501,
                invoking_uid: 501,
                invoking_user: Some("codex".into()),
                tty: Some("/dev/ttys003".into()),
            },
            submitted: SubmittedAuthContextV1 {
                session: Some("Build review".into()),
                agent_label: None,
                reason: None,
                origin: None,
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
                oshioki_enclave::render_review(&sample.text, &dir.join(name), dark, true)?;
                if sample.name == "short" {
                    let first_second = format!("first-second-{style}.png");
                    oshioki_enclave::render_review(
                        &sample.text,
                        &dir.join(first_second),
                        dark,
                        false,
                    )?;
                }
            }
        }
        Ok(())
    }

    pub fn interactive(name: &str) -> Result<()> {
        ensure!(oshioki_enclave::app_running(), "AppKit could not start");
        let key = EnclaveSigner::create()?;
        let verifier = VerifyingKey::from_sec1_bytes(key.public_key_sec1())?;
        let issued_at = now();
        let sample = samples(issued_at)?
            .into_iter()
            .find(|sample| sample.name == name)
            .expect("every supported name has a demo sample");
        println!("Showing {}", sample.name);
        std::io::stdout().flush()?;
        let outcome = approve_sample(&key, &verifier, &sample, issued_at + 60)?;
        println!("{}: {outcome}", sample.name);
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
