//! Frozen previous-release wire shapes. Regenerate with
//! `OSHIOKI_WRITE_COMPAT_GOLDENS=1 cargo test -p oshioki-protocol --test compat_goldens`.

use std::{fs, path::PathBuf};

use oshioki_protocol::{
    AUTH_ENVELOPE_TYPE, AUTH_REQUEST_TYPE, AUTH_WIRE_VERSION, AliveV1, AuthEnvelopeV1,
    AuthInvocationV1, AuthRequestV1, DecisionV1, DeliveryV1, DenyV1, DeviceKindV1,
    DevicePublicRecordV1, DeviceRegistryV1, DirectControlV1, ObservedUacTargetV1, RequestV1,
    RequesterRecordV1, SealedDeviceBodyV1, SubmittedAuthContextV1, TrustedAuthContextV1,
    TrustedUacContextV1, UAC_ENVELOPE_TYPE, UAC_REQUEST_TYPE, UAC_WIRE_VERSION, UacBinaryInfoV1,
    UacDecisionV1, UacDenyV1, UacEnvelopeV1, UacProcessEntryV1, UacRequestKindV1, UacRequestV1,
    UacSignatureStatusV1, UacTargetV1, UacTrustStateV1, VERSION_V1, decode_base64url,
    device_fingerprint, encode_base64url,
};
use p256::ecdsa::SigningKey;
use serde::Deserialize;

fn goldens_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/compat/goldens")
}

fn golden_path(name: &str) -> PathBuf {
    goldens_dir().join(name)
}

fn write_or_compare(name: &str, value: &serde_json::Value) {
    let pretty = serde_json::to_string_pretty(value).unwrap() + "\n";
    let path = golden_path(name);
    if std::env::var_os("OSHIOKI_WRITE_COMPAT_GOLDENS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, pretty).unwrap();
        return;
    }
    let stored = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "missing golden {}: {error}; regenerate with OSHIOKI_WRITE_COMPAT_GOLDENS=1",
            path.display()
        )
    });
    assert_eq!(stored, pretty, "{}", path.display());
}

fn cose_key(x: &[u8], y: &[u8]) -> Vec<u8> {
    let cose = ciborium::Value::Map(vec![
        (
            ciborium::Value::Integer(1.into()),
            ciborium::Value::Integer(2.into()),
        ),
        (
            ciborium::Value::Integer(3.into()),
            ciborium::Value::Integer((-7).into()),
        ),
        (
            ciborium::Value::Integer((-1).into()),
            ciborium::Value::Integer(1.into()),
        ),
        (
            ciborium::Value::Integer((-2).into()),
            ciborium::Value::Bytes(x.to_vec()),
        ),
        (
            ciborium::Value::Integer((-3).into()),
            ciborium::Value::Bytes(y.to_vec()),
        ),
    ]);
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&cose, &mut encoded).unwrap();
    encoded
}

fn request() -> RequestV1 {
    RequestV1 {
        version: VERSION_V1,
        request_id: "req-1".into(),
        nonce: encode_base64url(&[1; 16]),
        host: "host.example".into(),
        user: "eric".into(),
        uid: 1000,
        runas_uid: 0,
        execution: None,
        cwd: "/home/eric".into(),
        tty: None,
        command: "/usr/bin/apt".into(),
        argv: vec!["apt".into()],
        pid_chain: vec![],
        env: vec![],
        session: None,
        reason: None,
        origin: None,
        supports_filter_deny: false,
        issued_at: 1_000,
        expires_at: 1_090,
    }
}

#[derive(Deserialize)]
struct PreSessionRequest {
    version: u8,
    request_id: String,
    command: String,
}

#[derive(Deserialize)]
struct PreTypeDecision {
    action: String,
    request_id: String,
}

#[derive(Deserialize)]
struct PreAuthEnvelope {
    version: u8,
    request_id: String,
}

fn webauthn_device() -> DevicePublicRecordV1 {
    let signing = SigningKey::from_slice(&[2; 32]).unwrap();
    let point = signing.verifying_key().to_sec1_point(false);
    let cose = cose_key(point.x().unwrap(), point.y().unwrap());
    let credential_id = vec![1; 16];
    let box_public_key = vec![3; 32];
    let fingerprint = device_fingerprint(&credential_id, &cose, &box_public_key);
    DevicePublicRecordV1 {
        version: VERSION_V1,
        kind: DeviceKindV1::Webauthn,
        fingerprint,
        credential_id: encode_base64url(&credential_id),
        credential_public_key: encode_base64url(&cose),
        box_public_key: encode_base64url(&box_public_key),
        label: "phone".into(),
        api_token_hash: encode_base64url(&[4; 32]),
        sign_count: 0,
        active: true,
    }
}

#[test]
fn only_credentials_and_isolation_require_the_new_reader() {
    use oshioki_protocol::v1::EXECUTION_VERSION;
    for fields in [
        serde_json::json!({"caller_cwd": "/tmp"}),
        serde_json::json!({"cwd_optional": true}),
        serde_json::json!({"caller_cwd": "/tmp", "cwd_optional": true}),
    ] {
        let mut body = request();
        body.execution = Some(serde_json::from_value(fields).unwrap());
        assert!(body.validate().is_ok());
        body.version = EXECUTION_VERSION;
        assert!(body.validate().is_err());
    }
    for fields in [
        serde_json::json!({"runas_euid": 0}),
        serde_json::json!({"runas_gid": 0}),
        serde_json::json!({"runas_egid": 0}),
        serde_json::json!({"runas_groups": []}),
        serde_json::json!({"preserve_groups": true}),
        serde_json::json!({"chroot": "/tmp"}),
        serde_json::json!({"selinux_role": "staff_r"}),
        serde_json::json!({"selinux_type": "staff_t"}),
        serde_json::json!({"apparmor_profile": "restricted"}),
    ] {
        let mut body = request();
        body.execution = Some(serde_json::from_value(fields).unwrap());
        assert!(body.validate().is_err());
        body.version = EXECUTION_VERSION;
        body.validate().unwrap();
    }
}

#[test]
fn execution_requires_a_reader_that_displays_it() {
    use oshioki_protocol::v1::{EXECUTION_VERSION, ExecutionContext};
    let mut extended = request();
    extended.execution = Some(ExecutionContext {
        caller_cwd: Some("/tmp".into()),
        runas_euid: Some(501),
        runas_gid: Some(42),
        runas_egid: Some(43),
        runas_groups: Some(vec![42, 44]),
        chroot: Some("/jail".into()),
        selinux_role: Some("staff_r".into()),
        selinux_type: Some("staff_t".into()),
        apparmor_profile: Some("restricted".into()),
        ..ExecutionContext::default()
    });
    assert!(extended.validate().is_err());
    extended.version = EXECUTION_VERSION;
    let raw = extended.raw_json().unwrap();
    write_or_compare(
        "request-execution.json",
        &serde_json::from_slice(&raw).unwrap(),
    );
    let previous: PreSessionRequest = serde_json::from_slice(&raw).unwrap();
    assert_ne!(previous.version, VERSION_V1);
    let current: RequestV1 = serde_json::from_slice(&raw).unwrap();
    assert_eq!(current, extended);
    assert_eq!(current.raw_json().unwrap(), raw);
}

fn sudoedit_request() -> RequestV1 {
    use oshioki_protocol::v1::{EDIT_VERSION, EditContext, ExecutionContext};
    let mut edit_request = request();
    edit_request.version = EDIT_VERSION;
    edit_request.command = "/usr/bin/less".into();
    edit_request.argv = vec!["/usr/bin/less".into(), "--".into(), "/etc/sudoers".into()];
    edit_request.execution = Some(ExecutionContext {
        edit: Some(EditContext {
            files: vec!["/etc/sudoers".into()],
            editor_argv: vec!["/usr/bin/less".into()],
            follow_symlinks: false,
        }),
        ..ExecutionContext::default()
    });
    edit_request
}

#[test]
fn sudoedit_requires_v5_and_matches_golden() {
    use oshioki_protocol::v1::{EDIT_VERSION, EXECUTION_VERSION};
    let mut edit_request = sudoedit_request();
    // Version downgrade to v1 or v4 is rejected.
    edit_request.version = VERSION_V1;
    assert!(edit_request.validate().is_err());
    edit_request.version = EXECUTION_VERSION;
    assert!(edit_request.validate().is_err());

    // Version 5 without edit context is rejected.
    let mut plain_v5 = request();
    plain_v5.version = EDIT_VERSION;
    assert!(plain_v5.validate().is_err());

    // Valid v5 round-trips and matches golden.
    edit_request.version = EDIT_VERSION;
    let raw = edit_request.raw_json().unwrap();
    write_or_compare(
        "request-v5-sudoedit.json",
        &serde_json::from_slice(&raw).unwrap(),
    );
    let previous: PreSessionRequest = serde_json::from_slice(&raw).unwrap();
    assert_eq!(previous.version, EDIT_VERSION);
    let current: RequestV1 = serde_json::from_slice(&raw).unwrap();
    assert_eq!(current, edit_request);
    assert_eq!(current.raw_json().unwrap(), raw);

    // Combining v4 fields with edit still uses v5.
    let mut combined = edit_request;
    combined.execution.as_mut().unwrap().runas_gid = Some(33);
    combined
        .execution
        .as_mut()
        .unwrap()
        .edit
        .as_mut()
        .unwrap()
        .follow_symlinks = true;
    combined.validate().unwrap();
    combined.version = EXECUTION_VERSION;
    assert!(combined.validate().is_err());
}

#[test]
fn sudoedit_rejects_invalid_edit_invariants() {
    let edit_request = sudoedit_request();
    let mut bad_argv = edit_request.clone();
    bad_argv.argv = vec!["/usr/bin/less".into(), "/etc/sudoers".into()];
    assert!(bad_argv.validate().is_err());

    let mut bare_editor = edit_request.clone();
    bare_editor.command = "/usr/bin/vim".into();
    bare_editor.argv = vec![
        "vim".into(),
        "-u".into(),
        "NONE".into(),
        "--".into(),
        "/etc/sudoers".into(),
    ];
    bare_editor
        .execution
        .as_mut()
        .unwrap()
        .edit
        .as_mut()
        .unwrap()
        .editor_argv = vec!["vim".into(), "-u".into(), "NONE".into()];
    bare_editor.validate().unwrap();

    for bad in ["", "/usr/bin/\0vim", "/usr/bin/\rvim", "/usr/bin/\nvim"] {
        let mut bad_command = bare_editor.clone();
        bad_command.command = bad.into();
        assert!(bad_command.validate().is_err(), "{bad:?}");
    }

    let mut empty_files = edit_request.clone();
    empty_files
        .execution
        .as_mut()
        .unwrap()
        .edit
        .as_mut()
        .unwrap()
        .files
        .clear();
    empty_files.argv = vec!["/usr/bin/less".into(), "--".into()];
    assert!(empty_files.validate().is_err());

    let mut empty_editor = edit_request.clone();
    empty_editor
        .execution
        .as_mut()
        .unwrap()
        .edit
        .as_mut()
        .unwrap()
        .editor_argv
        .clear();
    empty_editor.argv = vec!["--".into(), "/etc/sudoers".into()];
    assert!(empty_editor.validate().is_err());

    for bad in ["", "/etc/\0sudoers", "/etc/\rsudoers", "/etc/\nsudoers"] {
        let mut bad_file = edit_request.clone();
        bad_file
            .execution
            .as_mut()
            .unwrap()
            .edit
            .as_mut()
            .unwrap()
            .files = vec![bad.into()];
        bad_file.argv = vec!["/usr/bin/less".into(), "--".into(), bad.into()];
        assert!(bad_file.validate().is_err(), "{bad:?}");

        let mut bad_arg = edit_request.clone();
        bad_arg
            .execution
            .as_mut()
            .unwrap()
            .edit
            .as_mut()
            .unwrap()
            .editor_argv = vec!["/usr/bin/less".into(), bad.into()];
        bad_arg.argv = vec![
            "/usr/bin/less".into(),
            bad.into(),
            "--".into(),
            "/etc/sudoers".into(),
        ];
        assert!(bad_arg.validate().is_err(), "{bad:?}");
    }
}

#[test]
fn request_and_control_goldens_round_trip() {
    let request = request();
    request.validate().unwrap();
    let request_json = serde_json::to_value(&request).unwrap();
    write_or_compare("request-v1.json", &request_json);
    let loaded: RequestV1 = serde_json::from_value(request_json).unwrap();
    loaded.validate().unwrap();
    assert_eq!(loaded, request);

    let mut with_session = request.clone();
    with_session.session = Some("claude".into());
    let old: PreSessionRequest =
        serde_json::from_value(serde_json::to_value(&with_session).unwrap()).unwrap();
    assert_eq!(old.version, VERSION_V1);
    assert_eq!(old.request_id, "req-1");
    assert_eq!(old.command, "/usr/bin/apt");

    let alive = AliveV1::for_request("req-1");
    alive.validate("req-1").unwrap();
    write_or_compare("alive-v1.json", &serde_json::to_value(&alive).unwrap());

    let record = RequesterRecordV1 {
        version: VERSION_V1,
        host: "host.example".into(),
        requester_key: encode_base64url(&[7; 32]),
    };
    record.validate().unwrap();
    write_or_compare(
        "direct-v1.json",
        &serde_json::json!({
            "requester_record": record,
            "check": DirectControlV1::check(),
            "ready": DirectControlV1::ready("host.example"),
            "refused": DirectControlV1::refused("busy"),
            "commit": DirectControlV1::commit("req-1"),
        }),
    );

    let delivery = DeliveryV1::for_request("req-1");
    delivery.validate("req-1").unwrap();
    write_or_compare(
        "delivery-v1.json",
        &serde_json::to_value(&delivery).unwrap(),
    );

    let deny = DecisionV1::Deny(DenyV1 {
        version: VERSION_V1,
        request_id: "req-1".into(),
        device_fingerprint: webauthn_device().fingerprint,
        signature: None,
    });
    write_or_compare("decision-v1.json", &serde_json::to_value(&deny).unwrap());
    let old_decision: PreTypeDecision =
        serde_json::from_value(serde_json::to_value(&deny).unwrap()).unwrap();
    assert_eq!(old_decision.action, "deny");
    assert_eq!(old_decision.request_id, "req-1");
    let _ = decode_base64url(&request.nonce).unwrap();
}

#[test]
fn device_and_auth_goldens_round_trip() {
    let device = webauthn_device();
    device.validate().unwrap();
    let mut without_kind = serde_json::to_value(&device).unwrap();
    without_kind.as_object_mut().unwrap().remove("kind");
    let second = {
        let signing = SigningKey::from_slice(&[5; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let cose = cose_key(point.x().unwrap(), point.y().unwrap());
        let credential_id = vec![6; 16];
        let box_public_key = vec![7; 32];
        let fingerprint = device_fingerprint(&credential_id, &cose, &box_public_key);
        DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::Webauthn,
            fingerprint,
            credential_id: encode_base64url(&credential_id),
            credential_public_key: encode_base64url(&cose),
            box_public_key: encode_base64url(&box_public_key),
            label: "laptop".into(),
            api_token_hash: encode_base64url(&[8; 32]),
            sign_count: 0,
            active: true,
        }
    };
    second.validate().unwrap();
    let registry = serde_json::json!({
        "version": VERSION_V1,
        "devices": [without_kind, serde_json::to_value(&second).unwrap()],
    });
    write_or_compare("devices-v1.json", &registry);
    let loaded_registry: DeviceRegistryV1 = serde_json::from_value(registry).unwrap();
    loaded_registry.validate().unwrap();
    assert_eq!(loaded_registry.devices[0].kind, DeviceKindV1::Webauthn);

    let auth_request = AuthRequestV1 {
        message_type: AUTH_REQUEST_TYPE.into(),
        version: AUTH_WIRE_VERSION,
        request_id: "auth-1".into(),
        nonce: encode_base64url(&[7; 16]),
        issued_at: 1_000,
        expires_at: 1_090,
        trusted: TrustedAuthContextV1 {
            host: "host.example".into(),
            service: "sudo".into(),
            pam_user: "eric".into(),
            pam_uid: 1000,
            invoking_uid: 1000,
            invoking_user: Some("eric".into()),
            tty: Some("/dev/pts/0".into()),
        },
        submitted: SubmittedAuthContextV1 {
            session: None,
            agent_label: None,
            reason: None,
            origin: None,
            invocation: AuthInvocationV1::Available {
                command: "/usr/bin/true".into(),
                argv: vec!["true".into()],
                cwd: "/home/eric".into(),
            },
        },
    };
    auth_request.validate().unwrap();
    let envelope = AuthEnvelopeV1 {
        message_type: AUTH_ENVELOPE_TYPE.into(),
        version: AUTH_WIRE_VERSION,
        request_id: "auth-1".into(),
        host: "host.example".into(),
        issued_at: 1_000,
        expires_at: 1_090,
        sealed: vec![SealedDeviceBodyV1 {
            device_fingerprint: device.fingerprint,
            ephemeral_pub: encode_base64url(&[8; 32]),
            nonce: encode_base64url(&[9; 12]),
            ciphertext: encode_base64url(&[10; 32]),
        }],
    };
    envelope.validate().unwrap();
    write_or_compare(
        "auth-envelope-v2.json",
        &serde_json::to_value(&envelope).unwrap(),
    );
    write_or_compare(
        "auth-request-v2.json",
        &serde_json::to_value(&auth_request).unwrap(),
    );
    let old_envelope: PreAuthEnvelope =
        serde_json::from_value(serde_json::to_value(&envelope).unwrap()).unwrap();
    assert_eq!(old_envelope.version, AUTH_WIRE_VERSION);
    assert_eq!(old_envelope.request_id, "auth-1");
}

fn read_golden(name: &str) -> String {
    let path = golden_path(name);
    fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{}: {error}; regenerate with OSHIOKI_WRITE_COMPAT_GOLDENS=1",
            path.display()
        )
    })
}

#[test]
fn stored_goldens_decode_as_current_types() {
    if std::env::var_os("OSHIOKI_WRITE_COMPAT_GOLDENS").is_some() {
        return;
    }
    serde_json::from_str::<RequestV1>(&read_golden("request-v1.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<RequestV1>(&read_golden("request-execution.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<RequestV1>(&read_golden("request-v5-sudoedit.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<AliveV1>(&read_golden("alive-v1.json"))
        .unwrap()
        .validate("req-1")
        .unwrap();
    let direct: serde_json::Value = serde_json::from_str(&read_golden("direct-v1.json")).unwrap();
    serde_json::from_value::<RequesterRecordV1>(direct["requester_record"].clone())
        .unwrap()
        .validate()
        .unwrap();
    for kind in ["check", "ready", "refused", "commit"] {
        assert!(DirectControlV1::parse(direct[kind].to_string().as_bytes()).is_some());
    }
    serde_json::from_str::<DeliveryV1>(&read_golden("delivery-v1.json"))
        .unwrap()
        .validate("req-1")
        .unwrap();
    let _ = serde_json::from_str::<DecisionV1>(&read_golden("decision-v1.json")).unwrap();
    serde_json::from_str::<DeviceRegistryV1>(&read_golden("devices-v1.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<AuthEnvelopeV1>(&read_golden("auth-envelope-v2.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<AuthRequestV1>(&read_golden("auth-request-v2.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<UacEnvelopeV1>(&read_golden("uac-envelope-v6.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<UacRequestV1>(&read_golden("uac-request-v6.json"))
        .unwrap()
        .validate()
        .unwrap();
    serde_json::from_str::<UacDecisionV1>(&read_golden("uac-decision-v6.json"))
        .unwrap()
        .validate_shape()
        .unwrap();
}

#[test]
fn uac_goldens_round_trip() {
    let device = webauthn_device();
    let uac_request = UacRequestV1 {
        version: UAC_WIRE_VERSION,
        request_type: UAC_REQUEST_TYPE.into(),
        request_id: "uac-1".into(),
        nonce: encode_base64url(&[7; 16]),
        trusted: TrustedUacContextV1 {
            host: "win-host.example".into(),
            session_id: 1,
            requesting_user: Some(r"WORKGROUP\alice".into()),
            requesting_sid: Some("S-1-5-21-0-0-0-1001".into()),
            target_admin_account: r"BUILTIN\Administrator".into(),
            secure_desktop: true,
        },
        observed: ObservedUacTargetV1::Available(UacTargetV1 {
            request_kind: UacRequestKindV1::Exe {
                application_name: r"C:\Program Files\Example\installer.exe".into(),
                command_line: Some(r#""C:\Program Files\Example\installer.exe" /quiet"#.into()),
                dll_param: None,
            },
            trust_state: UacTrustStateV1::Trusted,
            binary: Some(UacBinaryInfoV1 {
                path: r"C:\Program Files\Example\installer.exe".into(),
                sha256: Some("0123456789abcdef".repeat(4)),
                signature: UacSignatureStatusV1::Verified {
                    publisher: "Example Corp".into(),
                    issuer: Some("Example Code Signing CA".into()),
                    thumbprint: Some("ABCDEF0123456789ABCDEF0123456789ABCDEF01".into()),
                },
                product_name: Some("Example Installer".into()),
                file_description: Some("Installs Example".into()),
                company_name: Some("Example Corp".into()),
                file_version: Some("1.2.3.4".into()),
                zone_id: Some(3),
                host_url: Some("https://downloads.example/installer.exe".into()),
                referrer_url: Some("https://downloads.example/".into()),
            }),
            msi_package: None,
            caller_pid: Some(4200),
            caller_chain: vec![UacProcessEntryV1 {
                pid: 4200,
                image: r"C:\Windows\explorer.exe".into(),
            }],
            is_shell_or_interpreter: false,
        }),
        issued_at: 1_000,
        expires_at: 1_090,
    };
    uac_request.validate().unwrap();
    write_or_compare(
        "uac-request-v6.json",
        &serde_json::to_value(&uac_request).unwrap(),
    );

    let envelope = UacEnvelopeV1 {
        version: UAC_WIRE_VERSION,
        envelope_type: UAC_ENVELOPE_TYPE.into(),
        request_id: "uac-1".into(),
        host: "win-host.example".into(),
        user: r"WORKGROUP\alice".into(),
        issued_at: 1_000,
        expires_at: 1_090,
        sealed: vec![SealedDeviceBodyV1 {
            device_fingerprint: device.fingerprint.clone(),
            ephemeral_pub: encode_base64url(&[8; 32]),
            nonce: encode_base64url(&[9; 12]),
            ciphertext: encode_base64url(&[10; 32]),
        }],
    };
    envelope.validate().unwrap();
    write_or_compare(
        "uac-envelope-v6.json",
        &serde_json::to_value(&envelope).unwrap(),
    );
    let old_envelope: PreAuthEnvelope =
        serde_json::from_value(serde_json::to_value(&envelope).unwrap()).unwrap();
    assert_eq!(old_envelope.version, UAC_WIRE_VERSION);
    assert_eq!(old_envelope.request_id, "uac-1");

    let decision = UacDecisionV1::Deny(UacDenyV1 {
        version: UAC_WIRE_VERSION,
        request_id: "uac-1".into(),
        device_fingerprint: device.fingerprint,
        mac: encode_base64url(&[11; 32]),
    });
    decision.validate_shape().unwrap();
    write_or_compare(
        "uac-decision-v6.json",
        &serde_json::to_value(&decision).unwrap(),
    );
}

#[test]
fn private_owner_fields_preserve_legacy_readers() {
    use oshioki_protocol::{ActivationV1, EnrollmentIntentV1, OwnerSecret, RevocationV1};
    #[derive(Deserialize, serde::Serialize)]
    struct OldIntent {
        version: u8,
        enrollment_id: String,
        secret_hash: String,
        expires_at: i64,
        reply_subject: String,
    }
    #[derive(Deserialize, serde::Serialize)]
    struct OldActivation {
        version: u8,
        enrollment_id: String,
        device: DevicePublicRecordV1,
    }
    let intent = EnrollmentIntentV1 {
        version: 1,
        enrollment_id: "pair".into(),
        secret_hash: encode_base64url(&[1; 32]),
        expires_at: 300,
        reply_subject: "oshioki.enrollment.submission.pair".into(),
        owner_secret: Some(OwnerSecret([2; 32])),
        activation_secret_hash: None,
    };
    let wire = serde_json::to_value(&intent).unwrap();
    assert!(wire.get("activation_secret_hash").is_none());
    let revoke = RevocationV1 {
        owner_secret: OwnerSecret([2; 32]),
    };
    write_or_compare(
        "owner-v1.json",
        &serde_json::json!({"intent": wire, "revoke": revoke}),
    );
    let received: EnrollmentIntentV1 = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(received, intent);
    let old: OldIntent = serde_json::from_value(wire).unwrap();
    let legacy: EnrollmentIntentV1 =
        serde_json::from_value(serde_json::to_value(old).unwrap()).unwrap();
    legacy.validate().unwrap();
    assert_eq!(
        legacy,
        EnrollmentIntentV1 {
            owner_secret: None,
            ..intent.clone()
        }
    );
    // Updated intent with per-enrollment activation_secret_hash still decodes
    // on older readers, and rejects malformed or uppercase hashes.
    let activation_secret = OwnerSecret([42; 32]);
    let mut enforced = intent;
    enforced.activation_secret_hash = Some(activation_secret.sha256_hex());
    enforced.validate().unwrap();
    let enforced_wire = serde_json::to_value(&enforced).unwrap();
    assert_eq!(
        enforced_wire.get("activation_secret_hash"),
        Some(&serde_json::Value::String(activation_secret.sha256_hex()))
    );
    let _: OldIntent = serde_json::from_value(enforced_wire.clone()).unwrap();
    assert_eq!(
        serde_json::from_value::<EnrollmentIntentV1>(enforced_wire).unwrap(),
        enforced
    );
    for bad in [
        "short".to_owned(),
        activation_secret.sha256_hex().to_uppercase(),
        "z".repeat(64),
    ] {
        let mut invalid = enforced.clone();
        invalid.activation_secret_hash = Some(bad);
        assert!(invalid.validate().is_err());
    }

    // ActivationV1.activation_secret is additive, omitted when None, and redacted in Debug.
    let legacy_activation = ActivationV1 {
        version: VERSION_V1,
        enrollment_id: "pair".into(),
        device: webauthn_device(),
        activation_secret: None,
    };
    let legacy_act_wire = serde_json::to_value(&legacy_activation).unwrap();
    assert!(legacy_act_wire.get("activation_secret").is_none());

    let bound_activation = ActivationV1 {
        activation_secret: Some(activation_secret),
        ..legacy_activation.clone()
    };
    let bound_act_wire = serde_json::to_value(&bound_activation).unwrap();
    let old_act: OldActivation = serde_json::from_value(bound_act_wire.clone()).unwrap();
    assert_eq!(old_act.enrollment_id, "pair");
    assert_eq!(
        serde_json::from_value::<ActivationV1>(bound_act_wire).unwrap(),
        bound_activation
    );
    let debug = format!("{bound_activation:?}");
    assert!(debug.contains("[redacted]"), "{debug}");
    assert!(!debug.contains("42, 42"), "{debug}");

    // v0.6.0 reads only the revoke subject, ignoring the entire payload.
    let wire = serde_json::to_vec(&revoke).unwrap();
    assert_eq!(
        serde_json::from_slice::<RevocationV1>(&wire)
            .unwrap()
            .owner_secret,
        revoke.owner_secret
    );
}

#[test]
fn agent_context_and_filter_deny_preserve_legacy_readers() {
    use oshioki_protocol::{
        OriginRefV1, build_filter_deny_v1, seal_v1_with_filter_key, unseal_v1_with_filter_key,
        verify_filter_deny_v1,
    };

    // Default RequestV1 omits all three additive fields so request-v1.json is unchanged.
    let baseline = serde_json::to_value(request()).unwrap();
    let baseline_obj = baseline.as_object().unwrap();
    assert!(!baseline_obj.contains_key("reason"));
    assert!(!baseline_obj.contains_key("origin"));
    assert!(!baseline_obj.contains_key("supports_filter_deny"));

    // Extended RequestV1 still decodes cleanly on a previous-release reader.
    let mut with_context = request();
    with_context.reason = Some("Restart caddy after TLS renewal".into());
    with_context.origin = Some(OriginRefV1 {
        kind: "rex".into(),
        target: "block:01a2ba93-8f93-77e0-8247-54575521644e".into(),
    });
    with_context.supports_filter_deny = true;
    with_context.validate().unwrap();
    let wire = serde_json::to_value(&with_context).unwrap();
    let old_reader: PreSessionRequest = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(old_reader.version, VERSION_V1);
    assert_eq!(old_reader.request_id, "req-1");
    let round_trip: RequestV1 = serde_json::from_value(wire).unwrap();
    assert_eq!(round_trip, with_context);

    // DecisionV1::FilterDeny is authenticated with the per-request ECDH key.
    let raw = with_context.raw_json().unwrap();
    let box_secret = x25519_dalek::StaticSecret::from([9; 32]);
    let box_public = x25519_dalek::PublicKey::from(&box_secret);
    let mut device = webauthn_device();
    device.box_public_key = encode_base64url(box_public.as_bytes());
    device.fingerprint = device_fingerprint(
        &decode_base64url(&device.credential_id).unwrap(),
        &decode_base64url(&device.credential_public_key).unwrap(),
        box_public.as_bytes(),
    );
    let (sealed, sender_key) = seal_v1_with_filter_key(&raw, &device).unwrap();
    let (opened, receiver_key) = unseal_v1_with_filter_key(&sealed, &box_secret).unwrap();
    assert_eq!(opened, raw);
    let deny = build_filter_deny_v1(
        &receiver_key,
        &opened,
        &with_context.request_id,
        &device.fingerprint,
        "jev",
        "Specify the exact cache path.",
    )
    .unwrap();
    let wire_decision = serde_json::to_vec(&DecisionV1::FilterDeny(deny)).unwrap();
    let DecisionV1::FilterDeny(decoded) = serde_json::from_slice(&wire_decision).unwrap() else {
        panic!("expected filter_deny variant");
    };
    verify_filter_deny_v1(
        &decoded,
        &raw,
        &with_context.request_id,
        &device,
        &sender_key,
    )
    .unwrap();
}
