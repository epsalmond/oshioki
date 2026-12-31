use std::os::unix::fs::PermissionsExt as _;

use super::*;

fn record(host: &str, key: u8) -> RequesterRecordV1 {
    RequesterRecordV1 {
        version: VERSION_V1,
        host: host.into(),
        requester_key: encode_base64url(&[key; 32]),
    }
}

fn found(interface: &str, index: u32, ip: &str) -> InterfaceAddress {
    InterfaceAddress {
        interface: interface.into(),
        index: NonZeroU32::new(index).unwrap(),
        ip: ip.parse().unwrap(),
    }
}

#[test]
fn only_the_tailscale_interface_is_chosen() {
    let settings = Settings::default();
    // A provider's network can hand out the same IPv4 range.
    let provider = found("en0", 4, "100.64.3.3");
    assert!(choose(&[], &settings).is_err());
    assert!(choose(std::slice::from_ref(&provider), &settings).is_err());

    let v4 = found("utun4", 9, "100.64.0.9");
    let v6 = found("utun4", 9, "fd7a:115c:a1e0::9");
    let all = [provider, v4, v6];
    let places = choose(&all, &settings).unwrap();
    let shown: Vec<_> = places
        .iter()
        .map(|place| (place.interface.as_str(), place.address.to_string()))
        .collect();
    assert_eq!(
        shown,
        [
            ("utun4", "100.64.0.9:18445".to_owned()),
            ("utun4", "[fd7a:115c:a1e0::9]:18445".to_owned()),
        ]
    );

    let second = found("utun7", 12, "fd7a:115c:a1e0::10");
    let two = [all.as_slice(), &[second]].concat();
    assert!(choose(&two, &settings).is_err());
    let one = Settings {
        address: Some("100.64.0.9".parse().unwrap()),
        ..Settings::default()
    };
    assert_eq!(choose(&two, &one).unwrap().len(), 1);
    assert!(choose(&two[2..], &one).is_err());
}

/// The same address on a new interface is another place, so the listener
/// moves with it after a Tailscale restart.
#[test]
fn a_recreated_interface_is_another_place() {
    let settings = Settings::default();
    let before = choose(&[found("utun4", 9, "fd7a:115c:a1e0::9")], &settings).unwrap();
    let after = choose(&[found("utun4", 15, "fd7a:115c:a1e0::9")], &settings).unwrap();
    assert_ne!(before, after);
}

#[test]
fn a_key_speaks_for_one_host() {
    let mut settings = Settings::default();
    assert!(settings.allow(record("build-1", 1)).unwrap().is_empty());
    assert!(settings.allow(record("build-2", 2)).unwrap().is_empty());
    assert_eq!(settings.host_for(&[1; 32]), Some("build-1"));
    assert_eq!(settings.host_for(&[3; 32]), None);
    // A host set up again replaces its key, and a renamed host its name.
    assert_eq!(settings.allow(record("build-1", 3)).unwrap().len(), 1);
    assert_eq!(settings.host_for(&[1; 32]), None);
    assert_eq!(settings.allow(record("build-3", 2)).unwrap().len(), 1);
    assert_eq!(settings.host_for(&[2; 32]), Some("build-3"));
    assert_eq!(settings.hosts.len(), 2);
    assert!(settings.allow(record("two words", 4)).is_err());
}

#[test]
fn settings_are_off_by_default_and_only_the_owner_may_write_them() {
    let directory = crate::tests::socket_test_dir("direct-settings");
    assert_eq!(Settings::load(&directory).unwrap(), Settings::default());
    assert!(!Settings::default().enabled);

    let file = directory.join("record");
    fs::write(&file, serde_json::to_string(&record("build-1", 1)).unwrap()).unwrap();
    let allow = || DirectCommand::Allow {
        record: file.to_str().unwrap().into(),
    };
    run(&directory, allow()).unwrap();
    let on = |address: Option<&str>| DirectCommand::On {
        port: None,
        address: address.map(|address| address.parse().unwrap()),
    };
    run(&directory, on(None)).unwrap();
    assert!(run(&directory, on(Some("0.0.0.0"))).is_err());
    assert!(run(&directory, on(Some("192.0.2.1"))).is_err());
    let settings = Settings::load(&directory).unwrap();
    assert!(settings.enabled);
    assert_eq!(settings.host_for(&[1; 32]), Some("build-1"));

    let path = directory.join(FILE);
    let mode = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    mode(0o666);
    assert!(Settings::load(&directory).is_err());
    mode(0o600);
    let real = directory.join("real.json");
    fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert!(Settings::load(&directory).is_err());
    fs::remove_file(&path).unwrap();
    fs::rename(&real, &path).unwrap();

    run(&directory, DirectCommand::Off).unwrap();
    let remove = || DirectCommand::Remove {
        host: "build-1".into(),
    };
    run(&directory, remove()).unwrap();
    assert!(run(&directory, remove()).is_err());
    assert_eq!(Settings::load(&directory).unwrap(), Settings::default());
    fs::remove_dir_all(&directory).unwrap();
}
