use super::*;
use tokio::io::duplex;

const LIMIT: usize = MAX_ENVELOPE_BYTES;

type Change = fn(&mut Vec<u8>);
/// Two bytes of length, one flag, five bytes of text and the tag.
const FIRST: usize = 2 + 1 + 5 + TAG;

async fn pair(
    host: &Secret,
    mac: &Secret,
) -> (
    Channel<tokio::io::DuplexStream>,
    Channel<tokio::io::DuplexStream>,
) {
    let (near, far) = duplex(256 * 1024);
    let agent_key = mac.public_key();
    let (host, mac) = tokio::join!(connect(near, host, &agent_key), async {
        accept(far, mac).await?.admit().await
    });
    (host.unwrap(), mac.unwrap())
}

#[tokio::test]
async fn both_ends_know_each_other_and_exchange_whole_messages() {
    let (host_key, mac_key) = (Secret::generate(), Secret::generate());
    let (near, far) = duplex(1024);
    let agent_key = mac_key.public_key();
    let server = async {
        let offer = accept(far, &mac_key).await.unwrap();
        assert_eq!(offer.requester(), &host_key.public_key());
        offer.admit().await.unwrap()
    };
    let (host, mut mac) = tokio::join!(connect(near, &host_key, &agent_key), server);
    let mut host = host.unwrap();
    for size in [0, 1, MAX_CHUNK - 1, MAX_CHUNK, MAX_CHUNK + 1, LIMIT] {
        let message = vec![0x5a; size];
        let (sent, received) = tokio::join!(host.send(&message), mac.receive(LIMIT));
        sent.unwrap();
        assert_eq!(received.unwrap().unwrap(), message, "{size}");
    }
    mac.send(b"answer").await.unwrap();
    assert_eq!(host.receive(LIMIT).await.unwrap().unwrap(), b"answer");
    drop(mac);
    assert!(host.receive(LIMIT).await.unwrap().is_none());
}

#[tokio::test]
async fn a_program_on_the_port_without_the_paired_key_learns_nothing() {
    let (host_key, paired) = (Secret::generate(), Secret::generate());
    let agent_key = paired.public_key();
    let (near, mut far) = duplex(64 * 1024);
    let squatter = Secret::generate();
    let program = async {
        // Everything the host ever sends before it knows its peer.
        let mut seen = vec![0; 2 + 1 + FIRST_MESSAGE];
        far.read_exact(&mut seen).await.unwrap();
        for secret in [host_key.public_key(), agent_key] {
            assert!(!seen.windows(8).any(|part| part == &secret[..8]));
        }
        // It cannot read the message with a key of its own, and a reply it
        // makes up is refused.
        let mut copy = std::io::Cursor::new(seen);
        assert!(accept(&mut copy, &squatter).await.is_err());
        write_record(&mut far, &[7; SECOND_MESSAGE]).await.unwrap();
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "the host sent more to an unknown program");
    };
    let host = async {
        let error = connect(near, &host_key, &agent_key).await.unwrap_err();
        assert!(error.to_string().contains("another program"), "{error}");
    };
    tokio::join!(program, host);
}

#[tokio::test]
async fn a_refused_requester_gets_no_reply() {
    let (host_key, mac_key) = (Secret::generate(), Secret::generate());
    let agent_key = mac_key.public_key();
    let (near, far) = duplex(1024);
    let (host, ()) = tokio::join!(connect(near, &host_key, &agent_key), async {
        drop(accept(far, &mac_key).await.unwrap());
    });
    let error = host.unwrap_err().to_string();
    assert!(error.contains("does not allow this host's key"), "{error}");
}

#[tokio::test]
async fn altered_replayed_and_cut_messages_end_the_channel() {
    // Each case records what the host sent, then plays back a changed copy.
    async fn play(change: impl Fn(&mut Vec<u8>)) -> Result<Vec<Vec<u8>>> {
        let (host_key, mac_key) = (Secret::generate(), Secret::generate());
        let agent_key = mac_key.public_key();
        let (near, mut middle) = duplex(64 * 1024);
        let (mut far, agent) = duplex(64 * 1024);
        let host = async {
            let mut channel = connect(near, &host_key, &agent_key).await.unwrap();
            channel.send(b"first").await.unwrap();
            channel.send(b"second").await.unwrap();
        };
        let network = async {
            let mut handshake = [0; 2 + 1 + FIRST_MESSAGE];
            middle.read_exact(&mut handshake).await.unwrap();
            far.write_all(&handshake).await.unwrap();
            let mut reply = [0; 2 + SECOND_MESSAGE];
            far.read_exact(&mut reply).await.unwrap();
            middle.write_all(&reply).await.unwrap();
            let mut rest = Vec::new();
            middle.read_to_end(&mut rest).await.unwrap();
            change(&mut rest);
            far.write_all(&rest).await.unwrap();
            drop(far);
        };
        let mac = async {
            let mut channel = accept(agent, &mac_key).await?.admit().await?;
            let mut seen = Vec::new();
            while let Some(message) = channel.receive(LIMIT).await? {
                seen.push(message);
            }
            Ok(seen)
        };
        let ((), (), result) = tokio::join!(host, network, mac);
        result
    }
    assert_eq!(play(|_| {}).await.unwrap(), [&b"first"[..], b"second"]);
    let changes: [Change; 5] = [
        |bytes| bytes[4] ^= 1,
        |bytes| *bytes.last_mut().unwrap() ^= 1,
        |bytes| drop(bytes.drain(..FIRST)),
        |bytes| {
            let copy = bytes[..FIRST].to_vec();
            bytes.splice(FIRST..FIRST, copy);
        },
        |bytes| bytes.truncate(bytes.len() - 1),
    ];
    for (index, change) in changes.into_iter().enumerate() {
        assert!(play(change).await.is_err(), "case {index}");
    }
}

#[tokio::test]
async fn a_reader_sets_its_own_limit() {
    let (mut host, mut mac) = pair(&Secret::generate(), &Secret::generate()).await;
    mac.send(&vec![0; MAX_REPLY_BYTES + 1]).await.unwrap();
    assert!(host.receive(MAX_REPLY_BYTES).await.is_err());
    assert!(host.send(&vec![0; LIMIT + 1]).await.is_err());
}

#[tokio::test]
async fn noise_on_the_port_is_refused_without_a_reply() {
    let mac_key = Secret::generate();
    for noise in [
        &b""[..],
        b"\0",
        b"GET / HTTP/1.1\r\n\r\n",
        &[0; 2 + 1 + FIRST_MESSAGE],
        &[0xff; 4096],
    ] {
        let (mut near, far) = duplex(8192);
        near.write_all(noise).await.unwrap();
        near.shutdown().await.unwrap();
        assert!(accept(far, &mac_key).await.is_err());
        let mut reply = Vec::new();
        near.read_to_end(&mut reply).await.unwrap();
        assert!(reply.is_empty());
    }
}

#[test]
fn only_tailscale_addresses_count_as_the_tailnet() {
    for inside in [
        "100.64.0.1",
        "100.127.255.254",
        "fd7a:115c:a1e0::9",
        "::ffff:100.64.0.1",
    ] {
        assert!(is_tailnet(inside.parse().unwrap()), "{inside}");
    }
    for outside in [
        "100.63.255.255",
        "100.128.0.1",
        "127.0.0.1",
        "192.0.2.1",
        "0.0.0.0",
        "::1",
        "::",
        "fd7a:115c:a1e1::9",
        "::ffff:192.0.2.1",
    ] {
        assert!(!is_tailnet(outside.parse().unwrap()), "{outside}");
    }
}

#[test]
fn addresses_are_an_ip_or_a_name_with_an_optional_port() {
    for (given, shown) in [
        ("100.64.0.9", "100.64.0.9:18445"),
        ("100.64.0.9:2000", "100.64.0.9:2000"),
        ("fd7a:115c:a1e0::9", "[fd7a:115c:a1e0::9]:18445"),
        ("[fd7a:115c:a1e0::9]:2000", "[fd7a:115c:a1e0::9]:2000"),
        ("mac.example.ts.net", "mac.example.ts.net:18445"),
        ("mac.example.ts.net.", "mac.example.ts.net:18445"),
        ("mac:2000", "mac:2000"),
    ] {
        let address: Address = given.parse().unwrap();
        assert_eq!(address.to_string(), shown);
        assert_eq!(shown.parse::<Address>().unwrap(), address);
    }
    for bad in [
        "",
        ":18445",
        "mac:",
        "mac:0",
        "mac:70000",
        "100.64.0.9:0",
        "100.64.0.999",
        "100.64.0",
        "https://mac.example.ts.net",
        "user@mac",
        "mac name",
        "-mac",
        "mac..example",
    ] {
        assert!(bad.parse::<Address>().is_err(), "{bad:?}");
    }
}

#[tokio::test]
async fn dialing_explains_itself_and_stays_on_permitted_addresses() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let local: Address = format!("127.0.0.1:{port}").parse().unwrap();
    local.dial(|ip| ip.is_loopback()).await.unwrap();
    let error = local.dial(is_tailnet).await.unwrap_err().to_string();
    assert!(error.contains("not a Tailscale address"), "{error}");
    drop(listener);
    let error = local.dial(|ip| ip.is_loopback()).await.unwrap_err();
    assert!(error.to_string().contains("refused"), "{error}");
    let name: Address = format!("localhost:{port}").parse().unwrap();
    let error = name.dial(|ip| ip.is_loopback()).await.unwrap_err();
    assert!(error.to_string().contains("refused"), "{error}");
}

#[test]
fn secrets_stay_out_of_debug_output() {
    let secret = Secret::from_bytes([7; 32]);
    assert_eq!(format!("{secret:?}"), "Secret(..)");
}
