//! A direct peer address is trustworthy only on a socket restricted to the
//! kernel Tailscale interface. Never accept addresses or identities in headers.
mod limits;

use super::{Dispatch, Endpoint, Peer, Scope};
use anyhow::{Context as _, Result, ensure};
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use reqwest::{Client, Url};
use serde::Deserialize;
use socket2::SockRef;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket},
    sync::watch,
    time::{Instant, interval, sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
    },
};

const CAPABILITY: &str = "github.com/epsalmond/oshioki";
const LOCAL_API: &str = "http://local-tailscaled.sock/localapi/v0";
const MAX_LOCAL_RESPONSE: usize = 1024 * 1024;
const INTERFACE: &[u8] = b"tailscale0";

#[derive(Deserialize)]
struct Status {
    #[serde(rename = "BackendState")]
    state: String,
    #[serde(rename = "Self")]
    local: LocalNode,
}

#[derive(Deserialize)]
struct LocalNode {
    #[serde(rename = "DNSName")]
    dns: String,
    #[serde(rename = "TailscaleIPs")]
    ips: Vec<IpAddr>,
}

#[derive(Deserialize)]
struct Identity {
    #[serde(rename = "Node")]
    node: Node,
    #[serde(rename = "CapMap")]
    grants: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Node {
    #[serde(rename = "StableID")]
    id: String,
    #[serde(rename = "Addresses")]
    addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    #[serde(default)]
    sudo: bool,
    #[serde(default)]
    tools: bool,
}

impl Identity {
    fn authorize(self, peer: IpAddr, scope: Scope) -> Result<String> {
        let address = format!("{peer}/{}", if peer.is_ipv4() { 32 } else { 128 });
        ensure!(
            !self.node.id.is_empty() && self.node.addresses.contains(&address),
            "WhoIs did not identify the connected node"
        );
        let values = self
            .grants
            .get(CAPABILITY)
            .context("missing Oshioki app grant")?;
        let grants: Vec<Grant> = serde_json::from_value(values.clone())?;
        ensure!(
            grants.iter().any(|grant| match scope {
                Scope::Sudo => grant.sudo,
                Scope::Tools => grant.tools,
            }),
            "node does not have this Oshioki grant"
        );
        Ok(self.node.id)
    }
}

#[derive(Clone)]
pub(super) struct LocalApi(Client);

impl LocalApi {
    pub(super) fn new(path: &Path) -> Result<Self> {
        Ok(Self(
            Client::builder()
                .tls_built_in_root_certs(false)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .unix_socket(path.to_owned())
                .build()?,
        ))
    }

    async fn get(&self, path: &str, query: &[(&str, &str)], duration: Duration) -> Result<Vec<u8>> {
        let mut response = self
            .0
            .get(format!("{LOCAL_API}/{path}"))
            .query(query)
            .timeout(duration)
            .send()
            .await
            .context("contact local tailscaled")?;
        ensure!(
            response.status().is_success(),
            "tailscaled rejected the local API request"
        );
        let mut buffer = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= MAX_LOCAL_RESPONSE - buffer.len(),
                "oversized local API response"
            );
            buffer.extend_from_slice(&chunk);
        }
        Ok(buffer)
    }

    pub(super) async fn identify(&self, peer: SocketAddr, scope: Scope) -> Result<String> {
        let response = self
            .get(
                "whois",
                &[("addr", &peer.to_string())],
                Duration::from_secs(2),
            )
            .await?;
        let identity: Identity = serde_json::from_slice(&response)?;
        identity.authorize(peer.ip(), scope)
    }

    async fn status(&self) -> Result<Status> {
        let bytes = self
            .get("status", &[("peers", "false")], Duration::from_secs(3))
            .await?;
        let status: Status = serde_json::from_slice(&bytes)?;
        ensure!(status.state == "Running", "tailscaled is still starting");
        Ok(status)
    }

    // The daemon socket, the node's IPs and the kernel interface can become
    // ready at different times. Never fall back to a wildcard or another IP.
    async fn bind(&self, origin: &str, address: SocketAddr) -> Result<(TcpListener, String)> {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut first = true;
        loop {
            let error = match self.status().await {
                Ok(status) => {
                    // A running but different node is a configuration error.
                    let host = status.check(origin, address)?;
                    match bind_interface(address) {
                        Ok(socket) => return Ok((socket, host)),
                        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                            return Err(error).context("Tailscale HTTPS address in use");
                        }
                        Err(error) => error.into(),
                    }
                }
                Err(error) => error,
            };
            if Instant::now() >= deadline {
                return Err(error).context("waiting for tailscaled and its kernel interface");
            }
            if first {
                tracing::info!("waiting for tailscaled and its kernel interface");
                first = false;
            }
            sleep(Duration::from_secs(1)).await;
        }
    }

    async fn certificate(&self, host: &str) -> Result<TlsAcceptor> {
        let pem = self
            .get(
                &format!("cert/{host}"),
                &[("type", "pair"), ("min_validity", "168h")],
                Duration::from_secs(90),
            )
            .await
            .context("obtain HTTPS certificate from tailscaled")?;
        let certificates = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_slice(&pem)?;
        // Match the ring provider used by the locked NATS and HTTPS clients.
        // Select it explicitly, even if another provider is linked later.
        #[expect(deprecated, reason = "ring has no post-quantum key exchange")]
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certificates, key)?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

impl Status {
    fn check(&self, origin: &str, address: SocketAddr) -> Result<String> {
        let url = Url::parse(origin)?;
        let host = url.host_str().context("missing Tailscale name")?;
        ensure!(
            self.state == "Running"
                && url.scheme() == "https"
                && host.ends_with(".ts.net")
                && url.origin().ascii_serialization() == origin
                && host == self.local.dns.trim_end_matches('.')
                && self.local.ips.contains(&address.ip())
                && address.port() != 0
                && url.port_or_known_default() == Some(address.port()),
            "use the running node's Tailscale IP, HTTPS port and full DNS name"
        );
        Ok(host.to_owned())
    }
}

fn bind_interface(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind_device(Some(INTERFACE))?;
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(128)
}

fn still_bound(socket: &TcpListener) -> bool {
    // Linux binds by interface *index*. Looking up the name on the socket
    // also detects deletion followed by a new interface with the same name.
    matches!(SockRef::from(socket).device(), Ok(Some(name)) if name == INTERFACE)
}

pub(super) struct Listener {
    pub(super) api: LocalApi,
    origin: String,
    host: String,
    socket: TcpListener,
    tls: TlsAcceptor,
}

impl Endpoint {
    pub(crate) async fn open(origin: &str, listen: &str) -> Result<Self> {
        let address: SocketAddr = listen
            .parse()
            .context("set OSHIOKI_LISTEN to the Tailscale IP and port")?;
        let api = LocalApi::new(Path::new("/var/run/tailscale/tailscaled.sock"))?;
        let (socket, host) = api.bind(origin, address).await?;
        let tls = api.certificate(&host).await?;
        Ok(Self {
            listener: Listener {
                api,
                host,
                origin: origin.to_owned(),
                socket,
                tls,
            },
            transport: Arc::new(Dispatch::default()),
        })
    }

    pub(crate) async fn serve(self, app: Router) -> Result<()> {
        let Listener {
            api,
            host,
            origin,
            mut socket,
            tls,
        } = self.listener;
        let local = socket.local_addr()?;
        let refresh = api.clone();
        let (updates, certificates) = watch::channel(tls);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                if let Ok(next) = refresh.certificate(&host).await {
                    if updates.send(next).is_err() {
                        break;
                    }
                } else {
                    tracing::warn!("could not refresh the Tailscale certificate");
                }
            }
        });
        tracing::info!("direct Tailscale HTTPS listener ready");
        let app = limits::request_deadline(app, Duration::from_secs(15));
        let mut permits = limits::Connections::new();
        let mut monitor = interval(Duration::from_secs(2));
        loop {
            let accepted = tokio::select! {
                _ = monitor.tick() => None,
                result = socket.accept() => Some(result),
            };
            if !still_bound(&socket) {
                tracing::warn!("Tailscale interface changed, reopening the direct HTTPS listener");
                drop(accepted);
                drop(socket);
                (socket, _) = api.bind(&origin, local).await?;
                tracing::info!("direct Tailscale HTTPS listener restored");
                continue;
            }
            let Some(accepted) = accepted else { continue };
            let (connection, address) = match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(%error, "Tailscale listener could not accept a connection");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };
            let Some(permit) = permits.acquire(address.ip()) else {
                continue;
            };
            let tls = certificates.borrow().clone();
            let routes = app.clone().layer(Extension(Peer(address)));
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(Ok(stream)) =
                    timeout(Duration::from_secs(5), tls.accept(connection)).await
                {
                    // One HTTP operation per connection. Cap slow headers, bodies
                    // and idle peers, including abandoned long polls.
                    let _ = timeout(
                        Duration::from_secs(315),
                        http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5))
                            .keep_alive(false)
                            .serve_connection(
                                TokioIo::new(stream),
                                TowerToHyperService::new(routes),
                            ),
                    )
                    .await;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn listener_requires_the_exact_local_tailnet_name_ip_and_port() {
        let status: Status = serde_json::from_value(json!({"BackendState":"Running","Self":{
            "TailscaleIPs":["100.64.0.1"],"DNSName":"node.example.ts.net."
        }}))
        .unwrap();
        let origin = "https://node.example.ts.net:8443";
        let addr = "100.64.0.1:8443".parse().unwrap();
        assert!(status.check(origin, addr).is_ok());
        for bad in ["127.0.0.1:8443", "0.0.0.0:8443", "100.64.0.1:443"] {
            assert!(status.check(origin, bad.parse().unwrap()).is_err());
        }
        assert!(
            status
                .check("https://other.example.ts.net:8443", addr)
                .is_err()
        );
    }

    #[test]
    fn whois_must_bind_the_peer_address_and_an_explicit_app_grant() {
        let peer = "100.64.0.2".parse().unwrap();
        let identity = |values| {
            serde_json::from_value::<Identity>(json!({
                "Node":{"StableID":"node-id","Addresses":["100.64.0.2/32"]},
                "CapMap":{(CAPABILITY): values}
            }))
            .unwrap()
        };
        assert!(
            identity(json!([{"sudo":true}]))
                .authorize(peer, Scope::Sudo)
                .is_ok()
        );
        for bad in [
            json!([]),
            json!([{}]),
            json!([{"tools":true}]),
            json!([{"sudo":"true"}]),
            json!([{"sudo":true,"typo":true}]),
        ] {
            assert!(identity(bad).authorize(peer, Scope::Sudo).is_err());
        }
        assert!(
            identity(json!([{"tools":true}]))
                .authorize("100.64.0.3".parse().unwrap(), Scope::Tools)
                .is_err()
        );
    }
}
