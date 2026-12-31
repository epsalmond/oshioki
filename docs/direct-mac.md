# Reach a Mac directly over Tailscale

A paired Mac can take requests straight from a host over Tailscale. Remote
sudo then keeps working while the NATS broker, or the machine it runs on, is
down. The broker stays as the next route.

This is off by default. It needs no new pairing: the host already pins the
Mac's key, and you carry the host's key to the Mac once.

| Order | Route | Skipped when |
| --- | --- | --- |
| 1 | Local socket, if configured | No agent answers on it |
| 2 | Direct Mac, if set up | The Mac is off, asleep, unreachable or does not allow this host |
| 3 | NATS, if configured | |

All routes share one deadline. A Mac that does not answer costs two seconds.
Once the Mac takes a request, no other route is tried, so one request never
raises two prompts. If the Mac then goes away, approval is unavailable and
the [password path](local-sudo.md) stays open.

**Other approvers are asked only when the Mac does not take the request.** If a
host also has a phone or a second Mac, they stay silent while the direct Mac is
awake, even if nobody is in front of it. The request then ends at its deadline.

## Before you start

- Pair the Mac with the host first, over [a server](remote-sudo.md) or
  [offline](native-agent.md). Keep working sudo access while you set this up.
- Update Oshioki on the Mac and the host. An older version on either side
  keeps using the routes it has.
- The Mac needs the Tailscale app or daemon with its own network interface. A
  user-space proxy does not provide one.
- A host that uses [browser approvals over direct HTTPS](tailscale.md#direct-https)
  cannot add a direct Mac yet.

## 1. Allow the port in the tailnet

Let each sudo host reach one TCP port on the Mac. Replace the sample tag and
address in your [tailnet policy](https://tailscale.com/docs/reference/syntax/grants).

```json
{
  "hosts": { "approver-mac": "100.64.0.9" },
  "grants": [
    { "src": ["tag:sudo-host"], "dst": ["approver-mac"], "ip": ["tcp:18445"] }
  ]
}
```

The grant only opens the port. It does not let anyone ask, and it never
approves anything.

## 2. Turn it on

On the Mac, as the user who runs the agent:

```sh
oshioki-agent direct on
```

The running agent starts listening within a few seconds. If the
[macOS firewall](#the-macos-firewall) asks about it, choose **Allow**.

On each host, name the Mac by its Tailscale address:

```sh
sudo oshioki direct setup 100.64.0.9
```

This prints one line with the host's name and public key. Give that line to
the Mac, over a channel you trust to deliver it unchanged:

```sh
oshioki-agent direct allow -
```

The line is not a secret. It decides whose requests the Mac shows under that
host's name. Then check from the host, without raising a prompt, and approve a
real command:

```sh
sudo oshioki direct check
sudo oshioki status
sudo true
```

`status` lists the routes in order. `sudo` says which one answered.

**Use the IP address** if the machine that serves your DNS can be down
together with the broker. A name works too, on hosts that can resolve it. If
the host has more than one paired Mac, choose one with `--device FINGERPRINT`.
Use `ADDRESS:PORT` with `oshioki-agent direct on --port PORT` for another port.

## Undo

- `sudo oshioki direct remove` on a host deletes its settings and key.
- `oshioki-agent direct remove HOST` on the Mac refuses that host from then on.
- `oshioki-agent direct off` closes the port and keeps the list.

Nothing else changes, and the other routes continue. Revoking the Mac on a
host also ends that host's direct route.

## The macOS firewall

With the macOS firewall on, macOS asks once whether “Oshioki” may accept
incoming network connections. Choose **Allow**. Until then it blocks every
request, and the host reports `no answer within 2s`.

Homebrew builds have no Developer ID signature, so macOS can ask again after
an update. Run `sudo oshioki direct check` on a host after you update the Mac.
If you chose **Deny**, change it under **System Settings › Network ›
Firewall › Options**.

## What each side trusts

- **The host** accepts only a decision signed by its pinned Secure Enclave key
  over the exact request. A connection from the right address, or even from the
  right Mac, approves nothing by itself. The same holds for PAM
  authentication.
- **Before sending a request**, the host makes the other end prove it holds the
  paired Mac's encryption key. A program that takes the port gets the start of a
  handshake it cannot read. The request inside is also sealed to the Mac, as on
  every route.
- **The Mac** answers only hosts on its list. Everyone else sees the connection
  close. It drops slow connections after three seconds and limits how many one
  address or host can hold. A host can only ask in its own name.
- **The listener** opens only on the interface that holds a Tailscale address,
  and closes when that address goes away. It follows a new address or interface
  after sleep, a network change or a Tailscale restart.

Three trade-offs remain. An allowed host can still send requests you did not
start, as it can over NATS, up to four at a time. Root on that host can copy
its key and ask in its name from another machine that may reach the port.
Remove the host on the Mac to stop both. And programs that already run as your
Mac user can edit the list of hosts, which is within the existing
[same-user limits](native-agent.md#same-user-boundary-on-macos).

## When a route is skipped

`sudo` prints the reason, and `sudo oshioki direct check` repeats it.

| Message | Check |
| --- | --- |
| `no answer within 2s` | The Mac is off or asleep, its [firewall](#the-macos-firewall) or the tailnet policy blocks the port, or Tailscale on the Mac blocks incoming connections. |
| `connection refused` | Run `oshioki-agent direct status` on the Mac. The agent is not running, or direct connections are off. |
| `the Mac closed the connection` | The Mac does not allow this host's key. The agent log names a refused key once a minute. |
| `another program answers on this port` | Find it on the Mac with `lsof -nP -iTCP:18445 -sTCP:LISTEN`. |
| `allows this host's key under another name` | The host was renamed. Run the setup again and allow the new line. |
| `not an active approver for this request` | The Mac was revoked or replaced on this host. Run the setup again. |
| `could not look up` | The name does not resolve. Use the IP address. |

`oshioki-agent direct status` lists the addresses, whether something listens
on them, and the allowed hosts. If it cannot tell which interface is
Tailscale's, choose the address with `oshioki-agent direct on --address`.
