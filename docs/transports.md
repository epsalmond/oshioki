# Transport contract

The default remote transport is NATS with JetStream. Browser approvals
require the Oshioki server and can also use [direct HTTPS over Tailscale](tailscale.md).
The native agent can receive requests locally over a Unix socket.

## Delivery and decisions

| Property | Implementation |
| --- | --- |
| Idempotent server commit | SQLite deduplicates by request ID; request commit precedes JetStream acknowledgement. Conflicting bytes are rejected. |
| First decision wins | The server commits the first accepted action and outbox row together; later actions receive `410`. |
| Durable NATS publication | The server outbox retries after restart until NATS publication and flush succeed. |
| Bounded waiting | The hook owns the approval deadline; unavailable transports report the underlying error. |
| First valid decision wins at the hook | Candidates that do not verify are ignored until the deadline; see [reply subjects](#reply-subjects-on-nats). |
| Liveness before a human decision | Native `AliveV1` acknowledgement, or browser `DeliveryV1` followed by browser `AliveV1`. Neither authorizes execution. |

Exactly-once commit refers to server state, not exactly-once network delivery.
The hook waits live for a decision; its wait is not a durable outbox.

## Direct HTTPS over Tailscale

The server authenticates the TCP peer using the local Tailscale daemon.
An explicit `sudo` or `tools` grant, the stable node ID and the private
enrollment owner determine which sealed recipients this requester can use.
The server checks ownership and stores the request before sending success
headers. Those headers tell the requester it can wait for a decision.

The open response carries at most one result from the outbox for that
operation and ID. The requester verifies it using the original bytes and
enrolled device, within the same deadline. A broken connection ends that
wait. No command runs solely because a request was delivered. This path
uses neither JetStream acknowledgements nor NATS reply subjects.

## Socket fallback

With `OSHIOKI_AGENT_SOCKET` configured, the hook tries the socket first.

| Socket outcome | Command approval behavior |
| --- | --- |
| Unavailable, closes, or silent before acknowledgement; acknowledgement for another request or of the wrong kind | Try the configured remote transport within the same deadline. |
| Verified decision | Finish with that result. |
| Malformed reply, decision that does not verify (including any unsigned denial), or failure after valid acknowledgement | Unavailable; password fallback stays eligible; no transport retry. |

Whoever holds the socket path can send any message, so nothing but a verified
decision ends a request. Native agents always sign, and the server never
writes to the socket, so an unsigned denial on the socket is never treated as
a denial.

With the default transport, omitting `NATS_URL` makes the hook socket-only.
A hook needs at least one path. An agent without NATS settings serves the
local socket.

The authentication operation follows the same rule.
See [PAM results](../pam/README.md#results-and-cancellation).

## Reply subjects on NATS

`oshioki.ack.<id>`, `oshioki.delivery.<id>`, and `oshioki.verdict.<id>` can be
written by more than the peer meant to answer, and request IDs travel in the
clear on the request subject. The hook therefore reads each subject as a
stream of candidates:

| Message on a reply subject | Hook behavior |
| --- | --- |
| Unrecognized kind, undecodable bytes, wrong kind for the subject, or another request's ID | Skipped; keep waiting. |
| Receipt of the expected kind for this request | Accepted as liveness. |
| Decision for this request that does not verify | Ignored (audit log); keep waiting. |
| Unsigned denial | Ends the wait as unavailable (keeping password fallback) for a pinned browser device; ignored for native or unpinned devices. |
| First decision that verifies | Final. A verified signed denial still beats a password. |

Windows Desktop UAC requests publish on `oshioki.uac.<host>` over NATS
(never direct Tailscale HTTPS) and use a per-request ECDH-MAC for fast-fail
**Deny** from either a Mac or an enrolled browser, while keeping local
administrator password entry open under **More choices**.

Running out the deadline, with or without ignored candidates, is unavailable.

## Control messages and upgrades

`AliveV1` has `type: "alive"`, version 1, and a request ID. Socket agents send
it as the first response frame; NATS agents publish it on
`oshioki.ack.<request-id>`.

`DeliveryV1` has `type: "delivery"`, version 1, and a request ID. The server
commits it with the routed browser request and publishes it on
`oshioki.delivery.<request-id>`. Only an authenticated browser post after
decryption causes the server to relay browser liveness.

These control protocols require coordinated updates: hook/agent for the socket,
and server/browser bundle/hook for browser delivery. Additive public JSON remains
backward-readable; see [compatibility](compatibility.md).

Server startup repairs stale stream subjects and durable consumer filters. A
missing stream is an operator configuration error.
[The runbook](../RUNBOOK.md#authentication-subject-upgrade) covers repair.
