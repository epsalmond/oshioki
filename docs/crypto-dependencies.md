# Crypto dependency sources

The server retains its existing Web Push implementation and `ece-native` record
encryption. `vendor/web-push-native` is the published 0.5.0 crate with a narrow
P256 0.14 dependency/API patch. Its version identifies the original release;
it does not claim an upstream patched release. The original archive SHA-256 is
`7628c93e39aeee4c0bca50ae333052b4f174c653e8fca1d0a8e34f9bc4879c0c`.
See [vendor provenance](../vendor/web-push-native/OSHIOKI-VENDOR.md) for the exact
upstream commit, license origin, and supported features, and
[the source patch](web-push-native-p256-0.14.patch) for the full packaged-file
delta. ECDH, HKDF, ECE records, padding, headers, and salt generation are unchanged.

Only `serialization` is enabled, with default features disabled. Optional
upstream VAPID/`jwt-simple` code and upstream tests are retained unchanged for
provenance, but are unsupported by this patch: they still assume the optional
VAPID implementation and old APIs. The vendor is excluded from the application
workspace. Its unchanged historical `Cargo.lock` is upstream source evidence;
the root lockfile defines the product's actual build and audit graph.

The server signs VAPID JWTs itself with `p256`, in `vapid_token` in
`server/src/main.rs`. It only issues these tokens and never accepts one, so it
has no JWT parser. This replaced an unpublished `jwt-compact` revision, which
depended on the unmaintained `chrono`. A regression test signs the frozen
claims again and requires the bytes recorded from `jwt-compact` 0.9.0-beta.1.

`async-nats` is built without its `nkeys` feature. Oshioki signs in to NATS with
a user and password, and `nkeys` still needs a `curve25519-dalek` version with
RUSTSEC-2026-0620.

The [direct Mac connection](transports.md#direct-mac-over-tailscale) uses
`snow`, an implementation of the Noise protocol framework, instead of a
handshake of our own. The locked version uses a `curve25519-dalek` that has
the fix for RUSTSEC-2026-0620. Only the pure-Rust X25519,
ChaCha20-Poly1305 and SHA-256 primitives are enabled. `snow` 0.10 needs newer
releases of the ChaCha20-Poly1305 crates than the request sealing uses, so
both are in the lockfile. Requests are still sealed as before inside the
connection.

Oshioki maintainers own the vendored source. Replace it with a reviewed
compatible upstream release, preserving the source provenance and
compatibility tests during that transition.

Server regressions consume the frozen base-generated data documented in
[`test-vectors/legacy-crypto-v043`](../test-vectors/legacy-crypto-v043/README.md).
They validate old ciphertext/signatures and persisted PEM identity, plus fresh
TTL/claim/header semantics, authentication failure, and exact provider-size
boundaries. The existing builder uses 103 bytes of overhead: 3993 plaintext
bytes produce the 4096-byte body all RFC 8030 providers must support. Larger
bodies retain the existing builder behavior and may be rejected by providers;
this dependency change adds no new payload policy. Historical JWT tests verify
fixed signature/claim metadata without applying current-clock expiry checks.
No vulnerable old implementation is a product or test dependency.

These tests establish local protocol compatibility. Retained browser/requester
upgrade acceptance and physical notification delivery remain separate checks.
