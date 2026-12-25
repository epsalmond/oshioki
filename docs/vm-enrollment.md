# Enroll a VM before first boot

The broker operator grants a unique name and login when provisioning each VM.
The seed includes that login, the broker address, the expected Debian package
version and the Mac's pinned public device record. The VM needs the candidate
package and a network path to the TLS broker. Its OS hostname can differ from
the name in the seed.

## Set up the broker and Mac once

1. On the broker host, use `oshioki-host` from the Debian package (or
   `scripts/oshioki-host` from the same source revision). The broker
   needs NATS Server 2.10 or newer, the `nats` CLI and `htpasswd` (Ubuntu's `apache2-utils`). In a
   broker-owner-only directory alongside its NATS configuration, run:

   ~~~sh
   oshioki-host init --account-file vm-hosts.conf \
     --url tls://broker.example:4231 --approver-file hosts-nats.env
   ~~~

2. Include `vm-hosts.conf` inside the broker's existing `accounts` map.
   Retain the existing authorization and TLS settings. Keep the VM
   account independent of the legacy account, with no subject mappings,
   exports or imports. Validate and activate the configuration through the
   broker's normal administration procedure.

   Save a private NATS CLI context named `oshioki-reload` on the broker host.
   Use a system-account login authorized to publish to
   `$SYS.REQ.SERVER.*.RELOAD` and subscribe to `_INBOX.>`. Keep that login on
   the broker host. Take the broker ID from its startup log. The command
   waits for that broker to confirm the reload.
   [NATS configuration and reload](https://docs.nats.io/reference/config/)

   ~~~text
   accounts {
     include ./vm-hosts.conf
   }
   ~~~

3. Install the updated Mac agent, keeping its existing state and login.
   Place `hosts-nats.env` beside its existing `agent.json` with mode 0600,
   then restart the agent. Export the same Secure Enclave identity as a
   public device record, which the broker operator can reuse for each VM:

   ~~~sh
   oshioki-agent device-record --label "Mac" > mac-device.json
   ~~~

## Provision each VM

1. On the broker host, issue one seed for the new name. Use a unique name
   for each VM and a private output directory. Pass the main configuration
   file the named broker loaded at startup as `--config`. Hand the seed to the
   guest provisioner after the command succeeds.

   ~~~sh
   oshioki-host add build-17 --account-file vm-hosts.conf \
     --config nats-server.conf --reload-context oshioki-reload --server-id SERVER_ID \
     --url tls://broker.example:4231 --device mac-device.json \
     --package-version VERSION --out build-17.seed.json
   ~~~

2. Bake the matching, verified Oshioki package into the image with no
   `/etc/oshioki/install.env`, device registry or broker password. Place the
   VM's seed as a root-owned 0600 file in the instance at creation time.
   Use a root first-boot script to apply it before starting the workload:

   ~~~sh
   oshioki-host install /run/oshioki-seed.json && rm -f /run/oshioki-seed.json
   ~~~

   - **Fly Machines.** Use an app dedicated to this VM. Fly app secrets are
     shared within an app. Feed the seed to `fly secrets import --stage` as
     `OSHIOKI_SEED` using base64 with no line breaks, through stdin. In the
     root entrypoint, set `umask 077`, decode that value into
     `/run/oshioki-seed.json`, and unset `OSHIOKI_SEED` before executing the
     installer or launching other processes. Use the staged secret version
     when creating the machine. Keep the app single-machine and delete its
     secret when decommissioning. [Fly secrets](https://fly.io/docs/apps/secrets/)
   - **Hyper-V.** Clone the Linux template to a private guest disk. Have the
     trusted VM provisioner inject the seed into the instance disk as
     `/etc/oshioki/first-boot.seed.json`, mode 0600, before starting the VM.
     Point the first-boot script at that file and remove it on success.
     Keep credentials off reusable VHDX templates and cloud-init media.
     Cloud-init can carry the first-boot command itself.
     [cloud-init NoCloud](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html)

3. Approve the VM's first `sudo` when it arrives. The candidate agent shows
   **Enrolled VM build-17**, where the name is bound to the broker login.
   A request with a different name is discarded before prompting. The
   guest retains the normal password path if the approver is unavailable.
   The existing agent v0.5.1 continues to show legacy requests and receives
   no prompts for seeded VMs.

## Revoke one VM

Run this when deleting a VM or if its login leaks:

~~~sh
oshioki-host remove build-17 --account-file vm-hosts.conf \
  --config nats-server.conf --reload-context oshioki-reload --server-id SERVER_ID
~~~

A confirmed reload disconnects the revoked login. If the broker rejects the
reload, the validated file keeps the login removed and the command reports
that the running broker may still admit it. Fix the reload error and issue
`nats --context oshioki-reload server config reload --force SERVER_ID`.
Remove the seed from provisioning storage. To reuse a name after revocation,
add it again and issue a fresh seed to a fresh instance.

The first-boot operation pins the existing Mac public key locally. A separate
short-lived enrollment service would still need to authenticate each new
VM and issue a second credential. The seed uses the VM's narrowly scoped,
individually revocable login directly, so the same bootstrap works on both
providers without an enrollment endpoint.
