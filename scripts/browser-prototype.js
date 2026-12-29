// Runs offline. Keep fixtures, simulated actions and the scenario picker
// outside the production entry point. Use the actual DOM and text formatters.
const picker = document.querySelector("#controls select");
const element = id => document.getElementById(id);
const reveal = (...ids) => ids.forEach(id => { element(id).hidden = false; });
const at = minutes => Math.floor(Date.now() / 1000) + minutes * 60;
const pending = new Map();
function resetRequests() {
  for (const [index, lane] of ["request", "auth", "tool", "uac"].entries()) {
    pending.set(lane, { lane, request_id: "demo", expires_at: at(index + 1) });
  }
}

function previewPush(enabled) {
  reveal("push-panel");
  const button = element("enable-notifications");
  if (enabled) {
    text("push-support", "This browser allows notifications.");
    text("push-server", pushStatusText({ registered: 2, total: 2, failures: [] }));
    button.textContent = "Refresh registration";
  } else {
    text("push-support", "Tap the button to allow notifications on this device.");
  }
  button.onclick = () => previewPush(true);
}

function demo(page) {
  picker.value = page;
  const setup = ["inbox", "empty", "setup"].includes(page);
  const isUac = ["uac-signed", "uac-unsigned-internet", "uac-com"].includes(page);
  const template = ["sudoedit", "sudoedit-multi"].includes(page) ? "request" : isUac ? "uac" : setup ? "setup" : page;
  const main = element("page-" + template).content.cloneNode(true);
  document.querySelector("main").replaceWith(main);
  scrollTo(0, 0);
  if (setup) {
    bindAddEnrollment();
    showInbox(page !== "setup");
    if (page !== "setup") {
      renderInbox(pending, false, false);
      previewPush(true);
      element("refresh").onclick = () => { resetRequests(); demo("inbox"); };
    }
    element("enrollment-url").value = "https://approvals.example/enroll/demo#sample";
    element("continue-enrollment").onclick = () => demo("enroll");
    return;
  }
  if (page === "enroll") {
    reveal("enroll");
    text("status", "Create a passkey for this browser. Your device may ask for Face ID, a fingerprint or a PIN.");
    element("enroll").onclick = () => {
      element("enroll").hidden = true;
      element("home-screen").hidden = true;
      text("status", "Enrolled as D8K4qpMFLb3eXGBZybXhiw. Passkey enrollment is complete.");
      text("fingerprint", "D8K4 qpMF Lb3e");
      previewPush(false);
    };
    return;
  }
  const lane = page === "tool-approval" ? "tool" : ["sudoedit", "sudoedit-multi"].includes(page) ? "request" : isUac ? "uac" : page;
  const time = { issued_at: at(-0.2), expires_at: at(0.8) };
  const command = ["/usr/bin/systemctl", "restart", "caddy"];
  if (page === "request") {
    presentCommand({ ...time, host: "build", user: "alex", uid: 501, runas_uid: 0,
      command: command[0], argv: command, cwd: "/etc/caddy",
      pid_chain: ["sudo (2406)", "bash (2383)"], session: "Restart web proxy",
      reason: "Reload Caddy after fixing the TLS redirect block in /etc/caddy/Caddyfile.",
      env: [{ name: "LANG", value: "C.UTF-8" }, { name: "TERM", value: "xterm-256color" }] });
  } else if (page === "sudoedit") {
    presentCommand({ ...time, version: 5, host: "build", user: "alex", uid: 501, runas_uid: 0,
      command: "/usr/bin/less", argv: ["/usr/bin/less", "--", "/etc/sudoers"],
      execution: { edit: { files: ["/etc/sudoers"], editor_argv: ["/usr/bin/less"], follow_symlinks: false } },
      cwd: "/home/alex", pid_chain: ["sudoedit (2410)", "bash (2383)"], session: "Check sudoers",
      env: [{ name: "SUDO_EDITOR", value: "/usr/bin/less" }, { name: "LANG", value: "C.UTF-8" }] });
  } else if (page === "sudoedit-multi") {
    presentCommand({ ...time, version: 5, host: "web-01", user: "alex", uid: 501, runas_uid: 33,
      command: "/usr/bin/vim",
      argv: ["/usr/bin/vim", "-u", "NONE", "--", "/etc/nginx/sites-available/app.conf", "/etc/nginx/snippets/tls.conf"],
      execution: {
        runas_gid: 33,
        edit: {
          files: ["/etc/nginx/sites-available/app.conf", "/etc/nginx/snippets/tls.conf"],
          editor_argv: ["/usr/bin/vim", "-u", "NONE"],
          follow_symlinks: true,
        },
      },
      cwd: "/etc/nginx", pid_chain: ["sudoedit (2419)", "bash (2383)"], session: "Update TLS config",
      env: [{ name: "SUDO_EDITOR", value: "/usr/bin/vim -u NONE" }, { name: "TERM", value: "xterm-256color" }] });
  } else if (page === "auth") {
    presentAuthentication({ ...time,
      trusted: { host: "build", pam_user: "alex", pam_uid: 501, invoking_user: "alex",
        invoking_uid: 501, tty: "/dev/ttys003", service: "sudo" },
      submitted: { session: "Build review", invocation: { status: "truncated",
        argv: ["sudo", "/usr/bin/install", "-m", "0755"], omitted_args: 2, cwd: "/var/tmp" } } });
  } else if (page === "uac-signed") {
    presentUac({
      ...time,
      version: 6,
      type: "windows_uac_elevation_request",
      request_id: "demo",
      trusted: {
        host: "workstation-01",
        session_id: 1,
        requesting_user: "WORKSTATION-01\\alex",
        requesting_sid: "S-1-5-21-0-0-0-1001",
        target_admin_account: "WORKSTATION-01\\oshioki-admin",
        secure_desktop: true,
      },
      observed: {
        status: "available",
        request_kind: {
          kind: "exe",
          application_name: "C:\\Program Files\\Example\\ExampleSetup-2.4.exe",
          command_line: '"C:\\Program Files\\Example\\ExampleSetup-2.4.exe" /install /norestart',
        },
        trust_state: "trusted",
        binary: {
          path: "C:\\Program Files\\Example\\ExampleSetup-2.4.exe",
          sha256: "0123456789abcdef".repeat(4),
          signature: {
            status: "verified",
            publisher: "Example Software Corp.",
            issuer: "Example Code Signing CA",
            thumbprint: "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
          },
          product_name: "Example Studio Installer",
          file_description: "Installs Example Studio 2.4",
          zone_id: 0,
        },
        caller_chain: [{ pid: 4120, image: "C:\\Windows\\explorer.exe" }],
        is_shell_or_interpreter: false,
      },
    });
  } else if (page === "uac-unsigned-internet") {
    presentUac({
      ...time,
      version: 6,
      type: "windows_uac_elevation_request",
      request_id: "demo",
      trusted: {
        host: "workstation-01",
        session_id: 1,
        requesting_user: "WORKSTATION-01\\alex",
        requesting_sid: "S-1-5-21-0-0-0-1001",
        target_admin_account: "WORKSTATION-01\\oshioki-admin",
        secure_desktop: true,
      },
      observed: {
        status: "available",
        request_kind: {
          kind: "exe",
          application_name: "C:\\Users\\alex\\Downloads\\helper-setup.exe",
          command_line: '"C:\\Users\\alex\\Downloads\\helper-setup.exe" --elevate',
        },
        trust_state: "untrusted",
        binary: {
          path: "C:\\Users\\alex\\Downloads\\helper-setup.exe",
          sha256: "fedcba9876543210".repeat(4),
          signature: { status: "unsigned" },
          file_description: "Helper Setup",
          zone_id: 3,
          host_url: "https://downloads.example/releases/helper-setup.exe",
          referrer_url: "https://downloads.example/releases/",
        },
        caller_chain: [
          { pid: 5812, image: "C:\\Program Files\\Browser\\browser.exe" },
          { pid: 4120, image: "C:\\Windows\\explorer.exe" },
        ],
        is_shell_or_interpreter: false,
      },
    });
  } else if (page === "uac-com") {
    presentUac({
      ...time,
      version: 6,
      type: "windows_uac_elevation_request",
      request_id: "demo",
      trusted: {
        host: "workstation-01",
        session_id: 1,
        requesting_user: "WORKSTATION-01\\alex",
        requesting_sid: "S-1-5-21-0-0-0-1001",
        target_admin_account: "WORKSTATION-01\\oshioki-admin",
        secure_desktop: true,
      },
      observed: {
        status: "available",
        request_kind: {
          kind: "com",
          clsid: "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}",
          friendly_name: "Network Configuration Manager",
          server_binary: "C:\\Windows\\System32\\netcfgx.dll",
          requestor: "explorer.exe",
        },
        trust_state: "trusted",
        binary: {
          path: "C:\\Windows\\System32\\netcfgx.dll",
          sha256: "0011223344556677".repeat(4),
          signature: {
            status: "verified",
            publisher: "Microsoft Windows",
            issuer: "Microsoft Windows Production PCA",
          },
          product_name: "Microsoft Windows Operating System",
        },
        caller_chain: [{ pid: 4120, image: "C:\\Windows\\explorer.exe" }],
        is_shell_or_interpreter: false,
      },
    });
  } else {
    presentTool({ ...time, harness: "Claude Code", tool_name: "Bash", cwd: "/srv/demo",
      context: { permission_mode: "default", session_id: "demo-session" },
      native_event_json: JSON.stringify({ hook_event_name: "PermissionRequest", tool_name: "Bash",
        cwd: "/srv/demo", tool_input: { command: "npm test" } }), description: "Run the project tests" });
  }
  for (const button of element("actions").querySelectorAll("button")) {
    button.onclick = () => {
      pending.delete(lane);
      element("actions").hidden = true;
      element("timer").hidden = true;
      if (element("cancel-note") && page === "tool-approval") element("cancel-note").hidden = true;
      text("status", button.id === "deny" ? "Denied." : page === "auth" ? "Authentication sent."
        : page === "tool-approval" ? "Approved once." : "Approval sent.");
      scrollTo(0, 0);
    };
  }
}

document.addEventListener("click", event => {
  const link = event.target.closest("a");
  if (!link) return;
  event.preventDefault();
  demo(({ r: "request", a: "auth", t: "tool-approval", u: "uac-signed" })[link.getAttribute("href").split("/")[1]] ?? "inbox");
});
picker.onchange = () => {
  if (picker.value === "empty") pending.clear();
  else resetRequests();
  demo(picker.value);
};
resetRequests();
demo("inbox");
