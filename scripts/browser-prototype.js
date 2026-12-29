// Runs offline. Keep fixtures, simulated actions and the scenario picker
// outside the production entry point. Use the actual DOM and text formatters.
const picker = document.querySelector("#controls select");
const element = id => document.getElementById(id);
const reveal = (...ids) => ids.forEach(id => { element(id).hidden = false; });
const at = minutes => Math.floor(Date.now() / 1000) + minutes * 60;
const pending = new Map();
function resetRequests() {
  for (const [index, lane] of ["request", "auth", "tool"].entries()) {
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
  const template = ["sudoedit", "sudoedit-multi"].includes(page) ? "request" : setup ? "setup" : page;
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
  const lane = page === "tool-approval" ? "tool" : ["sudoedit", "sudoedit-multi"].includes(page) ? "request" : page;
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
  demo(({ r: "request", a: "auth", t: "tool-approval" })[link.getAttribute("href").split("/")[1]] ?? "inbox");
});
picker.onchange = () => {
  if (picker.value === "empty") pending.clear();
  else resetRequests();
  demo(picker.value);
};
resetRequests();
demo("inbox");
