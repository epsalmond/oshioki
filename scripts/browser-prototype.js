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
  const main = element("page-" + (setup ? "setup" : page)).content.cloneNode(true);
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
      text("status", "Enrolled as D8K4qpMFLb3eXGBZybXhiw. Passkey enrollment is complete.");
      text("fingerprint", "D8K4 qpMF Lb3e");
      previewPush(false);
    };
    return;
  }
  reveal("request", "actions");
  const lane = page === "tool-approval" ? "tool" : page;
  const expires = pending.get(lane)?.expires_at ?? at(1);
  text("status", "Expires " + new Date(expires * 1000).toLocaleTimeString());
  if (page !== "tool-approval") review("host", "build.example");
  const command = ["/usr/bin/systemctl", "restart", "demo.service"];
  if (page === "request") {
    reviewAccount("user", "alex", 1000);
    review("runas", runAsLabel(0));
    review("command", command[0]);
    reviewLines("argv", command.map(quoteArgument).join("\n"));
    review("cwd", "/srv/demo");
    reviewLines("process-chain", "bash\nsudo");
    reviewLines("env", formatEnvironment([]));
  } else if (page === "auth") {
    reviewAccount("principal", "alex", 1000);
    reviewAccount("invoking-user", "alex", 1000);
    review("service", "sudo");
    review("tty", "/dev/pts/1");
    reviewLines("invocation", formatInvocation({ status: "available", argv: ["sudo", ...command] }));
    reveal("invocation-note", "cancel-note");
  } else {
    review("harness", "Claude Code");
    review("tool", "Bash");
    review("cwd", "/srv/demo");
    review("permission-mode", "default");
    review("session", "demo-session");
    review("tool-input", JSON.stringify({ hook_event_name: "PermissionRequest", tool_name: "Bash",
      tool_input: { command: "npm test" } }), escapeHidden);
    review("description", "Run the project tests");
    reveal("input-heading", "tool-input", "description", "agent-context", "cancel-note");
  }
  for (const button of element("actions").querySelectorAll("button")) {
    button.onclick = () => {
      pending.delete(lane);
      element("actions").hidden = true;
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
