"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const vm = require("node:vm");
const sodium = require("libsodium-wrappers");

const decode = value => Buffer.from(value, "base64url");

sodium.ready.then(() => {
  const browserSource = fs.readFileSync(`${__dirname}/app.js`, "utf8");
  const browserContext = { console, TextEncoder, TextDecoder, crypto: {}, globalThis: {} };
  vm.createContext(browserContext);
  vm.runInContext(browserSource, browserContext, { filename: "app.js" });
  const {
    formatEnvironment, quoteReviewString, formatInvocation, escapeReview,
    commandVersion, validateCommandRequest, executionDetails, formatEditEditor,
  } = browserContext.globalThis.OshiokiApprovalReview;
  for (const [input, expected] of require("./review-vectors.json")) {
    assert.equal(escapeReview(input), expected);
  }
  assert.equal(escapeReview("C:\\tmp\\n\\u{202e}"), "C:\\tmp\\n\\u\\u{007b}202e}");
  assert.notEqual(escapeReview("\\u{202e}"), escapeReview("\u202e"));
  assert.equal(formatInvocation({ status: "available", argv: ["id", "a\u202eb", "\\u{202e}"] }),
    "id\n'a\\u{202e}b'\n'\\u\\u{007b}202e}'");
  assert.equal(formatInvocation({ status: "truncated", argv: [], command: "a\u2028b", omitted_args: 2 }),
    "truncated: a\\u{2028}b (+2 more arguments omitted)");
  assert.equal(formatInvocation({ status: "unavailable" }), "unavailable (not captured)");
  assert.equal(
    formatEnvironment([
      { name: "BASH_ENV", value: "/tmp/attacker-init" },
      { name: "LD_PRELOAD", value: "/tmp/evil\\n.so\\\";echo pwned" },
    ]),
    '[0] name="BASH_ENV" value="/tmp/attacker-init"\n[1] name="LD_PRELOAD" value="/tmp/evil\\\\n.so\\\\\\\";echo pwned"',
  );
  assert.equal(quoteReviewString("suffix\u202e-hidden"), '"suffix\\u202e-hidden"');

  const requestGolden = JSON.parse(fs.readFileSync(
    `${__dirname}/../../tests/compat/goldens/request-v1.json`,
    "utf8",
  ));
  assert.equal(requestGolden.version, 1);
  assert.equal(requestGolden.request_id, "req-1");
  assert.equal(requestGolden.command, "/usr/bin/apt");
  validateCommandRequest(requestGolden, "req-1");

  const execGolden = JSON.parse(fs.readFileSync(
    `${__dirname}/../../tests/compat/goldens/request-execution.json`,
    "utf8",
  ));
  assert.equal(commandVersion(execGolden.execution), 4);
  validateCommandRequest(execGolden, "req-1");

  const sudoeditGolden = JSON.parse(fs.readFileSync(
    `${__dirname}/../../tests/compat/goldens/request-v5-sudoedit.json`,
    "utf8",
  ));
  assert.equal(sudoeditGolden.version, 5);
  assert.equal(commandVersion(sudoeditGolden.execution), 5);
  validateCommandRequest(sudoeditGolden, "req-1");
  assert.equal(executionDetails(sudoeditGolden.execution), "");
  assert.equal(executionDetails(sudoeditGolden.execution, "/home/alex"), "");
  assert.equal(
    executionDetails({ edit: { ...sudoeditGolden.execution.edit, follow_symlinks: true } }),
    "Follows symbolic links when opening target files",
  );
  assert.equal(
    executionDetails(
      { edit: { files: ["./sudoers"], editor_argv: ["/usr/bin/less"], follow_symlinks: false } },
      "/etc",
    ),
    'Working folder: "/etc"',
  );
  assert.equal(
    executionDetails(
      { edit: { files: ["/etc/hosts", "nginx.conf"], editor_argv: ["/usr/bin/vim"], follow_symlinks: true } },
      "/etc/nginx",
    ),
    'Working folder: "/etc/nginx"\nFollows symbolic links when opening target files',
  );
  // Bare SUDO_EDITOR=vim resolves command to /usr/bin/vim while argv[0] stays "vim".
  const bareEditorEdit = {
    ...sudoeditGolden,
    command: "/usr/bin/vim",
    argv: ["vim", "-u", "NONE", "--", "/etc/sudoers"],
    execution: { edit: { files: ["/etc/sudoers"], editor_argv: ["vim", "-u", "NONE"] } },
  };
  validateCommandRequest(bareEditorEdit, "req-1");
  assert.equal(formatEditEditor("/usr/bin/less", ["/usr/bin/less"]), "/usr/bin/less");
  assert.equal(formatEditEditor("/usr/bin/vim", ["vim", "-u", "NONE"]), "/usr/bin/vim (argv vim -u NONE)");
  // Version downgrade and malformed v5 shapes are rejected before display/signing.
  assert.throws(() => validateCommandRequest({ ...sudoeditGolden, version: 1 }, "req-1"));
  assert.throws(() => validateCommandRequest({ ...sudoeditGolden, version: 4 }, "req-1"));
  assert.throws(() => validateCommandRequest({ ...requestGolden, version: 5 }, "req-1"));
  assert.throws(() => validateCommandRequest({ ...sudoeditGolden, command: "" }, "req-1"));
  assert.throws(() => validateCommandRequest({ ...sudoeditGolden, command: "/usr/bin/\nvim" }, "req-1"));
  assert.throws(() => validateCommandRequest({
    ...sudoeditGolden, argv: ["/usr/bin/less", "/etc/sudoers"],
  }, "req-1"));
  assert.throws(() => validateCommandRequest({
    ...sudoeditGolden,
    argv: ["/usr/bin/less", "--", "/etc/other"],
  }, "req-1"));
  assert.throws(() => validateCommandRequest({
    ...sudoeditGolden,
    argv: ["/usr/bin/less", "--"],
    execution: { edit: { files: [], editor_argv: ["/usr/bin/less"] } },
  }, "req-1"));
  assert.throws(() => validateCommandRequest({
    ...sudoeditGolden,
    argv: ["/usr/bin/less", "--", "/etc/\nsudoers"],
    execution: { edit: { files: ["/etc/\nsudoers"], editor_argv: ["/usr/bin/less"] } },
  }, "req-1"));
  const authGolden = JSON.parse(fs.readFileSync(
    `${__dirname}/../../tests/compat/goldens/auth-envelope-v2.json`,
    "utf8",
  ));
  assert.equal(authGolden.type, "sudo_authentication");
  assert.equal(authGolden.version, 2);

  const raw = Buffer.from('{"version":1,"request_id":"vector-1"}');
  const challenge = crypto.createHash("sha256")
    .update(Buffer.from("oshioki/approve/v1\0"))
    .update(raw).digest("base64url");
  assert.equal(challenge, "mTBOp81bPTi4PmjpqFmNPFz3vFWCzk1yBKBHmHEkWV4");

  const shared = sodium.crypto_scalarmult(
    decode("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"),
    decode("V9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CE"),
  );
  const plaintext = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(
    null,
    decode("WGPFmg8nyJM8A4tNZfX1esd_ehYPrFuiMKhs5FTOL35DUvX_DGXi6B03BbDA8HPF5zbxCGE"),
    null,
    decode("CwsLCwsLCwsLCwsL"),
    shared,
  );
  assert.deepEqual(Buffer.from(plaintext), raw);
}).catch(error => {
  console.error(error);
  process.exitCode = 1;
});
