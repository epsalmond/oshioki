import { defineConfig } from "@playwright/test";
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";

function disposableCertificatePin() {
  const certificatePath = process.env.OSHIOKI_TLS_CERT;
  if (!certificatePath) return null;
  const certificate = new X509Certificate(readFileSync(certificatePath));
  const publicKey = certificate.publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(publicKey).digest("base64");
}

const fixtureHost = process.env.OSHIOKI_TAILSCALE_FIXTURE === "1" ? "node.example.ts.net" : "sudo.test";
const launchArgs = [`--host-resolver-rules=MAP ${fixtureHost} 127.0.0.1`];
const certificatePin = disposableCertificatePin();
if (certificatePin) launchArgs.push(`--ignore-certificate-errors-spki-list=${certificatePin}`);

export default defineConfig({
  testDir: "./e2e",
  timeout: 180_000,
  expect: { timeout: 30_000 },
  workers: 1,
  fullyParallel: false,
  reporter: [["line"]],
  use: {
    browserName: "chromium",
    headless: true,
    ignoreHTTPSErrors: true,
    launchOptions: {
      args: launchArgs,
    },
    trace: { mode: "retain-on-failure", screenshots: false },
  },
});
