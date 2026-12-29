// Zero-Mock test of deploy/proxies/cloudflare-waf-bridge.js: the real Worker module relays over a
// real loopback socket to a listener that checks the HMAC exactly as Haldir's admin ingest does.
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { mkdtempSync, copyFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SECRET = "test-ingest-secret-0123456789abcdef";
const TOKEN = "bridge-token";
const SENDER_IP = "198.51.100.200";
const ATTACKER_IP = "203.0.113.9";

// Workers are ES modules, but Node only reads a `.js` file as one inside a "type": "module" package.
const workDir = mkdtempSync(join(tmpdir(), "haldir-bridge-"));
const moduleCopy = join(workDir, "worker.mjs");
copyFileSync(
  fileURLToPath(new URL("../deploy/proxies/cloudflare-waf-bridge.js", import.meta.url)),
  moduleCopy,
);
const { default: worker } = await import(pathToFileURL(moduleCopy).href);

const relayed = [];
const ingest = createServer((req, res) => {
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    const time = req.headers["x-haldir-timestamp"] ?? "";
    const signedText = Buffer.concat([Buffer.from(`v2\n${time}\n${req.method}\n${req.url}\n`), body]);
    const expected = `sha256=${createHmac("sha256", SECRET).update(signedText).digest("hex")}`;
    const alert = JSON.parse(body.toString("utf8"));
    // Without the time, whoever has recorded the request could send it again at any time.
    const isNow = /^[0-9]+$/.test(time) && Math.abs(Date.now() / 1000 - Number(time)) <= 300;
    const signed = isNow && req.headers["x-haldir-signature-256"] === expected;
    relayed.push({ path: req.url, signed, alert });
    res.writeHead(signed ? 202 : 401, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "accepted", action: alert.action, client_ip: alert.client_ip }));
  });
});
await new Promise((resolve) => ingest.listen(0, "127.0.0.1", resolve));

const env = {
  HALDIR_INGEST_SECRET: SECRET,
  CLOUDFLARE_BRIDGE_TOKEN: TOKEN,
  HALDIR_ADMIN_URL: `http://127.0.0.1:${ingest.address().port}`,
};

async function post(event) {
  relayed.length = 0;
  const response = await worker.fetch(
    new Request("https://bridge.example/", {
      method: "POST",
      headers: {
        "cf-webhook-auth": TOKEN,
        "cf-connecting-ip": SENDER_IP,
        "content-type": "application/json",
      },
      body: JSON.stringify(event),
    }),
    env,
  );
  return { status: response.status, body: await response.json(), relayed: [...relayed] };
}

try {
  // An event that names nobody must not ban whoever delivered it.
  for (const event of [
    { text: "Hello World! This is a test message sent from https://cloudflare.com." },
    { name: "digest", alert_type: "advanced_security_events", data: {} },
    { rule_id: "100", client_ip: "", ip: null },
  ]) {
    const got = await post(event);
    assert.deepEqual(got.relayed, [], `relayed a ban for ${JSON.stringify(event)}`);
    assert.equal(got.status, 202);
    assert.deepEqual(got.body, { status: "ignored", reason: "no client_ip" });
  }

  // Nor may one about a visitor whom a rule let pass, or who solved the challenge.
  for (const action of ["allow", "skip", "bypass", "managed_challenge_non_interactive_solved", "jschallenge_solved", "Challenge_Bypassed"]) {
    const got = await post({ data: { ClientIP: ATTACKER_IP, RuleID: "1", action } });
    assert.deepEqual([got.relayed, got.status, got.body.status], [[], 202, "ignored"], action);
    assert.deepEqual((await post({ ClientIP: ATTACKER_IP, Action: action })).relayed, [], action);
  }

  // An address that is present but unusable is the sender's mistake and stays visible as a 400.
  for (const event of [{ client_ip: "not-an-ip" }, { data: { ClientIP: [ATTACKER_IP] } }]) {
    const got = await post(event);
    assert.equal(got.status, 400, JSON.stringify(event));
    assert.deepEqual(got.relayed, []);
  }

  // A named attacker is still relayed, signed, to the ingest path.
  const ok = await post({ data: { ClientIP: ATTACKER_IP, RuleID: "942100", Action: "block" } });
  assert.equal(ok.status, 202);
  assert.equal(ok.body.client_ip, ATTACKER_IP);
  assert.equal(ok.relayed.length, 1);
  assert.equal(ok.relayed[0].path, "/_haldir/ingest/waf-alert");
  assert.equal(ok.relayed[0].signed, true);
  assert.equal(ok.relayed[0].alert.client_ip, ATTACKER_IP);
  assert.equal(ok.relayed[0].alert.action, "tarpit");
} finally {
  ingest.close();
  rmSync(workDir, { recursive: true, force: true });
}
console.log("cloudflare-waf-bridge.js: events without an address never ban their sender");
