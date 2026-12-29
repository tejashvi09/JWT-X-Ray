import { test } from "node:test";
import assert from "node:assert/strict";
import { decodeToken } from "../src/decode.js";
import { inspect } from "../src/checks.js";

const NOW = Date.UTC(2026, 0, 1, 12, 0, 0);
const nowSec = Math.floor(NOW / 1000);

function makeToken(header: object, payload: object, signature = "sig"): string {
  const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${enc(header)}.${enc(payload)}.${signature}`;
}

function ids(header: object, payload: object, signature = "sig"): string[] {
  return inspect(decodeToken(makeToken(header, payload, signature)), NOW).findings.map((f) => f.id);
}

test("flags alg:none as critical", () => {
  const result = inspect(decodeToken(makeToken({ alg: "none" }, { sub: "1" }, "")), NOW);
  const none = result.findings.find((f) => f.id === "alg-none");
  assert.equal(none?.severity, "critical");
  assert.equal(result.worst, "critical");
});

test("flags a missing algorithm", () => {
  assert.ok(ids({ typ: "JWT" }, { sub: "1" }).includes("alg-missing"));
});

test("warns about key confusion on asymmetric algorithms", () => {
  assert.ok(ids({ alg: "RS256" }, { sub: "1" }).includes("alg-confusion-surface"));
});

test("flags an empty signature when the alg is not none", () => {
  assert.ok(ids({ alg: "HS256" }, { sub: "1" }, "").includes("signature-empty"));
});

test("flags a token with no expiry", () => {
  assert.ok(ids({ alg: "HS256" }, { sub: "1" }).includes("exp-missing"));
});

test("does not flag exp-missing when exp is present and valid", () => {
  const found = ids({ alg: "HS256" }, { sub: "1", exp: nowSec + 600, iat: nowSec });
  assert.ok(!found.includes("exp-missing"));
});

test("notes an already-expired token", () => {
  assert.ok(ids({ alg: "HS256" }, { exp: nowSec - 10 }).includes("exp-past"));
});

test("flags a very long lifetime", () => {
  assert.ok(ids({ alg: "HS256" }, { iat: nowSec, exp: nowSec + 60 * 86400 }).includes("exp-long"));
});

test("flags sensitive data in the payload", () => {
  assert.ok(ids({ alg: "HS256" }, { sub: "1", password: "hunter2", exp: nowSec + 60 }).includes("sensitive-password"));
});

test("flags exp given in milliseconds", () => {
  assert.ok(ids({ alg: "HS256" }, { exp: nowSec * 1000 }).includes("exp-millis"));
});

test("treats a clean, short-lived HS256 token as only info at worst", () => {
  const result = inspect(decodeToken(makeToken({ alg: "HS256", typ: "JWT" }, { sub: "1", iat: nowSec, exp: nowSec + 900 })), NOW);
  assert.ok(["info", "low"].includes(result.worst));
});
