import { test } from "node:test";
import assert from "node:assert/strict";
import { decodeToken } from "../src/decode.js";
import { verifyHs, signHs, findWeakSecret, COMMON_SECRETS } from "../src/verify.js";

// The canonical jwt.io example token, signed with its default secret.
const JWT_IO =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
  ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ" +
  ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const JWT_IO_SECRET = "your-256-bit-secret";

test("verifies a correct HS256 signature", async () => {
  const result = await verifyHs(decodeToken(JWT_IO), JWT_IO_SECRET);
  assert.equal(result.valid, true);
});

test("rejects the wrong secret", async () => {
  const result = await verifyHs(decodeToken(JWT_IO), "not-the-secret");
  assert.equal(result.valid, false);
  assert.match(result.reason, /does not match/);
});

test("refuses to 'verify' a non-HMAC token", async () => {
  const header = Buffer.from(JSON.stringify({ alg: "RS256" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "1" })).toString("base64url");
  const result = await verifyHs(decodeToken(`${header}.${payload}.sig`), "x");
  assert.equal(result.valid, false);
  assert.match(result.reason, /HS256/);
});

test("finds a guessable secret from the common list", async () => {
  // jwt.io's default secret is in the common list, so it should be found.
  assert.ok(COMMON_SECRETS.includes(JWT_IO_SECRET));
  const hit = await findWeakSecret(decodeToken(JWT_IO));
  assert.equal(hit, JWT_IO_SECRET);
});

test("returns null when the secret isn't guessable", async () => {
  const hit = await findWeakSecret(decodeToken(JWT_IO), ["nope", "also-nope"]);
  assert.equal(hit, null);
});

test("signHs produces a token that verifyHs accepts", async () => {
  const token = await signHs({ sub: "42", name: "Ada" }, "my-secret");
  const decoded = decodeToken(token);
  assert.equal(decoded.header.alg, "HS256");
  assert.equal(decoded.header.typ, "JWT");
  assert.equal(decoded.payload.name, "Ada");
  assert.equal((await verifyHs(decoded, "my-secret")).valid, true);
  assert.equal((await verifyHs(decoded, "wrong")).valid, false);
});

test("signHs honours a chosen algorithm and extra header fields", async () => {
  const token = await signHs({ sub: "1" }, "k", { alg: "HS512", header: { kid: "key-1" } });
  const decoded = decodeToken(token);
  assert.equal(decoded.header.alg, "HS512");
  assert.equal(decoded.header.kid, "key-1");
  assert.equal((await verifyHs(decoded, "k")).valid, true);
});
