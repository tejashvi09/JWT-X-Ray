import { test } from "node:test";
import assert from "node:assert/strict";
import { decodeToken, base64urlToString, JwtError } from "../src/decode.js";

/** Build a compact token from parts, with a fake signature unless one is given. */
function makeToken(header: object, payload: object, signature = "sig"): string {
  const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${enc(header)}.${enc(payload)}.${signature}`;
}

test("decodes a normal HS256 token into header and payload", () => {
  const token = makeToken({ alg: "HS256", typ: "JWT" }, { sub: "123", name: "Tejashvi" });
  const d = decodeToken(token);
  assert.equal(d.header.alg, "HS256");
  assert.equal(d.payload.sub, "123");
  assert.equal(d.payload.name, "Tejashvi");
  assert.equal(d.signingInput, token.split(".").slice(0, 2).join("."));
});

test("keeps the raw segments and signature untouched", () => {
  const token = makeToken({ alg: "none" }, { a: 1 }, "AbC-_123");
  const d = decodeToken(token);
  assert.equal(d.parts.signature, "AbC-_123");
  assert.equal(`${d.parts.header}.${d.parts.payload}`, d.signingInput);
});

test("accepts a leading 'Bearer ' and surrounding whitespace", () => {
  const token = makeToken({ alg: "HS256" }, { sub: "x" });
  const d = decodeToken(`  Bearer ${token}\n`);
  assert.equal(d.payload.sub, "x");
});

test("rejects a token that doesn't have three parts", () => {
  assert.throws(() => decodeToken("a.b"), JwtError);
  assert.throws(() => decodeToken("only-one-part"), JwtError);
});

test("names a 5-part JWE instead of silently failing", () => {
  assert.throws(() => decodeToken("a.b.c.d.e"), /JWE/);
});

test("rejects a payload that is JSON but not an object", () => {
  const notObject = `${Buffer.from(JSON.stringify({ alg: "HS256" })).toString("base64url")}.${Buffer.from("[1,2,3]").toString("base64url")}.sig`;
  assert.throws(() => decodeToken(notObject), /not a JSON object/);
});

test("rejects a segment with characters outside base64url", () => {
  assert.throws(() => decodeToken("@@@.###.sig"), JwtError);
});

test("base64urlToString round-trips unicode", () => {
  const seg = Buffer.from("héllo 🌍", "utf-8").toString("base64url");
  assert.equal(base64urlToString(seg), "héllo 🌍");
});
