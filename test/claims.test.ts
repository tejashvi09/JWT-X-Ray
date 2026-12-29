import { test } from "node:test";
import assert from "node:assert/strict";
import { readClaims, relativeTime } from "../src/claims.js";

const NOW = Date.UTC(2026, 0, 1, 12, 0, 0); // fixed clock so tests don't drift
const nowSec = Math.floor(NOW / 1000);

test("labels the registered claims in plain words", () => {
  const readings = readClaims({ iss: "example.com", sub: "42" }, NOW);
  const iss = readings.find((r) => r.key === "iss");
  assert.equal(iss?.label, "Issuer");
  assert.equal(iss?.display, "example.com");
});

test("marks an expired token as expired", () => {
  const [exp] = readClaims({ exp: nowSec - 3600 }, NOW);
  assert.match(exp!.note!, /Expired/);
  assert.match(exp!.display, /2026-01-01T11:00/);
});

test("marks a live token as still valid", () => {
  const [exp] = readClaims({ exp: nowSec + 3600 }, NOW);
  assert.match(exp!.note!, /Still valid/);
});

test("flags a nbf that hasn't arrived yet", () => {
  const [nbf] = readClaims({ nbf: nowSec + 600 }, NOW);
  assert.match(nbf!.note!, /Not usable yet/);
});

test("spots exp given in milliseconds instead of seconds", () => {
  const [exp] = readClaims({ exp: nowSec * 1000 }, NOW);
  assert.match(exp!.note!, /milliseconds/);
});

test("warns when a time claim isn't a number", () => {
  const [exp] = readClaims({ exp: "soon" } as Record<string, unknown>, NOW);
  assert.match(exp!.note!, /isn't/);
});

test("relativeTime reads naturally in both directions", () => {
  assert.equal(relativeTime(nowSec + 3 * 86400, nowSec), "in 3 days");
  assert.equal(relativeTime(nowSec - 5 * 60, nowSec), "5 minutes ago");
  assert.equal(relativeTime(nowSec, nowSec), "just now");
});
