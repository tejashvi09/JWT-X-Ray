/**
 * Checking an HMAC (HS256/384/512) signature, and checking whether a token was
 * signed with a guessable secret. This is the JWT version of a weak-password
 * check: point it at your own tokens to find out that "secret" or a tutorial's
 * default key is protecting your sessions, before someone else does.
 *
 * It uses the Web Crypto API (crypto.subtle), which is built into both Node (20+)
 * and browsers, so the exact same code runs on the command line and on the page.
 */

import { JwtError, type DecodedToken, type JwtPayload } from "./decode.js";

export interface VerifyResult {
  valid: boolean;
  reason: string;
}

export interface SignOptions {
  /** HMAC algorithm. Defaults to HS256. */
  alg?: "HS256" | "HS384" | "HS512";
  /** Extra header fields merged in alongside alg and typ. */
  header?: Record<string, unknown>;
}

const HS_HASH: Record<string, string> = {
  HS256: "SHA-256",
  HS384: "SHA-384",
  HS512: "SHA-512",
};

const encoder = new TextEncoder();

function bytesToBase64url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Compare two strings without leaking, through timing, how much matched. */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmac(alg: string, secret: string, data: string): Promise<Uint8Array> {
  const hash = HS_HASH[alg]!;
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return new Uint8Array(signature);
}

function jsonToBase64url(value: unknown): string {
  return bytesToBase64url(encoder.encode(JSON.stringify(value)));
}

/**
 * Build and sign an HS256/384/512 token from a payload and secret. This is the
 * mirror image of verifyHs: it produces exactly the token that verifyHs would
 * accept for the same secret, so a beginner can make a real token and then watch
 * the inspector take it apart. It is HMAC only — it never produces alg:none.
 */
export async function signHs(
  payload: JwtPayload,
  secret: string,
  options: SignOptions = {},
): Promise<string> {
  const alg = options.alg ?? "HS256";
  if (!(alg in HS_HASH)) {
    throw new JwtError(`signHs only makes HS256/384/512 tokens, not "${alg}".`);
  }
  const header = { alg, typ: "JWT", ...options.header };
  const signingInput = `${jsonToBase64url(header)}.${jsonToBase64url(payload)}`;
  const signature = bytesToBase64url(await hmac(alg, secret, signingInput));
  return `${signingInput}.${signature}`;
}

/** Verify an HS256/384/512 token against a candidate secret. */
export async function verifyHs(token: DecodedToken, secret: string): Promise<VerifyResult> {
  const alg = token.header.alg;
  if (typeof alg !== "string" || !(alg in HS_HASH)) {
    return { valid: false, reason: `This only checks HS256/384/512. The token's algorithm is "${alg ?? "(none)"}".` };
  }
  if (token.parts.signature === "") {
    return { valid: false, reason: "There is no signature to check." };
  }
  const expected = bytesToBase64url(await hmac(alg, secret, token.signingInput));
  const ok = timingSafeEqual(expected, token.parts.signature);
  return {
    valid: ok,
    reason: ok ? "The signature matches this secret." : "The signature does not match this secret.",
  };
}

/**
 * Secrets that turn up again and again: tutorial defaults, placeholders, and the
 * kind of word people reach for when they mean to come back and change it later.
 * The entry "your-256-bit-secret" is the default shown on jwt.io, which ends up
 * in a surprising number of real services.
 */
export const COMMON_SECRETS: readonly string[] = [
  "secret", "Secret", "SECRET", "secretkey", "secret-key", "secretKey",
  "password", "Password", "passw0rd", "changeme", "change-me", "changethis",
  "jwt", "jwtsecret", "jwt-secret", "jwtSecret", "jwt_secret",
  "token", "key", "mykey", "test", "test123", "admin", "root",
  "123456", "qwerty", "letmein", "default", "example",
  "your-256-bit-secret", "your_jwt_secret", "supersecret", "super-secret",
];

/**
 * Try a wordlist against an HS* token and return the first secret that verifies,
 * or null if none do. Defaults to the common-secrets list above.
 */
export async function findWeakSecret(
  token: DecodedToken,
  wordlist: readonly string[] = COMMON_SECRETS,
): Promise<string | null> {
  const alg = token.header.alg;
  if (typeof alg !== "string" || !(alg in HS_HASH) || token.parts.signature === "") {
    return null;
  }
  for (const candidate of wordlist) {
    if ((await verifyHs(token, candidate)).valid) return candidate;
  }
  return null;
}
