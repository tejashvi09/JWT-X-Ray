/**
 * Decoding a JWT: splitting it into parts and reading the base64url-encoded
 * header and payload. None of this needs the secret — a JWT is signed, not
 * encrypted, so anyone holding the token can read what's inside it. That is
 * exactly why the signature check (see verify.ts) matters so much.
 */

/** Thrown when a string isn't a JWT we can take apart. */
export class JwtError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JwtError";
  }
}

export interface JwtHeader {
  alg?: string;
  typ?: string;
  kid?: string;
  [key: string]: unknown;
}

export interface JwtPayload {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  [key: string]: unknown;
}

export interface DecodedToken {
  header: JwtHeader;
  payload: JwtPayload;
  /** The three raw segments, exactly as they appeared in the token. */
  parts: { header: string; payload: string; signature: string };
  /** header + "." + payload — the bytes a signature is actually computed over. */
  signingInput: string;
}

const BASE64URL = /^[A-Za-z0-9_-]*$/;

/** Turn one base64url segment back into raw bytes. */
export function base64urlToBytes(segment: string): Uint8Array {
  if (!BASE64URL.test(segment)) {
    throw new JwtError("Segment is not valid base64url (it has characters outside A-Z a-z 0-9 - _).");
  }
  const base64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padding = base64.length % 4 === 0 ? "" : "=".repeat(4 - (base64.length % 4));
  let binary: string;
  try {
    binary = atob(base64 + padding);
  } catch {
    throw new JwtError("Segment could not be base64-decoded.");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Turn one base64url segment back into a UTF-8 string. */
export function base64urlToString(segment: string): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(base64urlToBytes(segment));
}

function parseJsonSegment(segment: string, which: string): Record<string, unknown> {
  let text: string;
  try {
    text = base64urlToString(segment);
  } catch (err) {
    throw new JwtError(`The ${which} isn't valid base64url: ${(err as Error).message}`);
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new JwtError(`The ${which} decoded, but it isn't valid JSON.`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new JwtError(`The ${which} is valid JSON but not a JSON object.`);
  }
  return value as Record<string, unknown>;
}

/**
 * Split a compact JWT and decode its header and payload.
 * Accepts surrounding whitespace and a leading "Bearer " so you can paste an
 * Authorization header straight in.
 */
export function decodeToken(token: string): DecodedToken {
  const trimmed = token.trim().replace(/^Bearer\s+/i, "");
  if (trimmed === "") throw new JwtError("Empty token.");

  const parts = trimmed.split(".");
  if (parts.length !== 3) {
    const kind = parts.length === 5 ? "a JWE (encrypted, 5 parts)" : `${parts.length} part(s)`;
    throw new JwtError(`A signed JWT has 3 dot-separated parts; this has ${kind}.`);
  }
  const [rawHeader, rawPayload, rawSignature] = parts as [string, string, string];
  if (rawHeader === "" || rawPayload === "") {
    throw new JwtError("The header and payload parts can't be empty.");
  }

  return {
    header: parseJsonSegment(rawHeader, "header") as JwtHeader,
    payload: parseJsonSegment(rawPayload, "payload") as JwtPayload,
    parts: { header: rawHeader, payload: rawPayload, signature: rawSignature },
    signingInput: `${rawHeader}.${rawPayload}`,
  };
}
