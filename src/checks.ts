/**
 * Inspecting a decoded token for the mistakes that make JWTs unsafe. None of
 * these checks need the secret: they read the header and payload and report what
 * a careless server would get wrong. Most real JWT incidents come from the
 * server trusting a token it shouldn't, not from broken maths, so that's what
 * these findings are about.
 */

import type { DecodedToken } from "./decode.js";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  /** A plain-English explanation of the risk. */
  detail: string;
  /** The header or payload field this is about, if any. */
  field?: string;
}

export interface Inspection {
  findings: Finding[];
  /** The worst severity seen, or "info" if nothing of note. */
  worst: Severity;
}

const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];

/** Algorithms a well-behaved verifier is likely to support. */
const KNOWN_ALGS = new Set([
  "HS256", "HS384", "HS512",
  "RS256", "RS384", "RS512",
  "ES256", "ES384", "ES512",
  "PS256", "PS384", "PS512",
  "EdDSA",
]);

const ASYMMETRIC = /^(RS|ES|PS)|^EdDSA$/;

/** Payload keys that shouldn't live in a token anyone can read. */
const SENSITIVE_KEYS = [
  "password", "passwd", "pwd", "secret", "api_key", "apikey",
  "access_key", "private_key", "ssn", "credit_card", "card_number", "cvv", "pin",
];

const DAY = 86400;

function worstOf(findings: Finding[]): Severity {
  let worst: Severity = "info";
  for (const f of findings) {
    if (SEVERITY_ORDER.indexOf(f.severity) > SEVERITY_ORDER.indexOf(worst)) worst = f.severity;
  }
  return worst;
}

/** Run every check against a decoded token. `nowMs` is injectable for tests. */
export function inspect(token: DecodedToken, nowMs: number = Date.now()): Inspection {
  const findings: Finding[] = [];
  const add = (f: Finding) => findings.push(f);
  const { header, payload, parts } = token;
  const alg = typeof header.alg === "string" ? header.alg : undefined;
  const nowSec = Math.floor(nowMs / 1000);

  // --- The header's algorithm ---------------------------------------------
  if (alg === undefined) {
    add({
      id: "alg-missing", severity: "high", field: "alg",
      title: "No algorithm in the header",
      detail: "Without an alg, a verifier has to guess how to check the signature. A good library refuses; a lax one may accept the token unchecked.",
    });
  } else if (alg.toLowerCase() === "none") {
    add({
      id: "alg-none", severity: "critical", field: "alg",
      title: 'Algorithm is "none" — the token is unsigned',
      detail: 'alg:none means there is no signature to check. A server that honours it will accept a token anyone can write, so you could set sub or role to anything. Verifiers must reject "none" unless they explicitly asked for an unsigned token.',
    });
  } else if (!KNOWN_ALGS.has(alg)) {
    add({
      id: "alg-unknown", severity: "medium", field: "alg",
      title: `Unusual algorithm "${alg}"`,
      detail: "This isn't one of the standard JWA algorithms. Check it's deliberate and that your library actually supports it, rather than falling back to something weaker.",
    });
  } else if (ASYMMETRIC.test(alg)) {
    add({
      id: "alg-confusion-surface", severity: "medium", field: "alg",
      title: `Asymmetric algorithm (${alg}) — watch for key confusion`,
      detail: "With RS/ES/PS/EdDSA the server verifies with a public key. If it instead verifies with an algorithm-agnostic call, an attacker can re-sign the token with HS256 using that public key as the HMAC secret. Pin the expected algorithm when verifying.",
    });
  }

  // --- The signature segment ----------------------------------------------
  if (alg && alg.toLowerCase() !== "none" && parts.signature === "") {
    add({
      id: "signature-empty", severity: "high", field: "signature",
      title: "Signature is empty but the algorithm isn't \"none\"",
      detail: "The header promises a signed token, but there's nothing to verify. Some libraries have, in the past, treated an empty signature as valid. Any verifier should reject this.",
    });
  }

  // --- Expiry and the time claims -----------------------------------------
  const exp = typeof payload.exp === "number" ? payload.exp : undefined;
  const iat = typeof payload.iat === "number" ? payload.iat : undefined;
  const nbf = typeof payload.nbf === "number" ? payload.nbf : undefined;

  if (exp === undefined) {
    add({
      id: "exp-missing", severity: "medium", field: "exp",
      title: "No expiry (exp)",
      detail: "This token never expires on its own. If it leaks, it's useful forever. Give access tokens a short life and refresh them.",
    });
  } else if (exp <= nowSec) {
    add({
      id: "exp-past", severity: "info", field: "exp",
      title: "Already expired",
      detail: "A server that checks exp will reject this token. If it's still being accepted somewhere, that server isn't checking expiry.",
    });
  } else if (iat !== undefined && exp - iat > 30 * DAY) {
    add({
      id: "exp-long", severity: "low", field: "exp",
      title: "Very long lifetime",
      detail: `This token lives about ${Math.round((exp - iat) / DAY)} days. Long-lived access tokens widen the window if one is stolen.`,
    });
  }

  if (nbf !== undefined && nbf > nowSec + 60) {
    add({
      id: "nbf-future", severity: "low", field: "nbf",
      title: "Not valid yet (nbf in the future)",
      detail: "The token asks to be rejected until a future moment. If that's unexpected, the signer's clock may be wrong.",
    });
  }
  if (iat !== undefined && iat > nowSec + 60) {
    add({
      id: "iat-future", severity: "low", field: "iat",
      title: "Issued in the future (iat)",
      detail: "The issued-at time is ahead of now, which usually means a clock is out of sync between services.",
    });
  }
  for (const key of ["exp", "iat", "nbf"] as const) {
    const v = payload[key];
    if (typeof v === "number" && v > 1e12) {
      add({
        id: `${key}-millis`, severity: "low", field: key,
        title: `${key} looks like milliseconds`,
        detail: `JWT times are seconds since 1970. ${key} here is large enough to be a millisecond value, which a library will read as a date far in the future.`,
      });
    }
  }

  // --- Secrets and personal data hiding in the payload --------------------
  for (const key of Object.keys(payload)) {
    if (SENSITIVE_KEYS.includes(key.toLowerCase())) {
      add({
        id: `sensitive-${key.toLowerCase()}`, severity: "medium", field: key,
        title: `Sensitive field "${key}" in the payload`,
        detail: "A JWT is signed, not encrypted. Anyone with the token can read every claim, so passwords, keys and personal data don't belong here.",
      });
    }
  }

  // --- Informational notes -------------------------------------------------
  if (typeof header.kid === "string") {
    add({
      id: "kid-present", severity: "info", field: "kid",
      title: "Has a key id (kid)",
      detail: "kid picks which key verifies the token. If the server builds a file path or a database query from it, it can become an injection point. Treat it as untrusted input.",
    });
  }
  if (header.typ !== undefined && String(header.typ).toUpperCase() !== "JWT") {
    add({
      id: "typ-unusual", severity: "info", field: "typ",
      title: `Header typ is "${header.typ}"`,
      detail: "Most JWTs set typ to \"JWT\". A different value can be deliberate (for example \"at+jwt\"), so just confirm it's expected.",
    });
  }

  return { findings, worst: worstOf(findings) };
}
