/**
 * Reading the claims inside a token's payload and saying, in plain words, what
 * each one means. The registered claim names come from RFC 7519. The three time
 * claims (exp, nbf, iat) are the ones most worth turning into real dates and
 * checking against the clock, so a human can see at a glance whether a token is
 * still alive.
 */

import type { JwtPayload } from "./decode.js";

export interface ClaimReading {
  key: string;
  /** A friendly name for the claim. */
  label: string;
  value: unknown;
  /** The value formatted for a person to read (dates for time claims). */
  display: string;
  /** A plain-English note about what it means or whether it's a problem. */
  note?: string;
}

const LABELS: Record<string, string> = {
  iss: "Issuer",
  sub: "Subject",
  aud: "Audience",
  exp: "Expires at",
  nbf: "Not valid before",
  iat: "Issued at",
  jti: "Token ID",
};

const SECONDS = {
  minute: 60,
  hour: 3600,
  day: 86400,
};

/** "in 3 days", "5 minutes ago", "just now". */
export function relativeTime(targetSec: number, nowSec: number): string {
  const diff = targetSec - nowSec;
  const ahead = diff > 0; // exactly-now counts as "just now", not the future
  const abs = Math.abs(diff);
  let text: string;
  if (abs < 45) text = "a few seconds";
  else if (abs < 90) text = "a minute";
  else if (abs < 45 * SECONDS.minute) text = `${Math.round(abs / SECONDS.minute)} minutes`;
  else if (abs < 90 * SECONDS.minute) text = "an hour";
  else if (abs < 36 * SECONDS.hour) text = `${Math.round(abs / SECONDS.hour)} hours`;
  else text = `${Math.round(abs / SECONDS.day)} days`;
  if (abs < 45) return ahead ? "in a few seconds" : "just now";
  return ahead ? `in ${text}` : `${text} ago`;
}

function formatTimeClaim(value: unknown, nowSec: number): { display: string; note?: string } {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return { display: String(value), note: "This should be a number of seconds since 1970, but it isn't." };
  }
  // A value that looks like milliseconds is a common bug: JWT times are seconds.
  const looksLikeMillis = value > 1e12;
  const asDate = new Date((looksLikeMillis ? value : value * 1000)).toISOString();
  const note = looksLikeMillis
    ? "This looks like milliseconds. JWT times are counted in seconds, so a library may read this as a date far in the future."
    : undefined;
  return { display: asDate, note };
}

/** Read every claim in the payload into a list of plain-English readings. */
export function readClaims(payload: JwtPayload, nowMs: number = Date.now()): ClaimReading[] {
  const nowSec = Math.floor(nowMs / 1000);
  const readings: ClaimReading[] = [];

  for (const [key, value] of Object.entries(payload)) {
    const label = LABELS[key] ?? key;

    if (key === "exp" || key === "nbf" || key === "iat") {
      const { display, note } = formatTimeClaim(value, nowSec);
      let status = note;
      if (!note && typeof value === "number") {
        if (key === "exp") {
          status = value <= nowSec
            ? `Expired ${relativeTime(value, nowSec)}. A server that checks exp will reject this.`
            : `Still valid; expires ${relativeTime(value, nowSec)}.`;
        } else if (key === "nbf") {
          status = value > nowSec
            ? `Not usable yet; becomes valid ${relativeTime(value, nowSec)}.`
            : `In effect since ${relativeTime(value, nowSec)}.`;
        } else {
          status = value > nowSec + 60
            ? "Issued in the future. The signer's clock may be wrong."
            : `Issued ${relativeTime(value, nowSec)}.`;
        }
      }
      readings.push({ key, label, value, display, note: status });
      continue;
    }

    const display = typeof value === "object" ? JSON.stringify(value) : String(value);
    readings.push({ key, label, value, display });
  }

  return readings;
}
