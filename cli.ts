#!/usr/bin/env node
/**
 * JWT X-ray on the command line.
 *
 *   jwt-x-ray <token>              decode and inspect a token
 *   echo "$TOKEN" | jwt-x-ray -    read the token from stdin
 *   jwt-x-ray <token> --secret s   also check an HS* signature against secret s
 *   jwt-x-ray <token> --crack      try a list of common secrets
 *   jwt-x-ray <token> --json       machine-readable output
 *   jwt-x-ray <token> --min high   exit non-zero if a finding is this bad or worse
 *
 * The --min flag makes it useful in CI: fail a pipeline when a token in a fixture
 * or a config has slipped to an unsafe setting.
 */

import { readClaims } from "./src/claims.js";
import { inspect, type Severity } from "./src/checks.js";
import { decodeToken, JwtError } from "./src/decode.js";
import { findWeakSecret, verifyHs } from "./src/verify.js";

const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: string, s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = (s: string) => paint("1", s);
const dim = (s: string) => paint("2", s);
const SEVERITY_COLOR: Record<Severity, string> = { critical: "41;97", high: "31", medium: "33", low: "36", info: "2" };

function readStdin(): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf-8");
    process.stdin.on("data", (chunk: string) => (data += chunk));
    process.stdin.on("end", () => resolve(data));
  });
}

interface Args {
  token?: string;
  fromStdin: boolean;
  secret?: string;
  crack: boolean;
  json: boolean;
  min?: Severity;
  help: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = { fromStdin: false, crack: false, json: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--secret") args.secret = argv[++i];
    else if (a === "--crack") args.crack = true;
    else if (a === "--json") args.json = true;
    else if (a === "--min") args.min = argv[++i] as Severity;
    else if (a === "--help" || a === "-h") args.help = true;
    else if (a === "-") args.fromStdin = true;
    else if (!a.startsWith("-") && args.token === undefined) args.token = a;
  }
  return args;
}

const HELP = `jwt-x-ray — decode, inspect and verify a JSON Web Token

Usage:
  jwt-x-ray <token> [options]
  echo "<token>" | jwt-x-ray -

Options:
  --secret <s>   check an HS256/384/512 signature against secret s
  --crack        try a built-in list of common/default secrets
  --json         output JSON instead of a report
  --min <sev>    exit 1 if the worst finding is >= sev (info|low|medium|high|critical)
  -h, --help     show this help

Nothing is sent anywhere; the token is processed locally.`;

async function main(): Promise<number> {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(HELP);
    return 0;
  }

  let raw = args.token;
  if (args.fromStdin || raw === undefined) raw = (await readStdin()).trim() || raw;
  if (!raw) {
    console.error("No token given. Pass one as an argument or pipe it in. See --help.");
    return 2;
  }

  let decoded;
  try {
    decoded = decodeToken(raw);
  } catch (err) {
    if (err instanceof JwtError) {
      if (args.json) console.log(JSON.stringify({ ok: false, error: err.message }, null, 2));
      else console.error(`Not a token I can read: ${err.message}`);
      return 2;
    }
    throw err;
  }

  const claims = readClaims(decoded.payload);
  const { findings, worst } = inspect(decoded);

  let signature: { checked: boolean; valid?: boolean; reason?: string; weakSecret?: string | null } = { checked: false };
  if (args.secret !== undefined) {
    const r = await verifyHs(decoded, args.secret);
    signature = { checked: true, valid: r.valid, reason: r.reason };
  }
  if (args.crack) {
    signature.weakSecret = await findWeakSecret(decoded);
  }

  if (args.json) {
    console.log(JSON.stringify({ ok: true, header: decoded.header, payload: decoded.payload, findings, worst, signature }, null, 2));
  } else {
    printReport(decoded.header, claims, findings, worst, signature);
  }

  if (args.min && SEVERITY_RANK[worst] >= SEVERITY_RANK[args.min]) return 1;
  return 0;
}

function printReport(
  header: object,
  claims: ReturnType<typeof readClaims>,
  findings: ReturnType<typeof inspect>["findings"],
  worst: Severity,
  signature: { checked: boolean; valid?: boolean; reason?: string; weakSecret?: string | null },
): void {
  console.log(bold("\nHeader"));
  console.log("  " + JSON.stringify(header));

  console.log(bold("\nClaims"));
  if (claims.length === 0) console.log(dim("  (none)"));
  for (const c of claims) {
    console.log(`  ${bold(c.label)}: ${c.display}`);
    if (c.note) console.log(dim(`    ${c.note}`));
  }

  console.log(bold("\nFindings"));
  if (findings.length === 0) console.log("  Nothing of note.");
  for (const f of findings) {
    const tag = paint(SEVERITY_COLOR[f.severity], ` ${f.severity.toUpperCase()} `);
    console.log(`  ${tag} ${bold(f.title)}`);
    console.log(dim(`      ${f.detail}`));
  }

  if (signature.checked || signature.weakSecret !== undefined) {
    console.log(bold("\nSignature"));
    if (signature.checked) {
      console.log(`  ${signature.valid ? paint("32", "VALID") : paint("31", "INVALID")} — ${signature.reason}`);
    }
    if (signature.weakSecret !== undefined) {
      console.log(signature.weakSecret
        ? `  ${paint("41;97", " WEAK SECRET ")} signed with "${signature.weakSecret}" — change this key.`
        : "  No common secret matched.");
    }
  }

  console.log(dim(`\nWorst finding: ${worst}.\n`));
}

main().then((code) => { process.exitCode = code; }, (err) => {
  console.error(err);
  process.exitCode = 1;
});
