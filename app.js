/**
 * The browser UI for JWT X-ray. All the real work lives in the engine under
 * lib/ (compiled from src/); this file only moves text between the page and the
 * engine. The engine runs here exactly as it does on the command line.
 */
import { decodeToken, readClaims, inspect, verifyHs, signHs, findWeakSecret, JwtError } from "./lib/index.js";

const $ = (id) => document.getElementById(id);
const tokenEl = $("token");
const errorEl = $("error");
const resultsEl = $("results");

// The forgery and weak-secret samples are fixed strings so they always show the
// same mistake. The healthy sample is built fresh with signHs on each click, so
// it's a genuinely valid, correctly signed token (iat=now, exp 1h out) rather
// than a decorative string with a fake signature — and verifying it against the
// secret below shows a real green match.
const GOOD_SECRET = "jwt-x-ray-demo-signing-key";
const SAMPLES = {
  none: "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsIm5hbWUiOiJBbnlvbmUifQ.",
  weak: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
};

async function makeHealthyToken() {
  const now = Math.floor(Date.now() / 1000);
  return signHs(
    { sub: "42", name: "Tejashvi", role: "user", iat: now, exp: now + 3600 },
    GOOD_SECRET,
  );
}

let current = null; // the last successfully decoded token

function esc(s) {
  return String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
}

// how severe each level is, for the risk meter (0 = safe … 5 = critical)
const SEV_RANK = { clean: 0, info: 1, low: 2, medium: 3, high: 4, critical: 5 };
const VERDICTS = {
  clean: "Decodes cleanly — no structural red flags. (A clean decode still isn't a verified signature.)",
  info: "Decodes fine. A couple of things worth noting below.",
  low: "Minor issues only — nothing urgent, but worth a look.",
  medium: "Some concerns here worth fixing before you ship this.",
  high: "Serious problem found — this token shouldn't be trusted as-is.",
  critical: "Critical flaw — this token can be forged. Do not trust it.",
};
const LABELS = {
  clean: "Healthy", info: "Note", low: "Low risk",
  medium: "Caution", high: "At risk", critical: "Compromised",
};

// paint the raw token in its three colours: header . payload . signature.
// Each span carries a stagger delay (--d) so, under the .reveal class, the
// segments resolve in order like a scan passing through the token's layers.
function renderStrip(raw) {
  const [h = "", p = "", ...rest] = raw.split(".");
  const s = rest.join(".");
  const seg = (cls, text, d) => `<span class="${cls}" style="--d:${d}ms">${text}</span>`;
  const sig = s === ""
    ? seg("t-s t-missing", "(no signature)", 360)
    : seg("t-s", esc(s), 360);
  $("strip").innerHTML =
    seg("t-h", esc(h), 0) + seg("t-dot", ".", 120) + seg("t-p", esc(p), 180)
    + seg("t-dot", ".", 300) + sig;
}

function renderDiagnosis(findings, worst) {
  const sev = findings.length ? worst : "clean";
  const dx = $("diagnosis");
  dx.dataset.sev = sev;
  $("dx-badge").textContent = LABELS[sev];
  const count = findings.length;
  const summary = count
    ? ` (${count} finding${count === 1 ? "" : "s"})`
    : "";
  $("dx-verdict").textContent = VERDICTS[sev] + summary;
  const lit = SEV_RANK[sev] ?? 0;
  $("dx-gauge").innerHTML = Array.from({ length: 5 }, (_, i) =>
    `<i class="${i < lit ? "on" : ""}" style="--d:${i * 70}ms"></i>`).join("");
}

// Replay the scan beam over the input AND the staggered reveal of the results.
// Called only on sample/build/first-decode, so typing doesn't re-trigger it.
function playScan() {
  const w = document.querySelector(".ta-wrap");
  if (w) {
    w.classList.remove("scanning");
    void w.offsetWidth; // restart the animation
    w.classList.add("scanning");
  }
  resultsEl.classList.remove("reveal");
  void resultsEl.offsetWidth;
  resultsEl.classList.add("reveal");
}

function render() {
  const raw = tokenEl.value.trim();
  if (raw === "") {
    resultsEl.hidden = true;
    errorEl.hidden = true;
    current = null;
    return;
  }
  try {
    current = decodeToken(raw);
  } catch (err) {
    current = null;
    resultsEl.hidden = true;
    errorEl.hidden = false;
    errorEl.textContent = err instanceof JwtError ? err.message : String(err);
    return;
  }

  errorEl.hidden = true;
  const firstReveal = resultsEl.hidden;
  resultsEl.hidden = false;

  renderStrip(raw);
  $("header").textContent = JSON.stringify(current.header, null, 2);

  const claims = readClaims(current.payload);
  $("claims").innerHTML = claims.length
    ? claims.map((c, i) => `
        <div class="claim" style="--d:${i * 55}ms">
          <span class="claim-k">${esc(c.label)}</span>
          <span class="claim-v">${esc(c.display)}</span>
          ${c.note ? `<span class="claim-note">${esc(c.note)}</span>` : ""}
        </div>`).join("")
    : `<p class="muted">No claims in the payload.</p>`;

  const { findings, worst } = inspect(current);
  renderDiagnosis(findings, worst);
  const worstEl = $("worst");
  worstEl.textContent = findings.length ? worst : "clean";
  worstEl.dataset.sev = findings.length ? worst : "info";
  $("findings").innerHTML = findings.length
    ? findings.map((f, i) => `
        <div class="finding" data-sev="${f.severity}" style="--d:${i * 85}ms">
          <span class="sev">${f.severity}</span>
          <div>
            <p class="finding-title">${esc(f.title)}</p>
            <p class="finding-detail">${esc(f.detail)}</p>
          </div>
        </div>`).join("")
    : `<p class="muted">Nothing of note. (A clean decode isn't the same as a verified signature — check that below.)</p>`;

  // reset the signature panel for the new token
  $("secret").value = "";
  $("sig-result").hidden = true;

  if (firstReveal) playScan();
}

function showSig(html, kind) {
  const el = $("sig-result");
  el.hidden = false;
  el.className = `sig-result ${kind}`;
  el.innerHTML = html;
}

$("verify").addEventListener("click", async () => {
  if (!current) return;
  const secret = $("secret").value;
  const r = await verifyHs(current, secret);
  showSig(esc(r.reason), r.valid ? "ok" : "bad");
});

$("crack").addEventListener("click", async () => {
  if (!current) return;
  showSig("Trying common secrets…", "muted");
  const hit = await findWeakSecret(current);
  if (hit === null) {
    showSig("No common secret matched. (This only tries a short built-in list of well-known defaults.)", "muted");
  } else {
    showSig(`Signed with the guessable secret <strong>${esc(hit)}</strong>. Anyone could forge tokens — change this key.`, "bad");
  }
});

// Beginner builder: make a real HS256 token from a few fields, then inspect it.
$("b-build").addEventListener("click", async () => {
  const name = $("b-name").value.trim();
  const role = $("b-role").value.trim();
  const secret = $("b-secret").value;
  const now = Math.floor(Date.now() / 1000);
  const payload = { sub: "1", iat: now };
  if (name) payload.name = name;
  if (role) payload.role = role;
  const offset = Number($("b-exp").value);
  if (offset !== 0) payload.exp = now + offset; // 0 = "never" → no exp claim

  const token = await signHs(payload, secret);
  tokenEl.value = token;
  render();
  playScan();
  resultsEl.scrollIntoView({ behavior: "smooth", block: "start" });
});

for (const btn of document.querySelectorAll("[data-sample]")) {
  btn.addEventListener("click", async () => {
    const kind = btn.dataset.sample;
    tokenEl.value = kind === "good" ? await makeHealthyToken() : SAMPLES[kind];
    render();
    playScan();
    // let people confirm the healthy token's signature is real, not decorative
    if (kind === "good") $("secret").value = GOOD_SECRET;
  });
}
$("clear").addEventListener("click", () => { tokenEl.value = ""; render(); tokenEl.focus(); });
tokenEl.addEventListener("input", render);
