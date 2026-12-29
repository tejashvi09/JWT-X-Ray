/**
 * The browser UI for JWT X-ray. All the real work lives in the engine under
 * lib/ (compiled from src/); this file only moves text between the page and the
 * engine. The engine runs here exactly as it does on the command line.
 */
import { decodeToken, readClaims, inspect, verifyHs, findWeakSecret, JwtError } from "./lib/index.js";

const $ = (id) => document.getElementById(id);
const tokenEl = $("token");
const errorEl = $("error");
const resultsEl = $("results");

const SAMPLES = {
  none: "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsIm5hbWUiOiJBbnlvbmUifQ.",
  weak: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  good: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsIm5hbWUiOiJUZWphc2h2aSIsImlhdCI6MTc2NzIyNTYwMCwiZXhwIjoxNzY3MjI5MjAwfQ.v3rYrE4lL00kiNgS1gnatur3xampl3xxxxxxxxxxxxx",
};

let current = null; // the last successfully decoded token

function esc(s) {
  return String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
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
  resultsEl.hidden = false;

  $("header").textContent = JSON.stringify(current.header, null, 2);

  const claims = readClaims(current.payload);
  $("claims").innerHTML = claims.length
    ? claims.map((c) => `
        <div class="claim">
          <span class="claim-k">${esc(c.label)}</span>
          <span class="claim-v">${esc(c.display)}</span>
          ${c.note ? `<span class="claim-note">${esc(c.note)}</span>` : ""}
        </div>`).join("")
    : `<p class="muted">No claims in the payload.</p>`;

  const { findings, worst } = inspect(current);
  const worstEl = $("worst");
  worstEl.textContent = findings.length ? worst : "clean";
  worstEl.dataset.sev = findings.length ? worst : "info";
  $("findings").innerHTML = findings.length
    ? findings.map((f) => `
        <div class="finding" data-sev="${f.severity}">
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

for (const btn of document.querySelectorAll("[data-sample]")) {
  btn.addEventListener("click", () => { tokenEl.value = SAMPLES[btn.dataset.sample]; render(); });
}
$("clear").addEventListener("click", () => { tokenEl.value = ""; render(); tokenEl.focus(); });
tokenEl.addEventListener("input", render);
