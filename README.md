# JWT X-ray

> **Build #002 of [100 Builds](https://tejashvitiwari.com/builds/)**: one working project every weekday.

[![tests](https://github.com/tejashvi09/jwt-x-ray/actions/workflows/test.yml/badge.svg)](https://github.com/tejashvi09/jwt-x-ray/actions/workflows/test.yml)

**Decode a JSON Web Token, read what's inside it in plain English, and find out whether it can be trusted.**

**[Try it live →](https://tejashvi09.github.io/jwt-x-ray/)** It runs entirely in your browser. Nothing you paste is sent anywhere.

![JWT X-ray inspecting a token: the decoded header and claims, a findings list, and a weak-secret warning](images/screenshot.jpg)

## Why

A JSON Web Token is a signed note the server hands your browser: *"this person is logged in as Tejashvi, until 5pm."* Two things about it surprise people:

- **It isn't secret.** A JWT is signed, not encrypted. Anyone holding it can read every claim inside — so a password or an API key in the payload is exposed, not hidden.
- **The signature is the whole point.** It's what stops someone editing the note from "role: user" to "role: admin". Almost every real JWT incident comes not from broken cryptography but from a server that checks the signature carelessly, or not at all.

JWT X-ray shows what a token says, and points at exactly those mistakes.

## What it checks

Every check reads the token only — no secret needed.

| Finding | Severity | What it means |
|---|---|---|
| `alg: none` | critical | The token is unsigned. A server that honours it accepts anything anyone writes. |
| Missing `alg` | high | A verifier has to guess how to check the signature. |
| Empty signature with a real `alg` | high | Promises a signed token but has nothing to verify. |
| Asymmetric algorithm (RS/ES/PS/EdDSA) | medium | Warns about the RS→HS **key-confusion** attack; pin the algorithm when verifying. |
| Unusual algorithm | medium | Not a standard JWA algorithm — confirm your library really supports it. |
| Secret or personal data in the payload | medium | The payload is readable by anyone; passwords and keys don't belong there. |
| No `exp` | medium | The token never expires on its own. |
| Over-long lifetime | low | A wide window if the token is stolen. |
| `nbf`/`iat` in the future, times in milliseconds | low | Clock skew, or seconds-vs-milliseconds bugs. |
| `kid` present, unusual `typ` | info | Notes worth a glance (`kid` can be an injection point). |

It also turns `exp`, `nbf` and `iat` into real dates and tells you, in words, whether the token is live, expired, or not valid yet.

### Signature and weak secrets

Give it the secret and it verifies an **HS256/384/512** signature (with a constant-time compare). Or ask it to try a built-in list of common and default secrets — including the `your-256-bit-secret` default from jwt.io — so you can catch a guessable signing key in your own tokens before someone else does.

## Command line

No install needed — run it straight from npm:

```bash
npx jwt-x-ray <token>                 # decode and inspect
echo "$TOKEN" | npx jwt-x-ray -       # read from stdin
npx jwt-x-ray <token> --secret s      # also check an HS signature
npx jwt-x-ray <token> --crack         # try common secrets
npx jwt-x-ray <token> --json          # machine-readable output
```

Or install it, as a global command or a project dev dependency:

```bash
npm install -g jwt-x-ray    # then: jwt-x-ray <token>
npm install -D jwt-x-ray    # for use in CI (see below)
```

### Use it as a library

```js
import { decodeToken, inspect, verifyHs, signHs } from "jwt-x-ray";

const token = decodeToken(raw);
const { findings, worst } = inspect(token);
```

### Fail a pipeline on an unsafe token

`--min <severity>` exits non-zero when the worst finding is that bad or worse, so a token that has slipped to an unsafe setting can break the build:

```yaml
- run: npx jwt-x-ray "$TEST_TOKEN" --min high
```

## How it works

The engine ([`src/`](src)) is plain TypeScript with no page code and no network code: a token goes in, a report comes out. Signature checking uses the Web Crypto API, which is built into both Node and browsers. Because of that, the **same engine runs in three places** — the command line, the web page, and the tests — with nothing faked.

The browser build is committed to [`lib/`](lib) so GitHub Pages serves the page with no build step (`npm run build:web` regenerates it).

## Tests

```bash
npm test
```

31 tests on Node's built-in runner, covering decoding, claim reading, every finding, and signature verification against the canonical jwt.io token.

## What I learned

- **A JWT hides nothing.** The base64url "gibberish" is just reversible encoding. The only thing protecting a token is the signature, so "can I read it?" and "can I trust it?" are completely different questions.
- **The dangerous bugs live in the verifier, not the token.** `alg: none` and RS→HS key confusion are both really the same mistake: trusting the token to say how it should be checked. The safe move is for the server to decide the algorithm, not the attacker.
- **One pure engine pays off twice.** With no DOM or Node specifics in the core, the CLI, the web app and the tests all share it — and Web Crypto meant even the signature code didn't need two versions.

## License

MIT. See [LICENSE](LICENSE).
