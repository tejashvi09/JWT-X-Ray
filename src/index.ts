/** JWT X-ray — public API. Decode, read, inspect and verify JSON Web Tokens. */

export { decodeToken, base64urlToString, base64urlToBytes, JwtError } from "./decode.js";
export type { DecodedToken, JwtHeader, JwtPayload } from "./decode.js";

export { readClaims, relativeTime } from "./claims.js";
export type { ClaimReading } from "./claims.js";

export { inspect } from "./checks.js";
export type { Finding, Inspection, Severity } from "./checks.js";

export { verifyHs, signHs, findWeakSecret, COMMON_SECRETS } from "./verify.js";
export type { VerifyResult, SignOptions } from "./verify.js";
