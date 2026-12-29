# JWT X-ray

> **Build #002 of [100 Builds](https://tejashvitiwari.com/builds/)**: one working project every weekday.

**Decode a JSON Web Token, read what's inside it in plain English, and find out whether it can be trusted.**

> Work in progress. This README is filled in as the build comes together.

## What it does

- Decodes a token's header and payload without needing the secret.
- Explains each standard claim (`exp`, `iat`, `nbf`, `iss`, `aud`, …) in plain words.
- Flags the classic mistakes that make a token unsafe to accept.
- Verifies an HS256 signature when you give it the secret.

## Why

A JSON Web Token is a signed note the server hands to your browser: "this person is logged in as Tejashvi, until 5pm." The signature is what stops someone editing the note. Most JWT problems come not from broken cryptography but from servers that forget to check the signature properly. JWT X-ray shows what a token says and points at those mistakes.

## License

MIT. See [LICENSE](LICENSE).
