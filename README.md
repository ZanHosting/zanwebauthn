# zanwebauthn

`zanwebauthn` is a PHP library for server-side WebAuthn passkey registration and authentication, bundled with a strict CBOR decoder (`CborReader`). Use it in PHP applications that let users register and sign in with passkeys or hardware security keys, including post-quantum ML-DSA passkeys.

## Installation

```sh
composer require zanhosting/zanwebauthn
```

Requires PHP 8.5 or newer with the extensions `ctype`, `filter`, `hash`, `json`, `mbstring`, `openssl`, and `sodium`. Verifying ML-DSA passkeys also requires OpenSSL 3.5 or newer.

## Usage

### Registering a passkey

```php
use ZanHosting\ZanWebAuthn\ZanWebAuthn;
use ZanHosting\ZanWebAuthn\_dto\CreatedPasskey;
use ZanHosting\ZanWebAuthn\_enum\UserVer;

$webauthn = new ZanWebAuthn(
    rpId: 'example.com',
    origin: 'https://example.com',
    rpName: 'Example App',
);

$challenge = ZanWebAuthn::genChallenge();
$options = $webauthn->genCreationOptions(
    challengeBytes: $challenge,
    userId: 'user-123',
    username: 'alice@example.com',
    userDisplayName: 'Alice',
    userVer: UserVer::PREFERRED,
);

// After receiving the decoded JSON response from navigator.credentials.create():
$result = $webauthn->verifyCreationResponse(
    attestationResponse: $payload,
    storedChallenge: $challenge, // raw binary bytes from genChallenge()
);

if ($result instanceof CreatedPasskey) {
    // Store $result->credentialId, $result->algoInt, $result->publicKeyBits,
    // $result->aaguid, $result->signCount, and $result->userVerified.
    // Note: publicKeyBits is not PEM-encoded, and algoInt is this package's
    // internal identifier (see below), not a COSE ID. Store both values and
    // pass them unchanged to verifyRequestResponse().
}
```

### Verifying a passkey assertion

```php
use ZanHosting\ZanWebAuthn\ZanWebAuthn;
use ZanHosting\ZanWebAuthn\_dto\PresentedCredential;
use ZanHosting\ZanWebAuthn\_dto\VerifiedAssertion;
use ZanHosting\ZanWebAuthn\_enum\UserVer;

$webauthn = new ZanWebAuthn(
    rpId: 'example.com',
    origin: 'https://example.com',
    rpName: 'Example App',
);

$options = $webauthn->genRequestOptions(
    challengeBytes: $challenge,
    storedCredentialIds: [$storedCredentialId],
    userVer: UserVer::PREFERRED,
);

// After receiving the decoded JSON response from navigator.credentials.get():
$presented = $webauthn->requestResponsePreChecks(attestationResponse: $payload);
if ($presented instanceof PresentedCredential) {
    // Look up the stored passkey by $presented->credentialId.
    $assertion = $webauthn->verifyRequestResponse(
        storedChallenge: $challenge, // raw binary bytes from genChallenge()
        storedPubKeyBits: $storedPublicKeyBits,
        storedSignCount: $storedSignCount,
        storedAlgoInt: $storedAlgoInt,
        userVer: UserVer::PREFERRED,
    );
    if ($assertion instanceof VerifiedAssertion) {
        // Update stored sign count to $assertion->newSignCount.
    }
}
```

## Browser payload format

Pass the posted JSON decoded as an associative array (`json_decode($body, true)`) as `$payload` to `verifyCreationResponse()` and `requestResponsePreChecks()`. Every binary field should be base64url-encoded text.

For registration (`navigator.credentials.create()`):

```json
{
  "id": "…", "rawId": "…", "type": "public-key",
  "response": { "clientDataJSON": "…", "attestationObject": "…" }
}
```

For sign-in (`navigator.credentials.get()`):

```json
{
  "id": "…", "rawId": "…", "type": "public-key",
  "response": { "clientDataJSON": "…", "authenticatorData": "…", "signature": "…", "userHandle": "…" }
}
```

`userHandle` is `null` if the authenticator didn't return one. Below is a minimal browser helper that takes the JSON options from `genCreationOptions()` or `genRequestOptions()` and returns the object to post back to your server:

```js
const toBytes = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const toText = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Registration: pass the JSON-encoded array returned by genCreationOptions().
async function register(options) {
  options.challenge = toBytes(options.challenge);
  options.user.id = toBytes(options.user.id);
  for (const c of options.excludeCredentials) c.id = toBytes(c.id);
  const credential = await navigator.credentials.create({ publicKey: options });
  return {
    id: credential.id, rawId: toText(credential.rawId), type: credential.type,
    response: {
      clientDataJSON: toText(credential.response.clientDataJSON),
      attestationObject: toText(credential.response.attestationObject),
    },
  };
}

// Sign-in: pass the JSON-encoded array returned by genRequestOptions().
async function signIn(options) {
  options.challenge = toBytes(options.challenge);
  for (const c of options.allowCredentials ?? []) c.id = toBytes(c.id);
  const credential = await navigator.credentials.get({ publicKey: options });
  const handle = credential.response.userHandle;
  return {
    id: credential.id, rawId: toText(credential.rawId), type: credential.type,
    response: {
      clientDataJSON: toText(credential.response.clientDataJSON),
      authenticatorData: toText(credential.response.authenticatorData),
      signature: toText(credential.response.signature),
      userHandle: handle ? toText(handle) : null,
    },
  };
}
```

Post the returned object as JSON (`fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })`). `genCreationOptions()` accepts the user ID as a string and encodes it as base64url in `user.id`, and the authenticator returns those same bytes as `userHandle` during sign-in.

## Algorithms

When registering a new passkey, `genCreationOptions()` lists these algorithms in `pubKeyCredParams` in order of preference, and the authenticator creates the first one it supports:

| Order | Algorithm | COSE ID | Offered |
|---:|---|---:|---|
| 1 | ML-DSA-44 | -48 | only with `mlDsaAccepted: true` |
| 2 | ML-DSA-65 | -49 | only with `mlDsaAccepted: true` |
| 3 | ML-DSA-87 | -50 | only with `mlDsaAccepted: true` |
| 4 | ES384 | -35 | always |
| 5 | Ed25519 (offered as EdDSA) | -8 | always |
| 6 | ES256 | -7 | always |
| 7 | RS256 | -257 | always |

- `mlDsaAccepted` is the constructor's fourth parameter and defaults to `false`. ML-DSA (RFC 9964) produces larger public keys (1,312 bytes for ML-DSA-44 and 2,592 bytes for ML-DSA-87) and requires OpenSSL 3.5 or newer for verification.
- New RSA passkeys must have a modulus of at least 2048 bits and an odd public exponent of at least 65537; weaker keys are rejected with a `WebAuthnFailure`.
- Previously stored passkeys are always verified with their stored algorithm, regardless of how `mlDsaAccepted` is set.

## `algoInt`

`CreatedPasskey::$algoInt` stores this package's own numeric identifier for the algorithm (matching `zancrypto`'s `Algo` enum) rather than the COSE ID shown in the table above: EdDSA is 10, ES256 is 20, ES384 is 21, RS256 is 30, and ML-DSA-44, ML-DSA-65, and ML-DSA-87 are 44, 65, and 87. Store this integer unchanged, pass it back to `verifyRequestResponse()` as `storedAlgoInt`, and don't compare it against COSE IDs.

## Notes

- `verifyRequestResponse()` reads state retained by `requestResponsePreChecks()`, so call both methods on the same `ZanWebAuthn` instance in that order. Calling `verifyRequestResponse()` first returns a `WebAuthnFailure`.
- Verification methods return a `WebAuthnFailure` with a `reason` instead of throwing exceptions.
- `verifyRequestResponse()` has no default value for `userVer`, so pass it as a named argument (`userVer: …`), as shown in the example.
- Passing `UserVer::REQUIRED` causes `verifyRequestResponse()` to reject assertions where the authenticator didn't verify the user. Use `UserVer::REQUIRED` in both `genRequestOptions()` and `verifyRequestResponse()` when a passkey is the sole authentication factor; use `PREFERRED` when it serves as a second factor.
- A sign count that doesn't increase is rejected, unless both the stored count and the authenticator's reported count are 0.

## Main components

- `ZanWebAuthn`: Generates challenges (`genChallenge()`), builds browser registration and sign-in options (`genCreationOptions()` and `genRequestOptions()`), and verifies attestation (`verifyCreationResponse()`) and assertion (`requestResponsePreChecks()` and `verifyRequestResponse()`) responses.
- `CborReader`: Strictly decodes CBOR byte strings and returns `CborMalformed` on invalid input.
- `_dto\CreatedPasskey` (`credentialId`, `algoInt`, `publicKeyBits`, `aaguid`, `signCount`, and `userVerified`), `_dto\PresentedCredential`, `_dto\VerifiedAssertion`, `_dto\WebAuthnFailure`, and `_dto\CborMalformed`: Value objects representing verification outcomes and failures.
- `_enum\UserVer`: Enum representing user verification preferences (`DISCOURAGED`, `PREFERRED`, and `REQUIRED`).

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
