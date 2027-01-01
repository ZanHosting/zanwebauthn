<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn;

use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\JoseEcdsa;
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanCrypto\SodiumUtils;
use ZanHosting\ZanCrypto\SubjectPublicKeyInfo;
use ZanHosting\ZanUtils\ZanUtils;
use ZanHosting\ZanWebAuthn\_dto\CborMalformed;
use ZanHosting\ZanWebAuthn\_dto\CreatedPasskey;
use ZanHosting\ZanWebAuthn\_dto\PresentedCredential;
use ZanHosting\ZanWebAuthn\_dto\VerifiedAssertion;
use ZanHosting\ZanWebAuthn\_dto\WebAuthnFailure;
use ZanHosting\ZanWebAuthn\_enum\UserVerification;
use function array_find;
use function array_map;
use function hash;
use function hash_equals;
use function is_array;
use function is_string;
use function ltrim;
use function openssl_verify;
use function ord;
use function random_bytes;
use function strlen;
use function strtolower;
use function substr;
use function unpack;

final class ZanWebAuthn
{
    private const int ED25519_KEY_BYTES = 32;

    /** @var string 32-byte sha256 hash of rpId */
    private string $rpIdHash;

    /** The response readPresentedCredential() read, for verifyRequestResponse(). */
    private ?array $response = null;

    /**
     * @param string $rpId Website hostname: example.com
     * @param string $origin Website base URL: https://example.com
     * @param string $rpName Website display name: Example Site
     * @param bool $mlDsaAccepted Whether new passkeys may use ML-DSA
     *     (COSE -50, -49, -48; RFC 9964). Offered first so supporting
     *     authenticators pick it; others pick the first supported classical
     *     algorithm. Existing passkeys are always verified regardless of this flag.
     */
    public function __construct(
        private string $rpId,
        private string $origin,
        private string $rpName,
        private bool $mlDsaAccepted = false,
    ) {
        $this->rpIdHash = hash(
            algo: 'sha256',
            data: $this->rpId,
            binary: true,
        );
    }

    /**
     * Generate a cryptographically-random challenge.
     *
     * @return string binary bytes
     */
    public static function generateChallenge(): string
    {
        return random_bytes(32);
    }

    /**
     * Create creation options for navigator.credentials.create()
     *
     * @param string $challengeBytes Raw bytes from generateChallenge().
     * @param string $userId String identifier (kept as string for
     *     compatibility).
     * @param string $username
     * @param string $userDisplayName
     * @param UserVerification $userVerification The level of user verification to check for.
     * @param list<string> $excludeCredentialIds Binary IDs of existing
     *     passkeys on the account so the authenticator avoids re-registering them.
     *
     * @return array
     */
    public function generateCreationOptions(
        string $challengeBytes,
        string $userId,
        string $username,
        string $userDisplayName,
        UserVerification $userVerification = UserVerification::PREFERRED,
        array $excludeCredentialIds = [],
    ): array {
        $excludeCredentials = [];
        foreach ($excludeCredentialIds as $credentialId) {
            $excludeCredentials[] = [
                'type' => 'public-key',
                'id' => ZanUtils::base64UrlEncode($credentialId),
            ];
        }
        return [
            'challenge' => ZanUtils::base64UrlEncode($challengeBytes),
            'rp' => [
                'id' => $this->rpId,
                'name' => $this->rpName,
            ],
            'user' => [
                'id' => ZanUtils::base64UrlEncode($userId),
                'name' => $username,
                'displayName' => $userDisplayName,
            ],
            // Preferred order (WebAuthn §5.4): strongest algorithms first.
            'pubKeyCredParams' => array_map(
                callback: static fn(Algo $algo): array => [
                    'type' => 'public-key',
                    'alg' => $algo->coseAlgId(),
                ],
                array: $this->acceptedAlgos(),
            ),
            'authenticatorSelection' => [
                'residentKey' => 'preferred',
                'userVerification' => strtolower($userVerification->name),
            ],
            'excludeCredentials' => $excludeCredentials,
            'timeout' => 60000,
            'attestation' => 'none',
        ];
    }

    /**
     * Validates clientDataJSON (ceremony type, challenge, and origin) and
     * returns the raw JSON bytes whose hash the signature covers.
     *
     * @param array<string, mixed> $response The credential's `response` field.
     */
    private function checkedClientData(
        array $response,
        string $ceremony,
        string $storedChallenge,
    ): string|WebAuthnFailure {
        $clientDataB64 = $response['clientDataJSON'] ?? null;
        if (!is_string($clientDataB64) || $clientDataB64 === '') {
            return new WebAuthnFailure(reason: 'Missing clientDataJSON');
        }

        $clientDataRaw = ZanUtils::base64UrlDecode($clientDataB64);
        if ($clientDataRaw === null) {
            return new WebAuthnFailure(
                reason: 'Invalid clientDataJSON encoding',
            );
        }

        $clientData = ZanUtils::decodeJsonArray(json: $clientDataRaw);
        if (($clientData['type'] ?? null) !== $ceremony) {
            return new WebAuthnFailure(reason: 'Unexpected clientData type');
        }

        $challengeB64url = $clientData['challenge'] ?? null;
        if (!is_string($challengeB64url) || $challengeB64url === '') {
            return new WebAuthnFailure(reason: 'Missing challenge');
        }

        $clientChallengeBytes = ZanUtils::base64UrlDecode($challengeB64url);
        if ($clientChallengeBytes === null) {
            return new WebAuthnFailure(reason: 'Invalid challenge encoding');
        }

        if (!hash_equals(
            known_string: $storedChallenge,
            user_string: $clientChallengeBytes,
        )) {
            return new WebAuthnFailure(reason: 'Challenge check failed');
        }

        $origin = $clientData['origin'] ?? null;
        if (!is_string($origin) || $origin === '') {
            return new WebAuthnFailure(reason: 'Missing origin');
        }
        if ($origin !== $this->origin) {
            return new WebAuthnFailure(reason: 'Origin mismatch');
        }

        return $clientDataRaw;
    }

    /**
     * Generate request options for navigator.credentials.get()
     *
     * @param string $challengeBytes Raw bytes from generateChallenge().
     * @param array $storedCredentialIds A list of binary IDs for a specific
     *     user. If empty, credential discovery will be triggered.
     * @param UserVerification $userVerification The level of user verification to check for.
     */
    public function generateRequestOptions(
        string $challengeBytes,
        array $storedCredentialIds = [],
        UserVerification $userVerification = UserVerification::PREFERRED,
    ): array {
        $authOptions = [
            'challenge' => ZanUtils::base64UrlEncode($challengeBytes),
            'rpId' => $this->rpId,
            'timeout' => 60000,
            'userVerification' => strtolower($userVerification->name),
        ];

        foreach ($storedCredentialIds as $cred) {
            $authOptions['allowCredentials'][] = [
                'type' => 'public-key',
                'id' => ZanUtils::base64UrlEncode($cred),
            ];
        }

        return $authOptions;
    }

    /**
     *  Verify a creation (navigator.credentials.create) result and extract
     *  its public key, in the form verifyRequestResponse() takes it.
     *  $response is the JSON-parsed payload posted from the browser:
     *  ```
     *  $response = [
     *    'id' => 'base64url credentialId',
     *    'type' => 'public-key',
     *    'response' => [
     *        'clientDataJSON' => 'base64url...',
     *        'attestationObject' => 'base64url...',
     *      ],
     *  ]
     *  ```
     *
     * @param array $attestationResponse
     * @param string $storedChallenge Raw binary bytes from generateChallenge().
     *
     * @return CreatedPasskey|WebAuthnFailure
     */
    public function verifyCreationResponse(
        array $attestationResponse,
        string $storedChallenge,
    ): CreatedPasskey|WebAuthnFailure {
        if (($attestationResponse['type'] ?? null) !== 'public-key') {
            return new WebAuthnFailure(reason: 'Invalid credential type');
        }

        $resp = $attestationResponse['response'] ?? null;
        if (!is_array($resp)) {
            return new WebAuthnFailure(reason: 'Missing response object');
        }

        $clientDataRaw = $this->checkedClientData(
            response: $resp,
            ceremony: 'webauthn.create',
            storedChallenge: $storedChallenge,
        );
        if ($clientDataRaw instanceof WebAuthnFailure) {
            return $clientDataRaw;
        }

        $attObjB64 = $resp['attestationObject'] ?? null;
        if (!is_string($attObjB64) || $attObjB64 === '') {
            return new WebAuthnFailure(reason: 'Missing attestationObject');
        }

        $attObjRaw = ZanUtils::base64UrlDecode($attObjB64);
        if ($attObjRaw === null) {
            return new WebAuthnFailure(
                reason: 'Invalid attestationObject encoding',
            );
        }

        $attObj = CborReader::decode(bytes: $attObjRaw);
        if ($attObj instanceof CborMalformed) {
            return new WebAuthnFailure(
                reason: 'Invalid attestationObject: ' . $attObj->reason,
            );
        }

        if (!is_array($attObj)) {
            return new WebAuthnFailure(
                reason: 'Invalid attestationObject structure',
            );
        }

        $authDataRaw = $attObj['authData'] ?? null;
        if (!is_string($authDataRaw) || $authDataRaw === '') {
            return new WebAuthnFailure(reason: 'Missing authData');
        }

        $parsed = $this->parseAuthDataForCredential($authDataRaw);
        if ($parsed === null) {
            return new WebAuthnFailure(
                reason: 'Failed to parse authenticator data',
            );
        }

        if (!hash_equals(
            known_string: $this->rpIdHash,
            user_string: $parsed['rpIdHash'],
        )) {
            return new WebAuthnFailure(reason: 'RP ID hash mismatch');
        }

        // WebAuthn §7.1, step 14: require user presence when creating a passkey.
        if (!$parsed['userPresent']) {
            return new WebAuthnFailure(reason: 'User not present');
        }

        $spkiResponse = $this->coseToSpki($parsed['coseKey']);
        if ($spkiResponse === null) {
            return new WebAuthnFailure(
                reason: 'Failed to convert COSE key to pub key',
            );
        }

        return new CreatedPasskey(
            credentialId: $parsed['credentialId'],
            algo: $spkiResponse[0],
            publicKeyBytes: $spkiResponse[1],
            aaguid: $parsed['aaguid'],
            signCount: $parsed['signCount'],
            userVerified: $parsed['userVerified'],
        );
    }

    // --- Signature verification ----------------------------------------------

    /**
     * @param string $bytes
     *
     * @return array|null
     */
    private function parseAuthDataForCredential(
        string $bytes,
    ): ?array {
        // The first 37 bytes match an assertion; a new credential must also include attested credential data.
        $header = $this->parseAuthenticatorData($bytes);
        if ($header === null) {
            return null;
        }
        $rpIdHash = $header['rpIdHash'];
        $signCount = $header['signCount'];

        $hasAttested = $header['flags']['attestedData'];
        if (!$hasAttested) {
            return null;
        }
        $userPresent = $header['flags']['userPresent'];
        $userVerified = $header['flags']['userVerified'];

        $offset = 37;

        // AAGUID: 16 bytes
        if (strlen($bytes) < $offset + 16) {
            return null;
        }
        $aaguid = substr(
            string: $bytes,
            offset: $offset,
            length: 16,
        );
        $offset += 16;

        // Credential ID length: 2 bytes big-endian
        if (strlen($bytes) < $offset + 2) {
            return null;
        }
        $credIdLen = self::u16be(
            substr(
                string: $bytes,
                offset: $offset,
                length: 2,
            ),
        );
        if ($credIdLen === null) {
            return null;
        }
        $offset += 2;

        // Credential ID
        if (strlen($bytes) < $offset + $credIdLen) {
            return null;
        }
        $credentialId = substr(
            string: $bytes,
            offset: $offset,
            length: $credIdLen,
        );
        $offset += $credIdLen;

        // COSE public key (CBOR-encoded map) — parse from remaining bytes
        if (strlen($bytes) <= $offset) {
            return null;
        }

        $coseRaw = substr(
            string: $bytes,
            offset: $offset,
        );

        // Malformed CBOR, or a value that isn't a map, holds no key.
        $coseKey = CborReader::decode(bytes: $coseRaw);
        if (!is_array($coseKey)) {
            return null;
        }

        return [
            'rpIdHash' => $rpIdHash, // 32 bytes
            'aaguid' => $aaguid, // 16 bytes
            'credentialId' => $credentialId, // bytes (not base64)
            'coseKey' => $coseKey, // decoded COSE map
            'signCount' => $signCount,
            'userPresent' => $userPresent,
            'userVerified' => $userVerified,
        ];
    }

    /**
     * @param string $four
     *
     * @return int|null
     */
    private static function u32be(string $four): ?int
    {
        if (strlen($four) !== 4) {
            return null;
        }
        return unpack(
            format: 'N',
            string: $four,
        )[1];
    }

    /**
     * @param string $two
     *
     * @return int|null
     */
    private static function u16be(string $two): ?int
    {
        if (strlen($two) !== 2) {
            return null;
        }
        return unpack(
            format: 'n',
            string: $two,
        )[1];
    }

    /**
     * Allowed algorithms for new passkeys in preference order; authenticators
     * choose the first one they support (WebAuthn §5.4). ML-DSA is ordered
     * smallest first (public key sizes: 1,312 bytes for ML-DSA-44 up to 2,592
     * for ML-DSA-87), followed by P-384, then Ed25519, P-256, and RSA (2048-bit).
     *
     * P-521 is omitted because authenticators supporting it also support P-384,
     * which comes first. Ed25519 uses EdDSA (-8) because WebAuthn §5.4 advises
     * against the newer -19 identifier.
     *
     * @return list<Algo>
     */
    private function acceptedAlgos(): array
    {
        return [
            ...($this->mlDsaAccepted ? [Algo::ML_DSA_44, Algo::ML_DSA_65, Algo::ML_DSA_87] : []),
            Algo::ES384,
            Algo::EdDSA,
            Algo::ES256,
            Algo::RS256,
        ];
    }

    private function coseToSpki(array $cose): ?array
    {
        $alg = $cose[3] ?? null;
        $algo = array_find(
            array: $this->acceptedAlgos(),
            callback: static fn(Algo $algo): bool => $algo->coseAlgId() === $alg,
        );

        return match ($algo) {
            // COSE curve 1 is P-256, 2 is P-384 (RFC 9053 §7.1).
            Algo::ES256 => self::coseEc2ToSpki(cose: $cose, algo: $algo, curve: 1),
            Algo::ES384 => self::coseEc2ToSpki(cose: $cose, algo: $algo, curve: 2),
            Algo::EdDSA => self::coseEd25519ToSpki($cose),
            Algo::RS256 => $this->coseRsaToSpki($cose),
            Algo::ML_DSA_44, Algo::ML_DSA_65, Algo::ML_DSA_87 => self::coseAkpToSpki(
                cose: $cose,
                algo: $algo,
            ),
            default => null,
        };
    }

    /**
     * Extracts the raw public key bytes from an Ed25519 COSE key
     * (RFC 9053 §7.2: kty OKP = 1, curve = 6, public key at -2).
     *
     * @return array{int, string}|null
     */
    private static function coseEd25519ToSpki(array $cose): ?array
    {
        $publicKey = $cose[-2] ?? null;
        $wellFormed =
            ($cose[1] ?? null) === 1
            && ($cose[-1] ?? null) === 6
            && is_string($publicKey)
            && strlen($publicKey) === self::ED25519_KEY_BYTES;
        return $wellFormed ? [Algo::EdDSA->value, $publicKey] : null;
    }

    /**
     * Extracts the algorithm value and raw public key bytes from an ML-DSA
     * COSE key (RFC 9964 §3: kty AKP = 7, public key at -1).
     * verifyOpenSslSignature() wraps the raw key as a SubjectPublicKeyInfo.
     *
     * @return array{int, string}|null
     */
    private static function coseAkpToSpki(array $cose, Algo $algo): ?array
    {
        $publicKey = $cose[-1] ?? null;
        $wellFormed =
            ($cose[1] ?? null) === 7
            && is_string($publicKey)
            && strlen($publicKey) === $algo->mlDsaPublicKeyLength();
        return $wellFormed ? [$algo->value, $publicKey] : null;
    }

    /**
     * Extracts the uncompressed EC point from an EC2 COSE key on `$algo`'s curve.
     *
     * @return array{int, string}|null
     */
    private static function coseEc2ToSpki(array $cose, Algo $algo, int $curve): ?array
    {
        // Validate key type and curve
        if (($cose[1] ?? null) !== 2) { // EC2
            return null;
        }
        if (($cose[-1] ?? null) !== $curve) {
            return null;
        }

        $length = $algo->ecCoordinateLength();
        $x = $cose[-2] ?? null;
        $y = $cose[-3] ?? null;

        if (!is_string($x) || strlen($x) !== $length) {
            return null;
        }
        if (!is_string($y) || strlen($y) !== $length) {
            return null;
        }

        // EC point (uncompressed)
        $ecPoint = "\x04" . $x . $y;

        // Storage optimization: keep only the variable part (the EC point).
        // verifySignature() wraps it as a SubjectPublicKeyInfo.
        return [
            $algo->value,
            $ecPoint,
        ];
    }

    private function coseRsaToSpki(array $cose): ?array
    {
        // Validate key type
        if (($cose[1] ?? null) !== 3) { // kty = RSA
            return null;
        }

        $n = $cose[-1] ?? null; // modulus
        $e = $cose[-2] ?? null; // exponent

        if (!is_string($n) || !is_string($e)) {
            return null;
        }
        if (!self::isStrongRsa(modulus: $n, exponent: $e)) {
            return null;
        }

        $rsaPublicKeyDer = SubjectPublicKeyInfo::rsaPublicKey(
            modulus: $n,
            exponent: $e,
        );

        // Storage optimization: keep only the variable part (the RSAPublicKey DER).
        // verifySignature() wraps it as a SubjectPublicKeyInfo.
        return [
            Algo::RS256->value,
            $rsaPublicKeyDer,
        ];
    }

    /**
     * Requires an RSA modulus of at least 2048 bits and an odd public exponent
     * of at least 65537 and shorter than 256 bits (NIST SP 800-56B §6.2).
     */
    private static function isStrongRsa(string $modulus, string $exponent): bool
    {
        $modulus = ltrim(string: $modulus, characters: "\x00");
        $exponent = ltrim(string: $exponent, characters: "\x00");
        // 2048 bits: 256 bytes whose first has its highest bit set.
        $longEnough = strlen($modulus) > 256 || (strlen($modulus) === 256 && ord($modulus[0]) >= 0x80);
        $length = strlen($exponent);
        // Three bytes holding at least 0x010001, or more.
        $exponentOk =
            $length >= 3
            && $length <= 32
            && ($length > 3 || $exponent >= "\x01\x00\x01")
            && (ord($exponent[$length - 1]) & 1) === 1;
        return $longEnough && $exponentOk;
    }

    public function readPresentedCredential(
        array $assertionResponse,
    ): PresentedCredential|WebAuthnFailure {
        if (($assertionResponse['type'] ?? null) !== 'public-key') {
            return new WebAuthnFailure(reason: 'Invalid credential type');
        }

        $resp = $assertionResponse['response'] ?? null;
        if (!is_array($resp)) {
            return new WebAuthnFailure(reason: 'Missing response object');
        }

        $rawId = $assertionResponse['rawId'] ?? null;
        if ($rawId === null) {
            return new WebAuthnFailure(reason: 'rawId missing');
        }
        if (!is_string($rawId) || $rawId === '') {
            return new WebAuthnFailure(reason: 'Invalid rawId format');
        }
        $credId = ZanUtils::base64UrlDecode($rawId);
        if ($credId === null) {
            return new WebAuthnFailure(reason: 'Failed to decode rawId');
        }

        $this->response = $resp;

        // Try credential discovery
        $userHandle = $resp['userHandle'] ?? null;
        if ($userHandle === null) {
            return new PresentedCredential(
                credentialId: $credId,
                userHandle: null,
            );
        }

        if (!is_string($userHandle) || $userHandle === '') {
            return new WebAuthnFailure(reason: 'Invalid userHandle format');
        }
        $userHandle = ZanUtils::base64UrlDecode($userHandle);
        if ($userHandle === null) {
            return new WebAuthnFailure(reason: 'Failed to decode userHandle');
        }

        return new PresentedCredential(
            credentialId: $credId,
            userHandle: $userHandle,
        );
    }

    /**
     *  Verify a request (navigator.credentials.get) result.
     *  JSON-parsed body received from the browser:
     *  ```
     *  $assertionResponse = [
     *    'id' => '...',
     *    'type' => 'public-key',
     *    'response' => [
     *        'clientDataJSON' => 'base64url...',
     *        'authenticatorData' => 'base64url...',
     *        'signature' => 'base64url...',
     *        'userHandle' => null|string
     *    ]
     *  ]
     *  ```
     *
     * @param string $storedChallenge Raw bytes originally generated by
     *     generateChallenge().
     * @param string $storedPublicKeyBytes The public key bytes kept from
     *      verifyCreationResponse(), as CreatedPasskey gave them.
     * @param int $storedSignCount
     * @param int $storedAlgo The Algo value kept with them.
     * @param UserVerification $userVerification The level of user verification to check for.
     *     Named by the caller, with no default: `REQUIRED` refuses an
     *     assertion the authenticator did not verify the person for, which a
     *     passkey that is the only factor needs; with `PREFERRED` the result's
     *     `userVerified` says whether it did, and the caller decides.
     *
     * @return VerifiedAssertion|WebAuthnFailure
     */
    public function verifyRequestResponse(
        string $storedChallenge,
        string $storedPublicKeyBytes,
        int $storedSignCount,
        int $storedAlgo,
        UserVerification $userVerification,
    ): VerifiedAssertion|WebAuthnFailure {
        $algo = Algo::tryFrom($storedAlgo);
        if (!$algo) {
            return new WebAuthnFailure(reason: 'Stored algorithm is invalid');
        }

        if ($this->response === null) {
            return new WebAuthnFailure(
                reason: 'Call readPresentedCredential() before verifyRequestResponse()',
            );
        }

        $clientDataRaw = $this->checkedClientData(
            response: $this->response,
            ceremony: 'webauthn.get',
            storedChallenge: $storedChallenge,
        );
        if ($clientDataRaw instanceof WebAuthnFailure) {
            return $clientDataRaw;
        }

        $authDataB64 = $this->response['authenticatorData'] ?? null;
        if (!is_string($authDataB64) || $authDataB64 === '') {
            return new WebAuthnFailure(reason: 'Missing authenticatorData');
        }

        $authDataRaw = ZanUtils::base64UrlDecode($authDataB64);
        if ($authDataRaw === null) {
            return new WebAuthnFailure(
                reason: 'Invalid authenticatorData encoding',
            );
        }

        $authData = $this->parseAuthenticatorData($authDataRaw);
        if ($authData === null) {
            return new WebAuthnFailure(
                reason: 'Failed to parse authenticator data',
            );
        }

        if (!hash_equals(
            known_string: $this->rpIdHash,
            user_string: $authData['rpIdHash'],
        )) {
            return new WebAuthnFailure(reason: 'RP ID hash mismatch');
        }

        if (!$authData['flags']['userPresent']) {
            return new WebAuthnFailure(reason: 'User not present');
        }

        $notVerified = !$authData['flags']['userVerified'];
        $verRequired = $userVerification === UserVerification::REQUIRED;
        if ($notVerified && $verRequired) {
            return new WebAuthnFailure(reason: 'User verification required');
        }

        $sigB64 = $this->response['signature'] ?? null;
        if (!is_string($sigB64) || $sigB64 === '') {
            return new WebAuthnFailure(reason: 'Missing signature');
        }

        $clientDataHash = hash(
            algo: 'sha256',
            data: $clientDataRaw,
            binary: true,
        );
        $sigRaw = ZanUtils::base64UrlDecode($sigB64);
        if ($sigRaw === null) {
            return new WebAuthnFailure(reason: 'Invalid signature encoding');
        }

        // WebAuthn signatures:
        // - ES256: DER, though some stacks give raw 64-byte (r||s).
        // - ES384: DER (WebAuthn §6.5.5), as OpenSSL takes it.
        // - Ed25519, RS256 and ML-DSA: raw signature bytes over the same data.
        if ($algo === Algo::ES256) {
            $der = self::ecdsaSigToDer($sigRaw);
            if ($der === null) {
                return new WebAuthnFailure(
                    reason: 'Invalid ES256 signature format',
                );
            }
            $sigRaw = $der;
        }

        $sigCheck = $this->verifySignature(
            data: $authDataRaw . $clientDataHash,
            signatureDer: $sigRaw,
            publicKeyBytes: $storedPublicKeyBytes,
            algo: $algo,
        );
        if ($sigCheck !== null) {
            return new WebAuthnFailure(reason: "Signature check: $sigCheck");
        }

        $countPosDev = $authData['signCount'] > 0;
        $countPosDb = $storedSignCount > 0;
        $signCountCheckNeeded = $countPosDev || $countPosDb;
        $signCountCheckFailed = $authData['signCount'] <= $storedSignCount;
        if ($signCountCheckFailed && $signCountCheckNeeded) {
            return new WebAuthnFailure(reason: 'Sign count violation detected');
        }

        return new VerifiedAssertion(
            userVerified: $authData['flags']['userVerified'],
            newSignCount: $authData['signCount'],
        );
    }

    /**
     * @param string $bytes
     *
     * @return array|null
     */
    private function parseAuthenticatorData(string $bytes): ?array
    {
        if (strlen($bytes) < 37) {
            return null;
        }

        $rpIdHash = substr(
            string: $bytes,
            offset: 0,
            length: 32,
        );
        $flagsByte = ord($bytes[32]);
        $signCount = self::u32be(
            substr(
                string: $bytes,
                offset: 33,
                length: 4,
            ),
        );
        if ($signCount === null) {
            return null;
        }

        return [
            'rpIdHash' => $rpIdHash,
            'flags' => [
                'userPresent' => (bool)($flagsByte & 0x01),
                'userVerified' => (bool)($flagsByte & 0x04),
                'attestedData' => (bool)($flagsByte & 0x40),
                'extensionData' => (bool)($flagsByte & 0x80),
            ],
            'signCount' => $signCount,
        ];
    }

    /**
     * Convert an ECDSA signature to ASN.1 DER.
     * WebAuthn ES256 signatures are commonly raw 64-byte (r||s), but some
     * environments/libraries may already provide DER.
     *
     * @param string $sig Raw (64) or DER.
     *
     * @return string|null DER signature.
     */
    private static function ecdsaSigToDer(string $sig): ?string
    {
        // If it looks like a DER SEQUENCE, accept it.
        if ($sig !== '' && $sig[0] === "\x30") {
            return $sig;
        }
        return strlen($sig) === 64 ? JoseEcdsa::joseToDer(raw: $sig) : null;
    }

    /**
     * @param string $data
     * @param string $signatureDer
     * @param string $publicKeyBytes
     * @param Algo $algo
     *
     * @return string|null
     */
    private function verifySignature(
        string $data,
        string $signatureDer,
        string $publicKeyBytes,
        Algo $algo,
    ): ?string {
        // Ed25519 signs the data itself; libsodium takes the raw key.
        if ($algo === Algo::EdDSA) {
            $valid = SodiumUtils::verifyDetached(
                signature: $signatureDer,
                message: $data,
                publicKey: $publicKeyBytes,
            );
            return $valid ? null : 'Invalid signature.';
        }

        $spki = match ($algo) {
            Algo::ES256 => SubjectPublicKeyInfo::p256(ecPoint: $publicKeyBytes),
            Algo::ES384 => SubjectPublicKeyInfo::p384(ecPoint: $publicKeyBytes),
            Algo::RS256 => SubjectPublicKeyInfo::rsa(
                rsaPublicKey: $publicKeyBytes,
            ),
            Algo::ML_DSA_44, Algo::ML_DSA_65, Algo::ML_DSA_87 => SubjectPublicKeyInfo::mlDsa(
                algo: $algo,
                publicKey: $publicKeyBytes,
            ),
        };

        $pem = OpenSslUtils::derToPemPublicKey(der: $spki);

        $result = openssl_verify(
            data: $data,
            signature: $signatureDer,
            public_key: $pem,
            algorithm: $algo->opensslDigest(),
        );
        if ($result === 1) {
            return null;
        } elseif ($result === 0) {
            return 'Invalid signature.';
        } else {
            return 'OpenSSL Error: ' . OpenSslUtils::getErrorStack();
        }
    }
}
