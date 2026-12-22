<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/** A new passkey the browser created, its attestation verified. */
final readonly class CreatedPasskey
{
    /**
     * @param string $credentialId Binary: the credential's unique id.
     * @param int $algoInt The key's algorithm, as an Algo value.
     * @param string $publicKeyBits Binary: the public key.
     * @param string $aaguid Binary: the Authenticator Attestation GUID (which kind of authenticator).
     * @param int $signCount How many times the key has signed, where the authenticator counts.
     * @param bool $userVerified Whether the authenticator verified the
     *     user while creating it (the UV flag): with a PIN, a fingerprint,
     *     a face or the device's screen lock.
     */
    public function __construct(
        public string $credentialId,
        public int $algoInt,
        public string $publicKeyBits,
        public string $aaguid,
        public int $signCount,
        public bool $userVerified,
    ) {}
}
