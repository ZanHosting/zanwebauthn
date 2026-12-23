<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/** Newly created passkey whose attestation passed verification. */
final readonly class CreatedPasskey
{
    /**
     * @param string $credentialId Binary unique credential ID.
     * @param int $algoInt Key algorithm as an Algo enum value.
     * @param string $publicKeyBits Binary public key bytes.
     * @param string $aaguid Binary Authenticator Attestation GUID (identifies the authenticator model).
     * @param int $signCount Signature counter reported by the authenticator (0 if unsupported).
     * @param bool $userVerified Whether the authenticator verified the user (UV flag)
     *     during creation using a PIN, biometric, or device screen lock.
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
