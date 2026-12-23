<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/** Verified passkey signature over a challenge. */
final readonly class VerifiedAssertion
{
    /**
     * @param bool $userVerified Whether the UV flag was set.
     * @param int $newSignCount Updated signature counter reported by the authenticator.
     */
    public function __construct(
        public bool $userVerified,
        public int $newSignCount,
    ) {}
}
