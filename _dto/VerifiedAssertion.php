<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/** A passkey's signature over a challenge, verified. */
final readonly class VerifiedAssertion
{
    /**
     * @param bool $userVerified Whether the UV flag was set.
     * @param int $newSignCount How many times the key has signed, where the authenticator counts.
     */
    public function __construct(
        public bool $userVerified,
        public int $newSignCount,
    ) {}
}
