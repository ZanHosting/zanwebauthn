<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/**
 * Identifies which passkey produced a browser sign-in assertion (extracted
 * before signature verification): the credential ID and, for discoverable
 * credentials, the account's user handle.
 */
final readonly class PresentedCredential
{
    public function __construct(
        public string $credentialId,
        public ?string $userHandle,
    ) {}
}
