<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/**
 * Which passkey a browser's sign-in answer was made with, read before
 * it is verified: its credential id, and the account id it was created
 * under, when it is a discoverable credential.
 */
final readonly class PresentedCredential
{
    public function __construct(
        public string $credentialId,
        public ?string $userHandle,
    ) {}
}
