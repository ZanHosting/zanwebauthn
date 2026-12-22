<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/** Why a browser's WebAuthn answer did not verify. */
final readonly class WebAuthnFailure
{
    public function __construct(public string $reason) {}
}
