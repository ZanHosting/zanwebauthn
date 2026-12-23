<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/** Reason a browser's WebAuthn response failed verification. */
final readonly class WebAuthnFailure
{
    public function __construct(public string $reason) {}
}
