<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/**
 * Reason a browser-supplied CBOR payload could not be decoded.
 *
 * @internal
 */
final readonly class CborMalformed
{
    public function __construct(public string $reason) {}
}
