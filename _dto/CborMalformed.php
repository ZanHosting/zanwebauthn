<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_dto;

/** CBOR a browser sent that cannot be read: what is wrong with it. */
final readonly class CborMalformed
{
    public function __construct(public string $reason) {}
}
