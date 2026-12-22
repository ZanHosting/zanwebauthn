<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn;

use ZanHosting\ZanWebAuthn\_dto\CborMalformed;
use function is_int;
use function is_string;
use function ord;
use function strlen;
use function substr;
use function unpack;

/**
 * The CBOR (RFC 8949) a WebAuthn browser sends, read as PHP values:
 * integers, byte and text strings as strings, arrays, maps and the
 * true, false and null singletons, with tags passed through. That is
 * all attestation objects and COSE keys use; floats and indefinite
 * lengths are refused. The bytes come from a browser, so what cannot be
 * read is answered as CborMalformed, never thrown.
 */
final class CborReader
{
    /** Maximum CBOR nesting depth: real WebAuthn attestation objects and COSE keys nest only a few levels, so 16 leaves room while preventing stack exhaustion. */
    private const int MAX_DEPTH = 16;

    private int $position = 0;

    private function __construct(private readonly string $bytes) {}

    /** The one item the bytes hold, or why they cannot be read. */
    public static function decode(string $bytes): mixed
    {
        return new self(bytes: $bytes)->item(depth: 0);
    }

    private function item(int $depth): mixed
    {
        if ($depth > self::MAX_DEPTH) {
            return new CborMalformed(reason: 'CBOR nesting too deep');
        }
        if (!isset($this->bytes[$this->position])) {
            return new CborMalformed(reason: 'CBOR truncated');
        }
        $initial = ord($this->bytes[$this->position++]);
        $major = $initial >> 5;
        $additional = $initial & 0x1F;
        if ($major === 7) {
            return match ($additional) {
                20 => false,
                21 => true,
                22 => null,
                default => new CborMalformed(
                    reason: 'Unsupported CBOR simple value or float',
                ),
            };
        }
        $length = $this->length(additional: $additional);
        if ($length instanceof CborMalformed) {
            return $length;
        }
        return match ($major) {
            0 => $length,
            1 => -1 - $length,
            2, 3 => $this->string(length: $length),
            4 => $this->array(count: $length, depth: $depth + 1),
            5 => $this->map(count: $length, depth: $depth + 1),
            // A tag: the tagged item is what counts.
            6 => $this->item(depth: $depth + 1),
        };
    }

    private function string(int $length): string|CborMalformed
    {
        if (strlen($this->bytes) < $this->position + $length) {
            return new CborMalformed(reason: 'CBOR string truncated');
        }
        $string = substr(
            string: $this->bytes,
            offset: $this->position,
            length: $length,
        );
        $this->position += $length;
        return $string;
    }

    /** @return list<mixed>|CborMalformed */
    private function array(int $count, int $depth): array|CborMalformed
    {
        $items = [];
        for ($index = 0; $index < $count; $index++) {
            $item = $this->item(depth: $depth);
            if ($item instanceof CborMalformed) {
                return $item;
            }
            $items[] = $item;
        }
        return $items;
    }

    /** @return array<int|string, mixed>|CborMalformed */
    private function map(int $count, int $depth): array|CborMalformed
    {
        $map = [];
        for ($index = 0; $index < $count; $index++) {
            $key = $this->item(depth: $depth);
            if ($key instanceof CborMalformed) {
                return $key;
            }
            $value = $this->item(depth: $depth);
            if ($value instanceof CborMalformed) {
                return $value;
            }
            if (!is_int($key) && !is_string($key)) {
                return new CborMalformed(
                    reason: 'CBOR map key is neither an integer nor a string',
                );
            }
            $map[$key] = $value;
        }
        return $map;
    }

    private function length(int $additional): int|CborMalformed
    {
        if ($additional < 24) {
            return $additional;
        }
        $bytes = match ($additional) {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            default => 0,
        };
        if ($bytes === 0) {
            return new CborMalformed(
                reason: 'Indefinite CBOR lengths are not supported',
            );
        }
        if (strlen($this->bytes) < $this->position + $bytes) {
            return new CborMalformed(reason: 'CBOR length truncated');
        }
        $raw = substr(
            string: $this->bytes,
            offset: $this->position,
            length: $bytes,
        );
        $this->position += $bytes;
        if ($bytes === 1) {
            return ord($raw);
        }
        if ($bytes === 2) {
            return unpack(format: 'n', string: $raw)[1];
        }
        if ($bytes === 4) {
            return unpack(format: 'N', string: $raw)[1];
        }
        $high = unpack(
            format: 'N',
            string: substr(
                string: $raw,
                offset: 0,
                length: 4,
            ),
        )[1];
        if ($high !== 0) {
            return new CborMalformed(reason: 'CBOR length too large');
        }
        return unpack(
            format: 'N',
            string: substr(
                string: $raw,
                offset: 4,
                length: 4,
            ),
        )[1];
    }
}
