<?php

declare(strict_types=1);

namespace SpfLibFlattener\Tests;

class FakeDns
{
    /** @var string[] SPF records by domain */
    public static $spf = [];

    public static function lookup(string $domain, int $type): array
    {
        if ($type !== DNS_TXT || !isset(self::$spf[$domain])) {
            throw new \LogicException("Unexpected DNS lookup for $domain");
        }
        return [['type' => 'TXT', 'txt' => self::$spf[$domain]]];
    }
}
