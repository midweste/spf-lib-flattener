<?php

declare(strict_types=1);

namespace SPFLib\DNS;

use SpfLibFlattener\Tests\FakeDns;

/**
 * Takes the place of PHP's dns_get_record() for the SPF-LIB resolver, so tests send no DNS queries
 */
function dns_get_record(string $domain, int $type): array
{
    return FakeDns::lookup($domain, $type);
}
