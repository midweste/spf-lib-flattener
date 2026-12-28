<?php

declare(strict_types=1);

namespace SpfLibFlattener\Tests;

use PHPUnit\Framework\TestCase;
use SpfLibFlattener\RecordSplitter;

class RecordSplitterTest extends TestCase
{
    public function testAddressesMoveToSubRecords(): void
    {
        $this->assertSame([
            'primary' => 'v=spf1 mx include:spf1.a.test include:spf2.a.test -all',
            'spf1.a.test' => 'v=spf1 ip4:1.1.1.1 ip4:2.2.2.2 ip4:3.3.3.3 ip4:4.4.4.4',
            'spf2.a.test' => 'v=spf1 ip4:5.5.5.5',
        ], RecordSplitter::createFromTxt('v=spf1 mx ip4:1.1.1.1 ip4:2.2.2.2 ip4:3.3.3.3 ip4:4.4.4.4 ip4:5.5.5.5 -all')->split(60, 'spf#.a.test'));
    }

    /** An include only matches on "pass", so other results would be lost inside a sub record */
    public function testAddressesThatDoNotPassStayInThePrimary(): void
    {
        $this->assertSame([
            'primary' => 'v=spf1 -ip4:8.8.8.8 ?ip6:2001:db8::1 include:spf1.a.test -all',
            'spf1.a.test' => 'v=spf1 ip4:8.8.8.0/24',
        ], RecordSplitter::createFromTxt('v=spf1 -ip4:8.8.8.8 ip4:8.8.8.0/24 ?ip6:2001:db8::1 -all')->split(2048, 'spf#.a.test'));
    }
}
