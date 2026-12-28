<?php

declare(strict_types=1);

namespace SpfLibFlattener\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SpfLibFlattener\SpfFlattener;

class RecordFlattenerTest extends TestCase
{
    protected function tearDown(): void
    {
        FakeDns::$spf = [];
    }

    private function flatten(string $spf, array $dns = []): string
    {
        FakeDns::$spf = $dns;
        return SpfFlattener::createFromText('own.test', $spf)->toFlatString();
    }

    #[DataProvider('includedTerms')]
    public function testIncludedTermsKeepTheirOwnDomain(string $included, string $expected): void
    {
        $this->assertSame(
            "v=spf1 $expected -all",
            $this->flatten('v=spf1 include:sender.test -all', ['sender.test' => "v=spf1 $included -all"])
        );
    }

    public static function includedTerms(): array
    {
        return [
            'a and mx' => ['a mx', 'a:sender.test mx:sender.test'],
            'network sizes' => ['a/24 mx/24//64', 'a:sender.test/24 mx:sender.test/24//64'],
            'domain already given' => ['a:mail.test/28 mx:mail.test', 'a:mail.test/28 mx:mail.test'],
            'addresses' => ['ip4:1.2.3.4 ip6:2001:db8::1', 'ip4:1.2.3.4 ip6:2001:db8::1'],
            'domain macro' => ['exists:%{i}._spf.%{d}', 'exists:%{i}._spf.sender.test'],
        ];
    }

    public function testNestedIncludeUsesTheInnermostDomain(): void
    {
        $this->assertSame('v=spf1 a:inner.test mx:outer.test -all', $this->flatten('v=spf1 include:outer.test -all', [
            'outer.test' => 'v=spf1 include:inner.test mx -all',
            'inner.test' => 'v=spf1 a -all',
        ]));
    }

    public function testRedirectTermsUseTheRedirectDomain(): void
    {
        $this->assertSame(
            'v=spf1 mx:sender.test -all',
            $this->flatten('v=spf1 redirect=sender.test', ['sender.test' => 'v=spf1 mx -all'])
        );
    }

    public function testRedirectInsideAnIncludeIsFollowed(): void
    {
        $this->assertSame(
            'v=spf1 ip4:9.9.9.9 mx:target.test ip4:1.1.1.1 -all',
            $this->flatten('v=spf1 include:sender.test ip4:1.1.1.1 -all', [
                'sender.test' => 'v=spf1 redirect=target.test',
                'target.test' => 'v=spf1 ip4:9.9.9.9 mx ~all',
            ])
        );
    }

    public function testTermsNextToARedirectAreKept(): void
    {
        $dns = [
            'sender.test' => 'v=spf1 a ip4:2.2.2.2 redirect=target.test',
            'target.test' => 'v=spf1 ip4:9.9.9.9 ~all',
        ];

        $this->assertSame(
            'v=spf1 a:sender.test ip4:2.2.2.2 ip4:9.9.9.9 -all',
            $this->flatten('v=spf1 include:sender.test -all', $dns)
        );
        $this->assertSame(
            'v=spf1 ip4:3.3.3.3 ip4:9.9.9.9 ~all',
            $this->flatten('v=spf1 ip4:3.3.3.3 redirect=target.test', $dns)
        );
    }

    #[DataProvider('includesThatCannotBeFlattened')]
    public function testIncludeIsKeptWhenItsTermsWouldChangeMeaning(string $include, string $included): void
    {
        $this->assertSame(
            "v=spf1 $include -all",
            $this->flatten("v=spf1 $include -all", ['sender.test' => $included])
        );
    }

    public static function includesThatCannotBeFlattened(): array
    {
        return [
            'neutral include' => ['?include:sender.test', 'v=spf1 ip4:9.9.9.9 -all'],
            'softfail include' => ['~include:sender.test', 'v=spf1 ip4:9.9.9.9 -all'],
            'address taken out of a later network' => ['include:sender.test', 'v=spf1 -ip4:8.8.8.8 ip4:8.8.8.0/24 -all'],
        ];
    }

    public function testIncludedTermsThatDoNotPassAreDropped(): void
    {
        $this->assertSame(
            'v=spf1 ip4:9.9.9.9 -all',
            $this->flatten('v=spf1 include:sender.test -all', [
                'sender.test' => 'v=spf1 ip4:9.9.9.9 ?ip4:8.8.8.8 ~mx -all',
            ])
        );
    }

    #[DataProvider('loops')]
    public function testLoopIsReported(string $first, string $second): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('SPF loop: a.test > b.test > a.test');

        $this->flatten('v=spf1 include:a.test -all', ['a.test' => $first, 'b.test' => $second]);
    }

    public static function loops(): array
    {
        return [
            'include' => ['v=spf1 include:b.test -all', 'v=spf1 include:A.test -all'],
            'redirect' => ['v=spf1 redirect=b.test', 'v=spf1 redirect=a.test'],
        ];
    }

    public function testSameDomainMayBeIncludedTwice(): void
    {
        $this->assertSame('v=spf1 ip4:1.1.1.1 ip4:9.9.9.9 -all', $this->flatten(
            'v=spf1 include:a.test include:b.test -all',
            [
                'a.test' => 'v=spf1 include:c.test ip4:9.9.9.9 -all',
                'b.test' => 'v=spf1 include:c.test -all',
                'c.test' => 'v=spf1 ip4:1.1.1.1 -all',
            ]
        ));
    }

    public function testOwnTermsStayUnchanged(): void
    {
        $this->assertSame('v=spf1 a mx/24 ip4:1.2.3.4 -all', $this->flatten('v=spf1 a mx/24 ip4:1.2.3.4 -all'));
    }
}
