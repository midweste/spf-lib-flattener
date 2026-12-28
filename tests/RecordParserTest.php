<?php

declare(strict_types=1);

namespace SpfLibFlattener\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SpfLibFlattener\RecordParser;
use SpfLibFlattener\RecordSplitter;
use SpfLibFlattener\SpfFlattener;

class RecordParserTest extends TestCase
{
    public function testValidRecordIsParsed(): void
    {
        $this->assertSame('v=spf1 mx ip4:1.2.3.4 -all', (string) RecordParser::parse('v=spf1 mx ip4:1.2.3.4 -all'));
    }

    #[DataProvider('unusableRecords')]
    public function testUnusableRecordIsReportedEverywhere(string $message, string $spf): void
    {
        $uses = [
            fn () => RecordParser::parse($spf),
            fn () => RecordSplitter::createFromTxt($spf),
            fn () => SpfFlattener::createFromText('own.test', $spf),
        ];
        foreach ($uses as $use) {
            try {
                $use();
            } catch (\RuntimeException $e) {
                $this->assertStringContainsString($message, $e->getMessage());
                continue;
            }
            $this->fail('Expected an exception');
        }
    }

    public static function unusableRecords(): array
    {
        return [
            'other text' => ['Not an SPF record: google-site-verification=x', 'google-site-verification=x'],
            'unknown term' => ['nonsense', 'v=spf1 nonsense -all'],
            'too many lookups' => ['Invalid SPF record: ', 'v=spf1 ' . implode(' ', array_map(
                fn (int $i): string => "a:h$i.test",
                range(1, 11)
            )) . ' -all'],
        ];
    }
}
