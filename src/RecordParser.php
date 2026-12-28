<?php

declare(strict_types=1);

namespace SpfLibFlattener;

use SPFLib\Decoder;
use SPFLib\Record;
use SPFLib\SemanticValidator;

class RecordParser
{
    /**
     * @throws \RuntimeException when the text is not an SPF record, or not a valid one
     */
    public static function parse(string $spf): Record
    {
        try {
            $record = (new Decoder())->getRecordFromTXT($spf);
        } catch (\Throwable $e) {
            throw new \RuntimeException($e->getMessage(), 0, $e);
        }
        if ($record === null) {
            throw new \RuntimeException(sprintf('Not an SPF record: %s', $spf));
        }
        $issues = (new SemanticValidator())->validate($record);
        if ($issues !== []) {
            throw new \RuntimeException(sprintf('Invalid SPF record: %s', implode(', ', array_map('strval', $issues))));
        }
        return $record;
    }
}
