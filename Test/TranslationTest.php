<?php

namespace Kanboard\Plugin\Gumshoe\Test;

use Dom\HTMLDocument;
use FilesystemIterator;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

final class TranslationTest extends TestCase
{
    public function testEveryTemplateStringIsTranslated(): void
    {
        $root = __DIR__.'/../Template';
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
        $untranslated = [];
        foreach ($files as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $markup = '';
            foreach (token_get_all(file_get_contents($file->getPathname())) as $token) {
                if (is_array($token) && $token[0] === T_INLINE_HTML) {
                    $markup .= $token[1];
                }
            }
            $document = HTMLDocument::createFromString('<!doctype html><meta charset="utf-8">'.$markup, LIBXML_NOERROR);
            $xpath = new \Dom\XPath($document);
            foreach ($xpath->query('//text() | //@placeholder | //@aria-label | //@title') as $node) {
                $string = trim($node->nodeValue);
                if (preg_match('/[^\p{P}\p{Z}\s]/u', $string)) {
                    $untranslated[] = substr($file->getPathname(), strlen($root) + 1).': '.$string;
                }
            }
        }
        $this->assertSame([], $untranslated, "Untranslated template text:\n".implode("\n", $untranslated));
    }
}
