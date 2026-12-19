<?php

namespace Kanboard\Plugin\Gumshoe\Test;

use Closure;
use Kanboard\Plugin\Gumshoe\Plugin;
use PHPUnit\Framework\TestCase;
use Pimple\Container;

require_once __DIR__.'/bootstrap.php';

/** The contract's description rules, checked against this plugin's own manifest. */
final class McpManifestTest extends TestCase
{
    /** Catches a version bump that misses one of the three places. */
    public function testVersionsAgree(): void
    {
        $plugin = json_decode(file_get_contents(__DIR__.'/../plugin.json'), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('Gumshoe', self::manifest()['plugin']);
        self::assertSame($plugin['version'], self::manifest()['version']);
        self::assertSame($plugin['version'], (new Plugin(new Container()))->getPluginVersion());
    }

    /** Catches a handler renamed on one side only, and one no action uses. */
    public function testEveryActionHasItsHandler(): void
    {
        $handlers = (new Plugin(new Container()))->getMcpHandlers();
        $used = [];
        foreach (self::manifest()['tools'] as $tool) {
            foreach ($tool['actions'] as $action) {
                self::assertInstanceOf(Closure::class, $handlers[$action['handler']] ?? null);
                self::assertArrayNotHasKey('procedure', $action);
                $used[] = $action['handler'];
            }
        }
        self::assertEqualsCanonicalizing(array_keys($handlers), $used);
    }

    /** Catches opening a write to read-only tokens, and moving a tool off the admin endpoint. */
    public function testOnlyTheReportIsOpenToReadTokens(): void
    {
        $readTokens = $readOnly = [];
        foreach (self::manifest()['tools'] as $tool) {
            self::assertSame(['admin'], $tool['profiles']);
            $readTokens[$tool['name']] = $tool['readTokens'] ?? false;
            $readOnly[$tool['name']] = $tool['annotations']['readOnlyHint'];
        }
        $expected = ['gumshoe_report' => true, 'gumshoe_scan' => false, 'gumshoe_watch' => false];
        self::assertSame($expected, $readTokens);
        self::assertSame($expected, $readOnly);
    }

    /** Catches offering exclude to agents. */
    public function testAgentsAreOfferedOnlyAutoAndPin(): void
    {
        $watch = array_column(self::manifest()['tools'], null, 'name')['gumshoe_watch'];
        self::assertSame(['auto', 'pin'], $watch['argumentSchemas']['mode']['enum']);
    }

    /** Catches text over the contract's budget and an argument that no action takes. */
    public function testDescriptionsKeepToTheBudget(): void
    {
        $tools = self::manifest()['tools'];
        self::assertLessThanOrEqual(3, count($tools));
        foreach ($tools as $tool) {
            $name = $tool['name'];
            self::assertMatchesRegularExpression('/\Agumshoe_[a-z]+\z/', $name);
            self::assertLessThanOrEqual(32, strlen($name));
            self::assertMatchesRegularExpression('/\AGumshoe [a-z ]+\z/', $tool['title']);
            self::assertLessThanOrEqual(64, strlen($tool['title']));

            $description = $tool['description'];
            self::assertStringContainsString('Gumshoe', $description);
            self::assertGreaterThanOrEqual(200, strlen($description), $name);
            self::assertLessThanOrEqual(600, strlen($description), $name);
            $sentences = preg_split('/(?<=\.)\s+/', $description);
            self::assertGreaterThanOrEqual(2, count($sentences));
            self::assertLessThanOrEqual(5, count($sentences), $name);
            self::assertLessThan(250, strlen($sentences[0]));
            self::assertLessThanOrEqual(8, count($tool['actions']));

            $usage = [];
            foreach ($tool['actions'] as $action) {
                foreach ($action['params'] as $group => $arguments) {
                    foreach ($arguments as $argument) {
                        $usage[$argument][] = $action['name']." ($group)";
                    }
                }
            }
            self::assertEqualsCanonicalizing(array_keys($usage), array_keys($tool['argumentSchemas']));
            // As McpServer publishes it: FoldSpec adds the action argument and the "Used by" text.
            $properties = ['action' => ['type' => 'string', 'enum' => array_column($tool['actions'], 'name'), 'description' => 'Action to run']];
            foreach ($tool['argumentSchemas'] as $argument => $schema) {
                self::assertLessThanOrEqual(160, strlen($schema['description'] ?? ''), "$name $argument");
                $schema['description'] = trim(($schema['description'] ?? '').' Used by '.implode(', ', $usage[$argument]).'.');
                $properties[$argument] = $schema;
            }
            $published = json_encode(['type' => 'object', 'properties' => $properties, 'required' => ['action']], JSON_THROW_ON_ERROR);
            self::assertLessThan(5000, strlen($published), $name);
        }
        self::assertStringNotContainsString('—', json_encode($tools, JSON_UNESCAPED_UNICODE));
    }

    private static function manifest(): array
    {
        return json_decode(file_get_contents(__DIR__.'/../mcp-tools.json'), true, flags: JSON_THROW_ON_ERROR);
    }
}
