<?php

namespace Kanboard\Plugin\GumshoeFixture;

use Kanboard\Core\Plugin\Base;
use Kanboard\Plugin\Gumshoe\Http\Request;
use Kanboard\Plugin\Gumshoe\Http\Response;
use Kanboard\Plugin\Gumshoe\Http\Transport;
use Kanboard\Plugin\Gumshoe\Run\Scanner;
use Kanboard\Plugin\Vault\Secrets\SecretValue;
use RuntimeException;

/** For Test/e2e/mcp.mjs only: recorded GitHub, OSV and KEV answers, and a Vault stand-in that holds no real token. */
class Plugin extends Base
{
    public static int $skew = 0;

    public function initialize(): void
    {
        require_once PLUGINS_DIR.'/Gumshoe/Test/Fakes/FakeVaultSecrets.php';
        $config = $this->configModel;
        // Plugins load in directory order, so this may run before or after Gumshoe sets its own scanner.
        unset($this->container['gumshoeScanner'], $this->container['vaultSecrets']);
        $this->container['vaultSecrets'] = static fn () => new class($config) {
            public function __construct(private $config) {}
            public function available(): bool { return $this->config->get('fixture_vault', '0') === '1'; }
            public function describe(string $ref): object { return (object) ['ok' => true, 'reason' => null]; }
            public function read(string $consumer, string $ref, ?string $jobRef = null): SecretValue
            {
                return SecretValue::of('fixture_secret_value');
            }
        };
        $this->container['gumshoeScanner'] = static fn ($c) => new Scanner($c, new class implements Transport {
            public function send(#[\SensitiveParameter] Request $request, #[\SensitiveParameter] array $headers): Response
            {
                return Plugin::respond($request);
            }
        }, 'http://127.0.0.1/', static fn (): int => time() + Plugin::$skew);
    }

    public static function respond(Request $request): Response
    {
        $advisory = 'GHSA-mh6f-8j2x-4483';
        if ($request->operation === 'gh.list') {
            // The slice's time runs out after the repo list, so the first call must report more.
            self::$skew = 10;
        }
        return match ($request->operation) {
            'gh.list' => self::json([self::repo(1, 'yaml', 0), self::repo(2, 'idle', 400)]),
            'gh.branch' => self::json(['commit' => ['sha' => sha1('head'), 'commit' => ['tree' => ['sha' => sha1('tree')]]]]),
            'gh.tree' => self::json(['truncated' => false, 'tree' => [
                ['path' => 'package-lock.json', 'type' => 'blob', 'mode' => '100644', 'sha' => sha1('lock'), 'size' => 1024],
            ]]),
            'gh.blob' => self::json(['lockfileVersion' => 3, 'packages' => ['node_modules/flatmap-stream' => [
                'version' => '0.1.1', 'resolved' => 'https://registry.npmjs.org/flatmap-stream/-/flatmap-stream-0.1.1.tgz',
            ]]]),
            'osv.querybatch' => self::json(['results' => [['vulns' => [['id' => $advisory, 'modified' => '2021-09-15T20:08:26Z']]]]]),
            'osv.vulns' => new Response(200, [], file_get_contents(PLUGINS_DIR."/Gumshoe/Test/fixtures/osv/vulns/$advisory.json")),
            'gh.advisories' => new Response(200, [], '[]'),
            'kev' => self::json(['vulnerabilities' => [['cveID' => 'CVE-2018-16492']]]),
            default => throw new RuntimeException('Unexpected fixture request'),
        };
    }

    private static function repo(int $id, string $name, int $idleDays): array
    {
        return [
            'id' => $id, 'name' => $name, 'owner' => ['login' => 'symfony', 'id' => 17], 'private' => false, 'fork' => false,
            'archived' => false, 'pushed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - $idleDays * 86400), 'default_branch' => 'main',
        ];
    }

    private static function json(array $body): Response
    {
        return new Response(200, [], json_encode($body, JSON_THROW_ON_ERROR));
    }

    public function getPluginName(): string { return 'GumshoeFixture'; }
    public function getPluginDescription(): string { return 'Recorded answers for the Gumshoe MCP check.'; }
    public function getPluginAuthor(): string { return 'Carmelo Santana'; }
    public function getPluginVersion(): string { return '1.0.0'; }
    public function getCompatibleVersion(): string { return '>=1.2.47'; }
}
