<?php

namespace Kanboard\Plugin\Gumshoe\Test;

use Closure;
use InvalidArgumentException;
use JsonRPC\Exception\AccessDeniedException;
use Kanboard\Core\Security\Role;
use Kanboard\Plugin\Gumshoe\Advisory\AdvisoryCache;
use Kanboard\Plugin\Gumshoe\Http\Response;
use Kanboard\Plugin\Gumshoe\Model\SettingsModel;
use Kanboard\Plugin\Gumshoe\Plugin;
use Kanboard\Plugin\Gumshoe\Run\RunLog;
use Kanboard\Plugin\Gumshoe\Run\Scanner;
use Kanboard\Plugin\Gumshoe\Run\WriterLease;
use Kanboard\Plugin\Gumshoe\Test\Fakes\FakeTransport;
use Kanboard\Plugin\Gumshoe\Watch\WatchRules;
use Kanboard\Plugin\Vault\Secrets\SecretValue;
use KanboardTests\units\Base;
use PDO;

use function Kanboard\Plugin\Gumshoe\Schema\version_1;

require_once 'tests/units/Base.php';
require_once __DIR__.'/bootstrap.php';
require_once __DIR__.'/ReleasesConnection.php';
require_once __DIR__.'/Fakes/FakeTransport.php';
require_once __DIR__.'/Fakes/FakeVaultSecrets.php';

/** Each test names the mutation it catches. */
final class McpToolsTest extends Base
{
    use ReleasesConnection;

    private const TOKEN = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789';
    private const SYMFONY = 1;
    private const CONSOLE = 2;
    private const FLEX = 3;
    private const YAML = 4;
    private const FOREIGN = 5;
    private const TWIG_CONSOLE = 6;

    private PDO $pdo;
    private FakeTransport $transport;
    private int $board;

    protected function setUp(): void
    {
        parent::setUp();
        require_once __DIR__.'/../Schema/'.ucfirst(DB_DRIVER).'.php';
        $this->pdo = $this->container['db']->getConnection();
        version_1($this->pdo);
        $this->pdo->exec("INSERT INTO gumshoe_owners (watch_id, login, kind, token_ref, token_status) VALUES
            (1, 'symfony', 'org', 'vault://17/token', 'ok'), (2, 'laravel', 'org', NULL, 'missing'), (1, 'twigphp', 'org', NULL, 'missing')");
        $repo = $this->pdo->prepare('INSERT INTO gumshoe_repos (owner_id, name, github_id, pushed_at, mode, private, outcome) VALUES (?, ?, ?, ?, ?, ?, ?)');
        $repo->execute([1, 'symfony', 9001, time(), 'auto', 0, 'partial']);
        $repo->execute([1, 'console', 9002, 1, 'auto', 1, null]);
        $repo->execute([1, 'flex', 9003, time(), 'exclude', 0, null]);
        $repo->execute([1, 'yaml', 9004, 1, 'pin', 0, 'complete']);
        $repo->execute([2, 'framework', 9005, time(), 'auto', 0, null]);
        $repo->execute([3, 'console', 9006, 1, 'auto', 0, null]);
        $this->board = $this->container['projectModel']->create(['name' => 'Dependencies']);
        $this->pdo->exec('UPDATE gumshoe_settings SET project_id = '.$this->board);

        $this->container['vaultSecrets'] = new class {
            public bool $ready = true;
            public int $described = 0;
            public int $reads = 0;
            public function available(): bool { return $this->ready; }
            public function describe(string $ref): object { $this->described++; return (object) ['ok' => true, 'reason' => null]; }
            public function read(string $consumer, string $ref, ?string $jobRef = null): SecretValue
            {
                $this->reads++;
                return SecretValue::of('fixture_secret_never_returned');
            }
        };
        $this->transport = new FakeTransport();
        $this->container['gumshoeScanner'] = new Scanner($this->container, $this->transport, 'https://kanboard.example');
        $_SESSION['user'] = $this->container['userModel']->getById(1);
    }

    // Access

    public static function handlers(): array
    {
        return [
            'overview' => ['reportOverview', []],
            'findings' => ['listFindings', []],
            'finding' => ['getFinding', ['finding_id' => 1]],
            'repos' => ['listRepos', []],
            'repo' => ['getRepo', ['repo_id' => 1]],
            'runs' => ['listRuns', []],
            'start' => ['startScan', ['job' => 'inventory']],
            'set_mode' => ['setRepoModes', ['repos' => ['symfony/symfony'], 'mode' => 'pin']],
        ];
    }

    public static function deniedCallers(): iterable
    {
        foreach (self::handlers() as $action => [$handler, $args]) {
            foreach (['manager', 'user', 'project manager', 'nobody'] as $caller) {
                yield "$action as $caller" => [$handler, $args, $caller];
            }
        }
    }

    /**
     * Catches dropping requireAdmin() from any one handler, or weakening it to a logged-in or project check.
     *
     * @dataProvider deniedCallers
     */
    public function testOnlyAppAdminsMayCallAnyHandler(string $handler, array $args, string $caller): void
    {
        $this->finding('lodash');
        $users = $this->container['userModel'];
        $id = $caller === 'nobody' ? null : $users->create([
            'username' => 'testuser', 'role' => $caller === 'manager' ? Role::APP_MANAGER : Role::APP_USER,
        ]);
        if ($caller === 'project manager') {
            $this->container['projectUserRoleModel']->addUser($this->board, $id, Role::PROJECT_MANAGER);
        }
        if ($id === null) {
            unset($_SESSION['user']);
        } else {
            $_SESSION['user'] = $users->getById($id);
        }
        $before = $this->snapshot();
        try {
            $this->call($handler, $args);
            self::fail('The call was allowed.');
        } catch (AccessDeniedException) {
            self::assertSame($before, $this->snapshot());
            self::assertSame([], $this->transport->requests);
        }
    }

    /** Catches a check so strict that it refuses the app admin too. */
    public function testAppAdminsMayCallEveryHandler(): void
    {
        $this->finding('lodash');
        foreach (self::handlers() as [$handler, $args]) {
            self::assertNotSame([], $this->call($handler, $args));
        }
    }

    /** Catches a lookup that skips the watch check, or one that answers an unknown id with an empty row. */
    public function testUnknownAndForeignIdsAreRefused(): void
    {
        $this->assertRefused('Unknown finding_id', 'getFinding', ['finding_id' => 999]);
        $this->assertRefused('Unknown run_id', 'listRuns', ['run_id' => 999]);
        foreach ([999, self::FOREIGN] as $id) {
            $this->assertRefused('Unknown repo_id', 'getRepo', ['repo_id' => $id]);
            $this->assertRefused('Unknown repo_id', 'listFindings', ['repo_id' => $id]);
        }
        self::assertNotContains(self::FOREIGN, array_column($this->call('listRepos', ['watch' => 'all'])['repos'], 'repo_id'));
        $this->assertRefused('laravel/framework', 'setRepoModes', ['repos' => ['laravel/framework'], 'mode' => 'pin']);
        self::assertSame('auto', $this->mode(self::FOREIGN));
    }

    /** A finding can touch a repo of another watch. Catches dropping the watch filter from the finding's lists. */
    public function testFindingLeavesOutReposOfAnotherWatch(): void
    {
        $id = $this->finding('lodash');
        $this->affect($id, self::SYMFONY);
        $this->affect($id, self::FOREIGN);
        $this->expose($id, self::SYMFONY, '4.17.20');
        $this->expose($id, self::FOREIGN, '4.17.19');
        $finding = $this->call('getFinding', ['finding_id' => $id]);
        self::assertSame(['symfony/symfony'], array_column($finding['repos'], 'full_name'));
        self::assertSame(['symfony/symfony'], array_column($finding['exposures'], 'full_name'));
        self::assertSame(1, $finding['affected_repos']);
    }

    // Arguments

    public static function badArguments(): array
    {
        return [
            'limit 0' => ['listFindings', ['limit' => 0]],
            'limit 51' => ['listFindings', ['limit' => 51]],
            'repos limit 51' => ['listRepos', ['limit' => 51]],
            'runs limit 51' => ['listRuns', ['limit' => 51]],
            'negative offset' => ['listRepos', ['offset' => -1]],
            'status' => ['listFindings', ['status' => 'merged']],
            'priority' => ['listFindings', ['priority' => 'urgent\' OR 1=1']],
            'watch' => ['listRepos', ['watch' => 'some']],
            'finding_id 0' => ['getFinding', ['finding_id' => 0]],
            'repo_id text' => ['getRepo', ['repo_id' => '1 OR 1=1']],
            'job' => ['startScan', ['job' => 'gumshoe.inventory']],
            'no repos' => ['setRepoModes', ['repos' => [], 'mode' => 'pin']],
            '51 repos' => ['setRepoModes', ['repos' => array_fill(0, 51, 'symfony/symfony'), 'mode' => 'pin']],
            'nested repos' => ['setRepoModes', ['repos' => [['symfony/symfony']], 'mode' => 'pin']],
            'exclude stays with people' => ['setRepoModes', ['repos' => ['symfony/symfony'], 'mode' => 'exclude']],
        ];
    }

    /**
     * Catches widening a bound or an allowed value, above all letting an agent exclude a repo.
     *
     * @dataProvider badArguments
     */
    public function testArgumentsOutsideTheirBoundsAreRefused(string $handler, array $args): void
    {
        $before = $this->snapshot();
        $this->assertRefused('', $handler, $args);
        self::assertSame($before, $this->snapshot());
    }

    /** Catches an off-by-one in the limit or in next_offset. */
    public function testFindingPagesEndWithoutANextOffset(): void
    {
        for ($i = 1; $i <= 51; $i++) {
            $this->finding('package-'.$i);
        }
        self::assertCount(20, $this->call('listFindings')['findings']);
        $one = $this->call('listFindings', ['limit' => 1]);
        self::assertSame([1, 51, 1], [count($one['findings']), $one['total'], $one['next_offset']]);
        $fifty = $this->call('listFindings', ['limit' => 50]);
        self::assertSame([50, 50], [count($fifty['findings']), $fifty['next_offset']]);
        $last = $this->call('listFindings', ['limit' => 50, 'offset' => 50]);
        self::assertCount(1, $last['findings']);
        self::assertArrayNotHasKey('next_offset', $last);
        $exact = $this->call('listFindings', ['limit' => 1, 'offset' => 50]);
        self::assertArrayNotHasKey('next_offset', $exact);
        self::assertSame(['findings' => [], 'total' => 51], $this->call('listFindings', ['offset' => 99]));

        $repos = $this->call('listRepos', ['watch' => 'all', 'limit' => 2]);
        self::assertSame([2, 5, 2], [count($repos['repos']), $repos['total'], $repos['next_offset']]);
        self::assertArrayNotHasKey('next_offset', $this->call('listRepos', ['watch' => 'all', 'limit' => 2, 'offset' => 4]));
    }

    // Findings

    /** Catches a wrong status, priority or repo filter, a wrong order, and merged rows in a list. */
    public function testFindingFiltersAndOrder(): void
    {
        $low = $this->finding('low-pkg', 'low');
        $urgent = $this->finding('urgent-pkg', 'urgent');
        $high = $this->finding('high-pkg', 'high');
        $fixed = $this->finding('fixed-pkg', 'high', 'fixed');
        $dismissed = $this->finding('dismissed-pkg', 'normal', 'dismissed');
        $this->finding('merged-pkg', 'urgent', 'merged');
        $ids = fn (array $args): array => array_column($this->call('listFindings', $args)['findings'], 'finding_id');

        self::assertSame([$urgent, $high, $low], $ids([]));
        self::assertSame([$urgent, $high, $low], $ids(['status' => 'open']));
        self::assertSame([$fixed], $ids(['status' => 'fixed']));
        self::assertSame([$dismissed], $ids(['status' => 'dismissed']));
        self::assertSame([$urgent, $high, $fixed, $dismissed, $low], $ids(['status' => 'all']));
        self::assertSame([$high], $ids(['priority' => 'high']));
        self::assertSame([$high, $fixed], $ids(['priority' => 'high', 'status' => 'all']));
        self::assertSame([], $ids(['priority' => 'normal']));

        $this->affect($high, self::SYMFONY);
        $this->affect($low, self::SYMFONY, 'fixed');
        $this->affect($fixed, self::SYMFONY, 'fixed');
        $this->affect($urgent, self::CONSOLE);
        self::assertSame([$high], $ids(['repo_id' => self::SYMFONY]), 'An open finding already fixed in this repo is not open there.');
        self::assertSame([$fixed], $ids(['repo_id' => self::SYMFONY, 'status' => 'fixed']));
        self::assertSame([$high, $fixed, $low], $ids(['repo_id' => self::SYMFONY, 'status' => 'all']));
    }

    /** Catches returning a task that another finding or a person's edit owns, and reading is_active the wrong way round. */
    public function testFindingReturnsOnlyItsOwnTask(): void
    {
        $id = $this->finding('lodash', 'high');
        $task = $this->container['taskCreationModel']->create([
            'title' => 'Finding', 'project_id' => $this->board, 'reference' => 'gumshoe:finding:'.$id,
        ]);
        $this->pdo->exec("UPDATE gumshoe_findings SET task_id = $task, project_id = {$this->board}, last_synced_at = 1700000000");
        $this->pdo->exec('UPDATE gumshoe_groups SET malware = 1, cvss_max = 9.8');
        $this->affect($id, self::SYMFONY);
        self::assertSame([
            'finding_id' => $id, 'package' => 'lodash', 'ecosystem' => 'npm', 'advisory_id' => 'GHSA-lodash',
            'priority' => 'high', 'status' => 'open', 'malware' => true, 'kev' => false, 'cvss' => 9.8, 'affected_repos' => 1,
            'task_id' => $task, 'project_id' => $this->board, 'task_open' => true, 'last_synced_at' => '2023-11-14T22:13:20Z',
        ], $this->call('listFindings')['findings'][0]);

        $this->container['taskStatusModel']->close($task);
        self::assertFalse($this->call('listFindings')['findings'][0]['task_open']);

        $this->pdo->exec("UPDATE tasks SET reference = 'gumshoe:finding:777' WHERE id = $task");
        $row = $this->call('getFinding', ['finding_id' => $id]);
        self::assertSame([null, null, null], [$row['task_id'], $row['project_id'], $row['task_open']]);
    }

    /** Catches returning more than 100 exposures, cutting without saying so, and unbounded advisory text. */
    public function testFindingDetailIsBounded(): void
    {
        $id = $this->finding('lodash');
        $this->affect($id, self::SYMFONY);
        for ($i = 1; $i <= 100; $i++) {
            $this->expose($id, self::SYMFONY, '1.0.'.$i);
        }
        $alias = $this->pdo->prepare('INSERT INTO gumshoe_group_aliases (alias, group_id) VALUES (?, 1)');
        $alias->execute(['GHSA-lodash']);
        $alias->execute(['CVE-2021-23337']);
        (new AdvisoryCache($this->pdo))->put('osv', 'CVE-2021-23337', ['summary' => "Command\ninjection ".str_repeat('x', 1200)], null, 1);
        $finding = $this->call('getFinding', ['finding_id' => $id]);
        self::assertCount(100, $finding['exposures']);
        self::assertFalse($finding['truncated']);
        self::assertSame(['CVE-2021-23337'], $finding['aliases']);
        self::assertStringStartsWith('Command injection x', $finding['advisory_text']);
        self::assertSame(1000, mb_strlen($finding['advisory_text']));

        $this->expose($id, self::SYMFONY, '1.0.101');
        $finding = $this->call('getFinding', ['finding_id' => $id]);
        self::assertCount(100, $finding['exposures']);
        self::assertTrue($finding['truncated']);
    }

    // Repos

    /** Catches a filter that disagrees with the watch rules, and leaking a GitHub id through a renamed row. */
    public function testRepoFiltersAgreeWithTheWatchRules(): void
    {
        $ids = fn (string $watch): array => array_column($this->call('listRepos', ['watch' => $watch])['repos'], 'repo_id');
        self::assertSame([self::SYMFONY, self::YAML], array_column($this->call('listRepos')['repos'], 'repo_id'));
        self::assertSame([self::SYMFONY, self::YAML], $ids('watched'));
        self::assertSame([self::CONSOLE, self::FLEX, self::TWIG_CONSOLE], $ids('unwatched'));
        self::assertSame([self::YAML], $ids('pinned'));
        self::assertSame([self::FLEX], $ids('excluded'));

        $rules = new WatchRules((new SettingsModel($this->pdo))->get(), time());
        $all = $this->call('listRepos', ['watch' => 'all'])['repos'];
        self::assertCount(5, $all);
        foreach ($all as $row) {
            $repo = $this->pdo->query('SELECT * FROM gumshoe_repos WHERE id = '.$row['repo_id'])->fetch(PDO::FETCH_ASSOC);
            self::assertSame($rules->watched(['enabled' => 1], $repo), $row['watched']);
            self::assertSame($rules->reason(['enabled' => 1], $repo), $row['reason']);
        }
        self::assertSame([
            'repo_id' => self::CONSOLE, 'full_name' => 'symfony/console', 'private' => true, 'mode' => 'auto', 'watched' => false,
            'outcome' => null, 'last_complete_at' => null, 'gaps' => ['private' => 0, 'denied' => 0, 'unqueryable' => 0],
        ], array_diff_key($all[1], ['reason' => 0]));

        $this->pdo->exec("UPDATE gumshoe_repos SET name = 'symfony~gone~9001', gone_at = 1 WHERE id = 1");
        $gone = $this->call('listRepos', ['watch' => 'all'])['repos'][0];
        self::assertSame(['symfony/symfony', false, 'gone'], [$gone['full_name'], $gone['watched'], $gone['reason']]);
    }

    /** Catches mixing repos, and dropping the caps or the truncated flag. */
    public function testRepoDetailIsScopedAndBounded(): void
    {
        $open = $this->finding('lodash', 'high');
        $this->affect($open, self::SYMFONY);
        $this->affect($this->finding('other'), self::CONSOLE);
        $this->expose($open, self::SYMFONY, '4.17.20');
        $this->pdo->exec("INSERT INTO gumshoe_deps (lockfile_id, ecosystem, name, version, scope, egress) VALUES
            (1, 'npm', 'lodash', '4.17.20', 'prod', 'public'), (1, 'npm', '@acme/ui', '1.0.0', 'prod', 'private')");
        $this->change(self::SYMFONY, 'lodash', '4.17.19', '4.17.20');
        $this->change(self::CONSOLE, 'elsewhere', '1', '2');

        $repo = $this->call('getRepo', ['repo_id' => self::SYMFONY]);
        self::assertSame(['symfony/symfony', true, 'partial'], [$repo['full_name'], $repo['watched'], $repo['outcome']]);
        self::assertSame(['private' => 1, 'denied' => 0, 'unqueryable' => 0], $repo['gaps']);
        self::assertSame(['npm' => 2], $repo['dependencies']);
        self::assertSame([['path' => 'package-lock.json', 'status' => 'ok']], $repo['lockfiles']);
        self::assertSame([[
            'kind' => 'changed', 'ecosystem' => 'npm', 'name' => 'lodash', 'from_version' => '4.17.19', 'to_version' => '4.17.20',
            'path' => 'package-lock.json', 'created_at' => '2023-11-14T22:13:20Z',
        ]], $repo['changes']);
        self::assertSame([[
            'finding_id' => $open, 'package' => 'lodash', 'ecosystem' => 'npm', 'advisory_id' => 'GHSA-lodash', 'priority' => 'high',
            'state' => 'affected', 'task_id' => null, 'project_id' => null,
        ]], $repo['findings']);
        self::assertFalse($repo['truncated']);

        for ($i = 0; $i < 50; $i++) {
            $this->change(self::SYMFONY, 'package-'.$i, '1', '2');
        }
        $repo = $this->call('getRepo', ['repo_id' => self::SYMFONY]);
        self::assertCount(50, $repo['changes']);
        self::assertTrue($repo['truncated']);
    }

    // Overview and runs

    /** Catches wrong counts, a wrong token state and a missing blocker. */
    public function testOverview(): void
    {
        $this->finding('lodash', 'urgent');
        $overview = $this->call('reportOverview');
        self::assertSame([], $overview['blockers']);
        self::assertSame(['urgent' => 1, 'high' => 0, 'normal' => 0, 'low' => 0], $overview['findings']);
        self::assertSame(['total' => 5, 'watched' => 2, 'pinned' => 1, 'excluded' => 1], $overview['repos']);
        self::assertSame([
            ['login' => 'symfony', 'enabled' => true, 'token_state' => 'ok', 'token_expires_at' => null, 'repos' => 4, 'watched' => 2],
            ['login' => 'twigphp', 'enabled' => true, 'token_state' => 'missing', 'token_expires_at' => null, 'repos' => 1, 'watched' => 0],
        ], $overview['owners']);
        self::assertNull($overview['active_run']);
        self::assertSame(['inventory' => null, 'recheck' => null], $overview['last_runs']);
        self::assertSame('visits', $overview['runs_by']);
        self::assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $overview['next_due']);
        self::assertSame(['project_id' => $this->board, 'name' => 'Dependencies', 'is_public' => false], $overview['board']);
        self::assertSame(['scanning' => true, 'hourly' => true, 'forks' => false, 'archived' => false, 'window_days' => 90], $overview['settings']);
        self::assertStringContainsString('SourcesController', $overview['settings_url']);
        self::assertStringStartsWith('http', $overview['settings_url']);

        $this->pdo->exec('UPDATE gumshoe_owners SET token_expires_at = '.(time() + 86400).' WHERE id = 1');
        self::assertSame('expiring', $this->call('reportOverview')['owners'][0]['token_state']);
        $this->pdo->exec('UPDATE gumshoe_settings SET scanning = 0, hourly = 0, project_id = NULL');
        $this->pdo->exec('UPDATE gumshoe_owners SET token_ref = NULL');
        $this->container['vaultSecrets']->ready = false;
        $overview = $this->call('reportOverview');
        self::assertSame(['scanning_off', 'hourly_off', 'vault_unavailable', 'no_token', 'no_board'], $overview['blockers']);
        self::assertNull($overview['next_due']);
        self::assertNull($overview['board']);
        $this->pdo->exec('UPDATE gumshoe_settings SET project_id = '.$this->board);
        $this->container['projectModel']->enablePublicAccess($this->board);
        self::assertContains('board_public', $this->call('reportOverview')['blockers']);
    }

    /** Catches returning raw statuses or counts, a class name with its namespace, and a silent cut. */
    public function testRuns(): void
    {
        $log = new RunLog($this->pdo);
        $first = (int) $log->start('gumshoe.inventory', 'cli', 'discover', 1700000000)['id'];
        $log->saveCounts($first, ['complete' => 3, 'failed_owners' => [1, 2], 'project_unavailable' => 2,
            'project_unavailable_message' => 'raw', 'stalled' => ['unit' => ['sync', 'raw']]]);
        $log->finish($first, 'failed', 1700000060, 'Kanboard\\Plugin\\Gumshoe\\Http\\HttpFailure', 1700000120);
        $second = (int) $log->start('gumshoe.osv-recheck', 'web', 'query', 1700000200)['id'];

        self::assertSame(['runs' => [[
            'run_id' => $first, 'job' => 'inventory', 'trigger' => 'cli', 'phase' => 'discover', 'status' => 'failed',
            'started_at' => '2023-11-14T22:13:20Z', 'finished_at' => '2023-11-14T22:14:20Z', 'retry_at' => '2023-11-14T22:15:20Z',
            'counts' => ['complete' => 3, 'failed_owners' => 2], 'problems' => ['project_unavailable'], 'error' => 'HttpFailure',
        ]], 'truncated' => false], $this->call('listRuns', ['run_id' => $first]));

        // ScanSlice keeps the class of an unexpected failure in the counts until it gives up on the third.
        // PHP names an anonymous class after its file, behind a NUL.
        $log->saveCounts($second, ['unexpected' => ['count' => 1, 'class' => "PDOException@anonymous\0/srv/kanboard/Secret.php:7$0"]]);
        self::assertSame('PDOException', $this->call('listRuns', ['run_id' => $second])['runs'][0]['error']);

        $newest = $this->call('listRuns', ['limit' => 1]);
        self::assertSame([$second, 'recheck', 'in_progress', null], [$newest['runs'][0]['run_id'], $newest['runs'][0]['job'],
            $newest['runs'][0]['status'], $newest['runs'][0]['finished_at']]);
        self::assertTrue($newest['truncated']);
        self::assertFalse($this->call('listRuns', ['limit' => 2])['truncated']);
        self::assertSame($second, $this->call('reportOverview')['active_run']['run_id']);
        self::assertSame($first, $this->call('reportOverview')['last_runs']['inventory']['run_id']);
    }

    // Leaks and writes

    /** Catches returning token_ref, dep sources, GitHub ids, SHAs or text that skipped the label. */
    public function testNoHandlerReturnsASecret(): void
    {
        $url = 'git+https://bot:hunter2@git.example/pkg.git';
        $id = $this->finding(self::TOKEN);
        $this->affect($id, self::SYMFONY);
        $this->expose($id, self::SYMFONY, $url);
        $this->pdo->prepare('INSERT INTO gumshoe_deps (lockfile_id, ecosystem, name, version, scope, source, egress)
            VALUES (1, ?, ?, ?, ?, ?, ?)')->execute(['npm', self::TOKEN, $url, 'prod', 'https://registry.example/source', 'private']);
        // An email address as the user name: the password follows the second @ sign from the right.
        $this->change(self::SYMFONY, self::TOKEN, 'git+https://bot@corp.example:hunter2@git.example/pkg.git', "1.0\n".self::TOKEN);
        (new AdvisoryCache($this->pdo))->put('osv', 'GHSA-'.self::TOKEN, ['summary' => 'Use '.self::TOKEN], null, 1);
        $this->pdo->exec("UPDATE gumshoe_repos SET head_sha = 'headsha', tree_sha = 'treesha'");

        $output = '';
        foreach (self::handlers() as $name => [$handler, $args]) {
            $output .= json_encode($this->call($handler, $args), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        }
        self::assertStringContainsString('[redacted]', $output);
        self::assertStringContainsString('git+https://git.example/pkg.git', $output);
        foreach ([self::TOKEN, 'hunter2', 'vault://', 'registry.example', 'fixture_secret', 'headsha', 'treesha', '900', 'blobsha', 'holder'] as $secret) {
            self::assertStringNotContainsString($secret, $output);
        }
    }

    /** Read-only tokens may call the six reads. Catches any insert, such as seeding the owners, and any Vault call that locks. */
    public function testReadsWriteNothing(): void
    {
        $id = $this->finding('lodash');
        $this->affect($id, self::SYMFONY);
        $reads = array_slice(self::handlers(), 0, 6);
        $check = function (array $reads): void {
            $before = $this->snapshot();
            foreach ($reads as [$handler, $args]) {
                $this->call($handler, $args);
            }
            self::assertSame($before, $this->snapshot());
        };
        $check($reads);
        $this->pdo->exec('DELETE FROM gumshoe_repos');
        $this->pdo->exec('DELETE FROM gumshoe_owners');
        unset($reads['repo']);
        $check($reads);
        self::assertSame([0, 0], [$this->container['vaultSecrets']->described, $this->container['vaultSecrets']->reads]);
        self::assertSame([], $this->transport->requests);
    }

    // Repo modes

    /** Catches a wrong previous mode, a wrong diff, and a write when nothing changes. */
    public function testSetModePinsAndCanBeUndone(): void
    {
        $result = $this->call('setRepoModes', ['repos' => ['symfony/console', 'SYMFONY/Console', 'symfony/yaml'], 'mode' => 'pin']);
        self::assertSame([
            'changed' => [['repo_id' => self::CONSOLE, 'full_name' => 'symfony/console', 'previous_mode' => 'auto', 'mode' => 'pin']],
            'added' => ['symfony/console'], 'dropped' => [],
        ], $result);
        self::assertSame(['pin', 1], [$this->mode(self::CONSOLE), $this->revision()]);

        $same = $this->call('setRepoModes', ['repos' => ['symfony/console'], 'mode' => 'pin']);
        self::assertSame(['changed' => [], 'added' => [], 'dropped' => []], $same);
        self::assertSame(1, $this->revision());

        $undo = $this->call('setRepoModes', ['repos' => ['symfony/console'], 'mode' => 'auto']);
        self::assertSame(['symfony/console'], $undo['dropped']);
        self::assertSame(['auto', 2], [$this->mode(self::CONSOLE), $this->revision()]);
    }

    /** Catches a partial write, picking one of two matches, and an agent undoing a person's exclusion. */
    public function testSetModeRefusesTheWholeCallForOneBadName(): void
    {
        $this->assertRefused('symfony/nope', 'setRepoModes', ['repos' => ['symfony/console', 'symfony/nope'], 'mode' => 'pin']);
        $this->assertRefused('console', 'setRepoModes', ['repos' => ['console'], 'mode' => 'pin']);
        $this->assertRefused('[redacted]', 'setRepoModes', ['repos' => [self::TOKEN], 'mode' => 'pin']);
        foreach (['pin', 'auto'] as $mode) {
            $this->assertRefused('Excluded by a person: symfony/flex', 'setRepoModes', ['repos' => ['symfony/console', 'symfony/flex'], 'mode' => $mode]);
        }
        self::assertSame(['auto', 'exclude', 0], [$this->mode(self::CONSOLE), $this->mode(self::FLEX), $this->revision()]);

        $this->container['projectModel']->enablePublicAccess($this->board);
        $this->assertRefused('findings board is public', 'setRepoModes', ['repos' => ['symfony/console'], 'mode' => 'pin']);
        self::assertSame(['auto', 0], [$this->mode(self::CONSOLE), $this->revision()]);
    }

    /** Catches giving up on the first conflict, retrying forever, and reusing the stale state on the retry. */
    public function testSetModeRereadsAfterAConflict(): void
    {
        $bump = fn () => $this->pdo->exec('UPDATE gumshoe_settings SET revision = revision + 1');
        $this->interleave([2 => $bump], fn () => $this->call('setRepoModes', ['repos' => ['symfony/console'], 'mode' => 'pin']));
        self::assertSame(['pin', 2], [$this->mode(self::CONSOLE), $this->revision()]);

        $this->interleave([2 => $bump, 4 => $bump], fn () =>
            $this->assertRefused('Sources changed', 'setRepoModes', ['repos' => ['symfony/console'], 'mode' => 'auto']));
        self::assertSame(['pin', 4], [$this->mode(self::CONSOLE), $this->revision()]);

        $exclude = function () use ($bump): void {
            $this->pdo->exec("UPDATE gumshoe_repos SET mode = 'exclude' WHERE id = ".self::CONSOLE);
            $bump();
        };
        $this->interleave([2 => $exclude], fn () =>
            $this->assertRefused('Excluded by a person', 'setRepoModes', ['repos' => ['symfony/console'], 'mode' => 'auto']));
        self::assertSame('exclude', $this->mode(self::CONSOLE));
    }

    // Scans

    public static function blockers(): array
    {
        return [
            'scanning off' => ['scanning_off', 'inventory', 'UPDATE gumshoe_settings SET scanning = 0'],
            'hourly off' => ['hourly_off', 'recheck', 'UPDATE gumshoe_settings SET hourly = 0'],
            'no token' => ['no_token', 'inventory', 'UPDATE gumshoe_owners SET token_ref = NULL'],
            'owner off' => ['no_token', 'inventory', 'UPDATE gumshoe_owners SET enabled = 0'],
            'vault off' => ['vault_unavailable', 'inventory', null],
        ];
    }

    /**
     * Catches a blocker that is missing, or one that still creates a run.
     *
     * @dataProvider blockers
     */
    public function testBlockedScansCreateNoRun(string $blocker, string $job, ?string $sql): void
    {
        if ($sql === null) {
            $this->container['vaultSecrets']->ready = false;
        } else {
            $this->pdo->exec($sql);
        }
        $result = $this->call('startScan', ['job' => $job]);
        self::assertSame(['blocked', [$blocker], null], [$result['result'], $result['blockers'], $result['run']]);
        self::assertSame(0, $this->runs());
        self::assertSame([], $this->transport->requests);
    }

    /** Catches treating a missing board or a switched-off hourly job as a reason to refuse an inventory. */
    public function testWarningsDoNotStopAnInventory(): void
    {
        $this->pdo->exec('UPDATE gumshoe_settings SET hourly = 0, project_id = NULL');
        $this->transport = $this->scanner([self::listing()]);
        $result = $this->call('startScan', ['job' => 'inventory']);
        self::assertSame(['no_board'], $result['blockers']);
        self::assertNotNull($result['run']);
        self::assertNotSame([], $this->transport->requests);
    }

    /** Catches starting a second run instead of resuming, and holding the request past one slice. */
    public function testScanWithoutForemanRunsOneSliceAndResumes(): void
    {
        $now = time();
        $this->scanner([function () use (&$now): Response {
            $now += 10;
            return self::listing();
        }], function () use (&$now): int {
            return $now;
        });
        $first = $this->call('startScan', ['job' => 'inventory']);
        self::assertSame(['more', 'visits', 'in_progress', 'inventory', 'web'], [$first['result'], $first['runs_by'],
            $first['run']['status'], $first['run']['job'], $first['run']['trigger']]);
        self::assertCount(1, $this->transport->requests);

        $this->scanner([self::listing()]);
        $second = $this->call('startScan', ['job' => 'inventory']);
        self::assertSame($first['run']['run_id'], $second['run']['run_id']);
        self::assertSame(1, $this->runs());
    }

    /** Catches ignoring the writer lease, the retry time, or the other job. */
    public function testScanWaitsForOtherWork(): void
    {
        (new WriterLease($this->pdo))->claim('someone', 60);
        $busy = $this->call('startScan', ['job' => 'inventory']);
        self::assertSame(['more', null], [$busy['result'], $busy['run']]);
        (new WriterLease($this->pdo))->release('someone');

        $log = new RunLog($this->pdo);
        $run = (int) $log->start('gumshoe.inventory', 'cli', 'discover', time())['id'];
        $log->defer($run, time() + 300);
        $waiting = $this->call('startScan', ['job' => 'inventory']);
        self::assertSame(['not_started', $run], [$waiting['result'], $waiting['run']['run_id']]);
        self::assertNotNull($waiting['run']['retry_at']);

        $log->defer($run, 0);
        $other = $this->call('startScan', ['job' => 'recheck']);
        self::assertSame(['not_started', $run, 'inventory'], [$other['result'], $other['run']['run_id'], $other['run']['job']]);
        self::assertSame(1, $this->runs());
        self::assertSame([], $this->transport->requests);

        // A recheck left over after hourly was switched off must not hold up the inventory.
        $this->pdo->exec('DELETE FROM gumshoe_runs');
        $log->start('gumshoe.osv-recheck', 'cli', 'query', time());
        $this->pdo->exec('UPDATE gumshoe_settings SET hourly = 0');
        $this->scanner([self::listing()]);
        self::assertSame('inventory', $this->call('startScan', ['job' => 'inventory'])['run']['job']);
    }

    /** Catches ticking the scanner behind Foreman's back, a wrong trigger or deadline, and reading [] as success. */
    public function testScanGoesThroughForeman(): void
    {
        $runner = new class {
            public array $calls = [];
            public array $results = [['job_id' => 'gumshoe.inventory', 'status' => 'more', 'summary' => 'Next slice.']];
            public function tick(string $trigger, int $deadline, ?string $job = null): array
            {
                $this->calls[] = [$trigger, $deadline, $job];
                return $this->results;
            }
        };
        $this->container['foreman'] = new \stdClass();
        $this->container['foremanRunner'] = $runner;
        $now = time();
        $result = $this->call('startScan', ['job' => 'inventory']);
        self::assertSame(['more', 'Next slice.', 'foreman'], [$result['result'], $result['summary'], $result['runs_by']]);
        self::assertCount(1, $runner->calls);
        self::assertSame(['web', 'gumshoe.inventory'], [$runner->calls[0][0], $runner->calls[0][2]]);
        self::assertEqualsWithDelta($now + 10, $runner->calls[0][1], 2);
        self::assertSame([], $this->transport->requests);
        self::assertSame(0, $this->runs());

        $runner->results = [];
        self::assertSame('not_started', $this->call('startScan', ['job' => 'inventory'])['result']);

        (new RunLog($this->pdo))->start('gumshoe.inventory', 'foreman', 'discover', time());
        self::assertSame('not_started', $this->call('startScan', ['job' => 'recheck'])['result']);
        self::assertCount(2, $runner->calls);
    }

    // Fixtures

    private function call(string $handler, array $args = []): array
    {
        return (new Plugin($this->container))->getMcpHandlers()[$handler]($args);
    }

    private function assertRefused(string $message, string $handler, array $args): void
    {
        try {
            $this->call($handler, $args);
        } catch (InvalidArgumentException $error) {
            self::assertStringContainsString($message, $error->getMessage());
            return;
        }
        self::fail('The call was accepted.');
    }

    private function scanner(array $responses, ?Closure $clock = null): FakeTransport
    {
        $this->transport = new FakeTransport($responses);
        unset($this->container['gumshoeScanner']);
        $this->container['gumshoeScanner'] = new Scanner($this->container, $this->transport, 'https://kanboard.example', $clock);
        return $this->transport;
    }

    private static function listing(): Response
    {
        return new Response(200, [], '[]');
    }

    /** Run one call with callbacks fired just before the nth time the code asks for the connection. */
    private function interleave(array $before, Closure $call): void
    {
        $db = $this->container['db'];
        unset($this->container['db']);
        $this->container['db'] = new class($this->pdo, $before) {
            private int $calls = 0;
            public function __construct(private readonly PDO $pdo, private readonly array $before) {}
            public function getConnection(): PDO
            {
                ($this->before[++$this->calls] ?? static fn () => null)();
                return $this->pdo;
            }
        };
        try {
            $call();
        } finally {
            unset($this->container['db']);
            $this->container['db'] = $db;
        }
    }

    private function finding(string $package, string $priority = 'normal', string $status = 'open'): int
    {
        $this->pdo->prepare('INSERT INTO gumshoe_groups (primary_id) VALUES (?)')->execute(['GHSA-'.$package]);
        $group = (int) $this->pdo->query('SELECT MAX(id) FROM gumshoe_groups')->fetchColumn();
        $this->pdo->prepare("INSERT INTO gumshoe_findings (group_id, ecosystem, package, priority, status) VALUES (?, 'npm', ?, ?, ?)")
            ->execute([$group, $package, $priority, $status]);
        return (int) $this->pdo->query('SELECT MAX(id) FROM gumshoe_findings')->fetchColumn();
    }

    private function affect(int $finding, int $repo, string $state = 'affected'): void
    {
        $this->pdo->prepare('INSERT INTO gumshoe_finding_repos (finding_id, repo_id, state) VALUES (?, ?, ?)')->execute([$finding, $repo, $state]);
    }

    private function expose(int $finding, int $repo, string $version): void
    {
        $lockfile = $this->pdo->query('SELECT id FROM gumshoe_lockfiles WHERE repo_id = '.$repo)->fetchColumn();
        if ($lockfile === false) {
            $this->pdo->exec("INSERT INTO gumshoe_lockfiles (repo_id, path_hash, path, blob_sha, kind, status, parser_version)
                VALUES ($repo, 'hash', 'package-lock.json', 'blobsha', 'npm', 'ok', 1)");
            $lockfile = $this->pdo->query('SELECT MAX(id) FROM gumshoe_lockfiles')->fetchColumn();
        }
        $this->pdo->prepare('INSERT INTO gumshoe_exposures (finding_id, repo_id, lockfile_id, version, first_seen, last_seen)
            VALUES (?, ?, ?, ?, 1700000000, 1700000000)')->execute([$finding, $repo, $lockfile, $version]);
    }

    private function change(int $repo, string $name, string $from, string $to): void
    {
        $this->pdo->prepare("INSERT INTO gumshoe_dep_changes (run_id, repo_id, kind, ecosystem, name, from_version, to_version, path, created_at)
            VALUES (1, ?, 'changed', 'npm', ?, ?, ?, 'package-lock.json', 1700000000)")->execute([$repo, $name, $from, $to]);
    }

    private function snapshot(): array
    {
        $tables = ['settings', 'owners', 'repos', 'lockfiles', 'deps', 'dep_changes', 'groups', 'group_aliases', 'advisory_cache',
            'findings', 'finding_repos', 'exposures', 'pending', 'state', 'runs'];
        $rows = [];
        foreach ($tables as $table) {
            $rows[$table] = $this->pdo->query('SELECT * FROM gumshoe_'.$table)->fetchAll(PDO::FETCH_ASSOC);
        }
        return $rows;
    }

    private function runs(): int
    {
        return (int) $this->pdo->query('SELECT COUNT(*) FROM gumshoe_runs')->fetchColumn();
    }

    private function revision(): int
    {
        return (int) $this->pdo->query('SELECT revision FROM gumshoe_settings WHERE watch_id = 1')->fetchColumn();
    }

    private function mode(int $id): string
    {
        return $this->pdo->query('SELECT mode FROM gumshoe_repos WHERE id = '.$id)->fetchColumn();
    }
}
