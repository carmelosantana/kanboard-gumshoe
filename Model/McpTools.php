<?php

namespace Kanboard\Plugin\Gumshoe\Model;

use Closure;
use InvalidArgumentException;
use JsonRPC\Exception\AccessDeniedException;
use Kanboard\Core\Base;
use Kanboard\Plugin\Gumshoe\Finding\TaskText;
use Kanboard\Plugin\Gumshoe\Run\Jobs;
use Kanboard\Plugin\Gumshoe\Run\RunLog;
use stdClass;

/**
 * Handlers for mcp-tools.json. McpServer has authenticated the caller; every handler still checks for an app admin,
 * the rule of Gumshoe's pages. The six reads write nothing, so read-only tokens may call them.
 */
final class McpTools extends Base
{
    private const JOBS = ['inventory' => Jobs::INVENTORY, 'recheck' => Jobs::RECHECK];
    private const PRIORITIES = ['urgent', 'high', 'normal', 'low'];
    private const MAX_ID = 2147483647;
    private const ROWS = 50;
    private const FINDING_ROWS = 100;

    /** @return array<string, Closure> */
    public function handlers(): array
    {
        return [
            'reportOverview' => $this->reportOverview(...),
            'listFindings' => $this->listFindings(...),
            'getFinding' => $this->getFinding(...),
            'listRepos' => $this->listRepos(...),
            'getRepo' => $this->getRepo(...),
            'listRuns' => $this->listRuns(...),
            'startScan' => $this->startScan(...),
            'setRepoModes' => $this->setRepoModes(...),
        ];
    }

    private function reportOverview(): array
    {
        $this->requireAdmin();
        $now = time();
        $sources = new Sources($this->container);
        $state = $sources->overview($now);
        $settings = $state['settings'];
        $vault = $sources->vault() !== null;
        $board = $this->board($settings);
        $log = new RunLog($this->db->getConnection());
        $active = $log->active();
        $owners = [];
        foreach ($state['owners'] as $owner) {
            $owners[] = [
                'login' => $owner['login'],
                'enabled' => (bool) $owner['enabled'],
                'token_state' => $sources->tokenState($owner, $vault, $now),
                'token_expires_at' => self::time($owner['token_expires_at']),
                'repos' => count($owner['repos']),
                'watched' => $owner['watched'],
            ];
        }
        return [
            'blockers' => $this->blockers($state, $vault, $board),
            'findings' => $state['findings'],
            'repos' => [
                'total' => $state['counts']['total'], 'watched' => $state['counts']['watched'],
                'pinned' => $state['counts']['pin'], 'excluded' => $state['counts']['exclude'],
            ],
            'owners' => $owners,
            'active_run' => $active === null ? null : $this->run($log, $active),
            'last_runs' => array_map(function (string $job) use ($log): ?array {
                $last = $log->latest($job);
                return $last === null ? null : $this->run($log, $last);
            }, self::JOBS),
            'next_due' => self::time($sources->nextDue($settings, $vault, $now)['at']),
            'runs_by' => $sources->runsBy(),
            'board' => $board === null ? null : [
                'project_id' => (int) $board['id'], 'name' => self::text($board['name']), 'is_public' => (bool) $board['is_public'],
            ],
            'settings' => [
                'scanning' => (bool) $settings['scanning'], 'hourly' => (bool) $settings['hourly'], 'forks' => (bool) $settings['forks'],
                'archived' => (bool) $settings['archived'], 'window_days' => (int) $settings['window_days'],
            ],
            'settings_url' => $this->helper->url->to('SourcesController', 'index', ['plugin' => 'Gumshoe'], '', true),
        ];
    }

    private function listFindings(array $args): array
    {
        $this->requireAdmin();
        $status = self::choice($args, 'status', ['open', 'fixed', 'dismissed', 'all'], 'open');
        $priority = isset($args['priority']) ? self::choice($args, 'priority', self::PRIORITIES) : null;
        [$limit, $offset] = self::page($args);
        $repoId = null;
        if (isset($args['repo_id'])) {
            $repoId = self::integer($args, 'repo_id', 1, self::MAX_ID);
            $sources = new Sources($this->container);
            if (!isset($sources->repos($sources->state())[$repoId])) {
                throw new InvalidArgumentException('Unknown repo_id. Take it from gumshoe_report repos.');
            }
        }
        $page = (new FindingReport($this->db->getConnection()))->page($status, $priority, $repoId, $limit, $offset);
        return self::paged('findings', array_map(self::finding(...), $page['rows']), $page['total'], $offset);
    }

    private function getFinding(array $args): array
    {
        $this->requireAdmin();
        $finding = (new FindingReport($this->db->getConnection()))
            ->get(self::integer($args, 'finding_id', 1, self::MAX_ID), self::FINDING_ROWS + 1);
        if ($finding === null) {
            throw new InvalidArgumentException('Unknown finding_id. Take it from gumshoe_report findings.');
        }
        $truncated = false;
        return self::finding($finding) + [
            'aliases' => array_map(self::text(...), self::cut($finding['aliases'], 20, $truncated)),
            'advisory_text' => self::text($finding['advisory_text'], 1000),
            'repos' => array_map(static fn (array $repo): array => [
                'repo_id' => (int) $repo['repo_id'],
                'full_name' => self::repoName($repo['login'].'/'.$repo['name']),
                'state' => $repo['state'],
            ], self::cut($finding['repos'], self::FINDING_ROWS, $truncated)),
            'exposures' => array_map(static fn (array $row): array => [
                'repo_id' => (int) $row['repo_id'],
                'full_name' => self::repoName($row['login'].'/'.$row['name']),
                'path' => self::text($row['path']),
                'version' => self::text($row['version']),
                'first_seen' => self::time($row['first_seen']),
                'last_seen' => self::time($row['last_seen']),
            ], self::cut($finding['exposures'], self::FINDING_ROWS, $truncated)),
            'truncated' => $truncated,
        ];
    }

    private function listRepos(array $args): array
    {
        $this->requireAdmin();
        $watch = self::choice($args, 'watch', ['watched', 'unwatched', 'pinned', 'excluded', 'all'], 'watched');
        [$limit, $offset] = self::page($args);
        $sources = new Sources($this->container);
        $repos = array_values(array_filter($sources->repos($sources->overview(time())), static fn (array $repo): bool => match ($watch) {
            'watched' => $repo['watched'],
            'unwatched' => !$repo['watched'],
            'pinned' => $repo['mode'] === 'pin',
            'excluded' => $repo['mode'] === 'exclude',
            'all' => true,
        }));
        return self::paged('repos', array_map(self::repo(...), array_slice($repos, $offset, $limit)), count($repos), $offset);
    }

    private function getRepo(array $args): array
    {
        $this->requireAdmin();
        $id = self::integer($args, 'repo_id', 1, self::MAX_ID);
        $sources = new Sources($this->container);
        $repo = $sources->repos($sources->overview(time()))[$id] ?? null;
        $report = $repo === null ? null : (new RepoReport($this->db->getConnection()))->get($id, self::ROWS + 1);
        if ($report === null) {
            throw new InvalidArgumentException('Unknown repo_id. Take it from gumshoe_report repos.');
        }
        $truncated = false;
        return self::repo($repo) + [
            'dependencies' => $report['dependencyCounts'] ?: new stdClass(),
            'lockfiles' => array_map(static fn (array $file): array => [
                'path' => self::text($file['path']), 'status' => $file['status'],
            ], self::cut($report['lockfiles'], self::ROWS, $truncated)),
            'changes' => array_map(static fn (array $change): array => [
                'kind' => $change['kind'],
                'ecosystem' => $change['ecosystem'],
                'name' => self::text($change['name']),
                'from_version' => self::text($change['from_version']),
                'to_version' => self::text($change['to_version']),
                'path' => self::text($change['path']),
                'created_at' => self::time($change['created_at']),
            ], self::cut($report['changes'], self::ROWS, $truncated)),
            'findings' => array_map(static fn (array $finding): array => [
                'finding_id' => (int) $finding['id'],
                'package' => self::text($finding['package']),
                'ecosystem' => $finding['ecosystem'],
                'advisory_id' => self::text($finding['primary_id']),
                'priority' => $finding['priority'],
                'state' => $finding['state'],
                'task_id' => $finding['task_id'] === null ? null : (int) $finding['task_id'],
                'project_id' => $finding['task_id'] === null ? null : (int) $finding['project_id'],
            ], self::cut($report['findings'], self::ROWS, $truncated)),
            'truncated' => $truncated,
        ];
    }

    private function listRuns(array $args): array
    {
        $this->requireAdmin();
        $log = new RunLog($this->db->getConnection());
        $limit = self::integer($args, 'limit', 1, self::ROWS, 20);
        $truncated = false;
        if (isset($args['run_id'])) {
            $run = $log->find(self::integer($args, 'run_id', 1, self::MAX_ID));
            if ($run === null) {
                throw new InvalidArgumentException('Unknown run_id. Finished runs are kept for 180 days.');
            }
            $runs = [$run];
        } else {
            $runs = self::cut($log->recent($limit + 1), $limit, $truncated);
        }
        return ['runs' => array_map(fn (array $run): array => $this->run($log, $run), $runs), 'truncated' => $truncated];
    }

    /** Run one slice of at most Jobs::BUDGET seconds. Foreman, page visits or the next call continue the run. */
    private function startScan(array $args): array
    {
        $this->requireAdmin();
        $job = self::JOBS[self::choice($args, 'job', array_keys(self::JOBS))];
        $sources = new Sources($this->container);
        $state = $sources->state();
        $blockers = $this->blockers($state, $sources->vault() !== null, $this->board($state['settings']));
        if ($job === Jobs::INVENTORY) {
            $blockers = array_values(array_diff($blockers, ['hourly_off']));
        }
        $log = new RunLog($this->db->getConnection());
        $result = fn (string $result, string $summary, ?array $run): array => [
            'result' => $result, 'summary' => $summary, 'blockers' => $blockers,
            'run' => $run === null ? null : $this->run($log, $run), 'runs_by' => $sources->runsBy(),
        ];

        // Without a usable board the scan still runs and records findings. It writes no tasks.
        if (array_diff($blockers, ['no_board', 'board_public']) !== []) {
            return $result('blocked', 'The scan cannot start. A person must clear the blockers in Settings, Gumshoe, Sources.', null);
        }
        $active = $log->active();
        // As in ScanSlice, a recheck left over after the hourly recheck was switched off holds nothing up.
        if ($active !== null && $active['job'] !== $job
            && !($active['job'] === Jobs::RECHECK && !(int) $state['settings']['hourly'])) {
            return $result('not_started', 'The other job is still running. Start this one when it is done.', $active);
        }
        $latest = $log->latest($job);
        if ((int) ($latest['retry_at'] ?? 0) > time()) {
            return $result('not_started', 'The last attempt asked to wait until retry_at.', $latest);
        }

        $deadline = time() + Jobs::BUDGET;
        if ($sources->runsBy() === 'foreman') {
            // Through Foreman, so it schedules the next slice of this run.
            $tick = $this->container['foremanRunner']->tick('web', $deadline, $job)[0] ?? null;
            if ($tick === null) {
                return $result('not_started', 'Foreman has this job switched off or is running it now.', $log->latest($job));
            }
        } else {
            $tick = $this->container['gumshoeScanner']->tick($job, 'web', $deadline);
        }
        return $result($tick['status'], $tick['summary'], $log->latest($job));
    }

    private function setRepoModes(array $args): array
    {
        $this->requireAdmin();
        // Excluding a repo silences its alerts, so only a person does that, on the Sources page.
        $mode = self::choice($args, 'mode', ['auto', 'pin']);
        $names = $args['repos'] ?? null;
        if (!is_array($names) || $names === [] || count($names) > self::ROWS || !array_all($names, static fn (mixed $name): bool => is_string($name))) {
            throw new InvalidArgumentException('repos takes 1 to 50 full names such as owner/name.');
        }
        return (new Sources($this->container))->setModes(array_values($names), $mode);
    }

    private function requireAdmin(): void
    {
        if (!$this->userSession->isAdmin()) {
            throw new AccessDeniedException();
        }
    }

    private function board(array $settings): ?array
    {
        return empty($settings['project_id']) ? null : ($this->projectModel->getById((int) $settings['project_id']) ?: null);
    }

    /** @return list<string> the last two only stop the scan from writing tasks */
    private function blockers(array $state, bool $vault, ?array $board): array
    {
        $tokens = array_filter($state['owners'], static fn (array $owner): bool => (int) $owner['enabled'] && !empty($owner['token_ref']));
        return array_keys(array_filter([
            'scanning_off' => !(int) $state['settings']['scanning'],
            'hourly_off' => !(int) $state['settings']['hourly'],
            'vault_unavailable' => !$vault,
            'no_token' => $tokens === [],
            'no_board' => $board === null,
            'board_public' => !empty($board['is_public']),
        ]));
    }

    private function run(RunLog $log, array $run): array
    {
        $counts = json_decode($run['counts'], true);
        // An anonymous class is named after its file, so the name ends at the @ sign.
        $class = explode('@', $run['exception_class'] ?? $counts['unexpected']['class'] ?? '')[0];
        $error = strrchr('\\'.$class, '\\');
        return [
            'run_id' => (int) $run['id'],
            'job' => array_search($run['job'], self::JOBS, true),
            'trigger' => $run['trigger'],
            'phase' => $run['phase'],
            'status' => match ($run['status']) {
                'more' => 'in_progress', 'ok' => 'done', default => 'failed',
            },
            'started_at' => self::time($run['started_at']),
            'finished_at' => self::time($run['finished_at']),
            'retry_at' => self::time($run['retry_at']),
            'counts' => $log->summary($run) ?: new stdClass(),
            'problems' => array_values(array_intersect(['project_unavailable', 'task_recovery_ambiguous'],
                array_keys($counts))),
            'error' => $error === '\\' ? null : substr($error, 1),
        ];
    }

    private static function finding(array $finding): array
    {
        $hasTask = $finding['task_id'] !== null;
        return [
            'finding_id' => (int) $finding['id'],
            'package' => self::text($finding['package']),
            'ecosystem' => $finding['ecosystem'],
            'advisory_id' => self::text($finding['primary_id']),
            'priority' => $finding['priority'],
            'status' => $finding['status'],
            'malware' => (bool) $finding['malware'],
            'kev' => (bool) $finding['kev'],
            'cvss' => $finding['cvss_max'] === null ? null : (float) $finding['cvss_max'],
            'affected_repos' => (int) $finding['affected_repos'],
            'task_id' => $hasTask ? (int) $finding['task_id'] : null,
            'project_id' => $hasTask ? (int) $finding['project_id'] : null,
            'task_open' => $hasTask ? (bool) $finding['is_active'] : null,
            'last_synced_at' => self::time($finding['last_synced_at']),
        ];
    }

    private static function repo(array $repo): array
    {
        return [
            'repo_id' => (int) $repo['id'],
            'full_name' => self::repoName($repo['full_name']),
            'private' => (bool) $repo['private'],
            'mode' => $repo['mode'],
            'watched' => $repo['watched'],
            'reason' => $repo['reason'] ?: 'gone',
            'outcome' => $repo['outcome'],
            'last_complete_at' => self::time($repo['last_complete_at']),
            'gaps' => $repo['gaps'],
        ];
    }

    /** RepoModel renames a repo that left GitHub when another takes its name. The suffix carries its GitHub id. */
    private static function repoName(string $name): string
    {
        return self::text(preg_replace('/~gone~\d+\z/', '', $name));
    }

    /** Text chosen by strangers, as one bounded line with tokens and URL credentials taken out. */
    private static function text(?string $text, int $length = 200): ?string
    {
        return $text === null ? null : mb_substr(TaskText::label(preg_replace('~(://)[^/\s?#]*@~', '$1', $text)), 0, $length);
    }

    private static function time(int|string|null $time): ?string
    {
        return $time === null || (int) $time === 0 ? null : gmdate('Y-m-d\TH:i:s\Z', (int) $time);
    }

    private static function cut(array $rows, int $limit, bool &$truncated): array
    {
        $truncated = $truncated || count($rows) > $limit;
        return array_slice($rows, 0, $limit);
    }

    /** @return array{int, int} */
    private static function page(array $args): array
    {
        return [self::integer($args, 'limit', 1, self::ROWS, 20), self::integer($args, 'offset', 0, self::MAX_ID, 0)];
    }

    private static function paged(string $name, array $rows, int $total, int $offset): array
    {
        $next = $offset + count($rows);
        return [$name => $rows, 'total' => $total] + ($rows !== [] && $next < $total ? ['next_offset' => $next] : []);
    }

    private static function integer(array $args, string $key, int $min, int $max, ?int $default = null): int
    {
        $value = $args[$key] ?? $default;
        if (!is_int($value) || $value < $min || $value > $max) {
            throw new InvalidArgumentException("$key must be a whole number from $min to $max.");
        }
        return $value;
    }

    private static function choice(array $args, string $key, array $choices, ?string $default = null): string
    {
        $value = $args[$key] ?? $default;
        if (!in_array($value, $choices, true)) {
            throw new InvalidArgumentException("$key must be one of: ".implode(', ', $choices).'.');
        }
        return $value;
    }
}
