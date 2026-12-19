<?php

namespace Kanboard\Plugin\Gumshoe\Model;

use InvalidArgumentException;
use Kanboard\Core\Base;
use Kanboard\Plugin\Gumshoe\Finding\TaskText;
use Kanboard\Plugin\Gumshoe\Run\Jobs;
use Kanboard\Plugin\Gumshoe\Run\RunLog;
use Kanboard\Plugin\Gumshoe\Secrets\Redactor;
use Kanboard\Plugin\Gumshoe\Watch\WatchRules;
use PDO;
use Throwable;

/** What Gumshoe watches and how it is set, shared by the Sources page and the MCP tools. */
final class Sources extends Base
{
    public const PUBLIC_BOARD = 'The findings board is public; Gumshoe will not write private repo names to it.';
    public const TOKEN_STATUSES = ['ok', 'expiring', 'expired', 'unknown', 'missing', 'refused'];

    public function state(): array
    {
        $pdo = $this->db->getConnection();
        $settings = (new SettingsModel($pdo))->get();
        $owners = [];
        $repos = new RepoModel($pdo);
        foreach ((new OwnerModel($pdo))->all() as $owner) {
            $owner['repos'] = array_column($repos->forOwner((int) $owner['id']), null, 'id');
            $owners[$owner['id']] = $owner;
        }
        return compact('settings', 'owners');
    }

    /** The state with every repo's watch result and coverage gaps, and the counts over them. */
    public function overview(int $now): array
    {
        $state = $this->state();
        $pdo = $this->db->getConnection();
        $rules = new WatchRules($state['settings'], $now);
        $counts = ['watched' => 0, 'total' => 0, 'pin' => 0, 'exclude' => 0];
        $coverage = $pdo->query("SELECT l.repo_id, d.egress, COUNT(*) AS total
            FROM gumshoe_deps d JOIN gumshoe_lockfiles l ON l.id = d.lockfile_id
            JOIN gumshoe_repos r ON r.id = l.repo_id JOIN gumshoe_owners o ON o.id = r.owner_id
            WHERE o.watch_id = 1 AND d.egress IN ('private', 'denied', 'unqueryable')
            GROUP BY l.repo_id, d.egress");
        $gaps = [];
        foreach ($coverage as $row) {
            $gaps[$row['repo_id']][$row['egress']] = (int) $row['total'];
        }

        foreach ($state['owners'] as &$owner) {
            $owner['watched'] = 0;
            foreach ($owner['repos'] as &$repo) {
                $repo['reason'] = $rules->reason($owner, $repo);
                $repo['watched'] = $rules->watched($owner, $repo);
                $repo['gaps'] = ($gaps[$repo['id']] ?? []) + ['private' => 0, 'denied' => 0, 'unqueryable' => 0];
                $counts['total']++;
                $counts['watched'] += (int) $repo['watched'];
                $owner['watched'] += (int) $repo['watched'];
                if ($repo['mode'] !== 'auto') {
                    $counts[$repo['mode']]++;
                }
            }
            unset($repo);
        }
        unset($owner);

        $findings = array_fill_keys(['urgent', 'high', 'normal', 'low'], 0);
        foreach ($pdo->query("SELECT priority, COUNT(*) AS total FROM gumshoe_findings WHERE status = 'open' GROUP BY priority") as $row) {
            $findings[$row['priority']] = (int) $row['total'];
        }
        return $state + compact('counts', 'findings');
    }

    public function repos(array $state): array
    {
        $repos = [];
        foreach ($state['owners'] as $owner) {
            foreach ($owner['repos'] as $id => $repo) {
                $repos[$id] = $repo + ['full_name' => $owner['login'].'/'.$repo['name']];
            }
        }
        return $repos;
    }

    /** Vault, when it is installed and Server sharing is on. */
    public function vault(): ?object
    {
        try {
            $vault = $this->container['vaultSecrets'] ?? null;
            return $vault !== null && $vault->available() ? $vault : null;
        } catch (Throwable) {
            return null;
        }
    }

    public function validRef(#[\SensitiveParameter] string $ref): bool
    {
        return preg_match('~\Avault://[1-9][0-9]{0,17}/token\z~', $ref) === 1;
    }

    /** The owner's token state from stored columns. Never asks Vault about the entry. */
    public function tokenState(array $owner, bool $vault, int $now): string
    {
        $status = match (true) {
            empty($owner['token_ref']) => 'missing',
            !$vault || !$this->validRef($owner['token_ref']) => 'refused',
            $owner['token_expires_at'] === null => $owner['token_status'],
            (int) $owner['token_expires_at'] <= $now => 'expired',
            (int) $owner['token_expires_at'] <= $now + 14 * 86400 => 'expiring',
            default => 'ok',
        };
        return in_array($status, self::TOKEN_STATUSES, true) ? $status : 'unknown';
    }

    /**
     * When the next scan is due.
     *
     * @return array{at: ?int, reason: string} a null time with `paused` or `vault`, or a time with `foreman` or `visits`
     */
    public function nextDue(array $settings, bool $vault, int $now): array
    {
        if (!(bool) $settings['scanning']) {
            return ['at' => null, 'reason' => 'paused'];
        }
        if (!$vault) {
            return ['at' => null, 'reason' => 'vault'];
        }
        $intervals = Jobs::INTERVALS;
        if (!(bool) $settings['hourly']) {
            unset($intervals[Jobs::RECHECK]);
        }
        $log = new RunLog($this->db->getConnection());
        $active = $log->active();
        $due = [];
        foreach ($intervals as $job => $interval) {
            $last = $log->latest($job);
            $due[$job] = $last === null ? $now : max((int) $last['finished_at'] + $interval, (int) $last['retry_at']);
        }
        $next = isset($intervals[$active['job'] ?? '']) ? (int) $active['retry_at'] : min($due);
        return ['at' => max($now, $next), 'reason' => $this->runsBy()];
    }

    public function runsBy(): string
    {
        return isset($this->container['foreman']) ? 'foreman' : 'visits';
    }

    /**
     * Look up repos by name, owner/name or GitHub URL.
     *
     * @return array{ids: list<int>, unknown: list<array{index: int, name: ?string}>} a null name is not a repo name at all
     */
    public function find(array $repos, #[\SensitiveParameter] array $texts): array
    {
        $names = [];
        foreach ($repos as $id => $repo) {
            $names[strtolower($repo['name'])][(string) $id] = $id;
            $names[strtolower($repo['full_name'])][(string) $id] = $id;
        }
        $ids = $unknown = [];
        foreach ($texts as $index => $text) {
            $name = preg_replace('~\Ahttps://github\.com/~i', '', $text);
            if (preg_match('~\A(?:[a-z0-9-]+/)?[a-z0-9_.-]+\z~i', $name) !== 1 || Redactor::redact($name) !== $name) {
                $unknown[] = ['index' => $index, 'name' => null];
                continue;
            }
            $matches = $names[strtolower($name)] ?? [];
            if (count($matches) !== 1) {
                $unknown[] = ['index' => $index, 'name' => $name];
                continue;
            }
            $ids[] = reset($matches);
        }
        return compact('ids', 'unknown');
    }

    /** @return array{added: list<string>, dropped: list<string>} repos that the changes start or stop watching */
    public function watchDiff(array $before, array $changes, int $now): array
    {
        $oldRules = new WatchRules($before['settings'], $now);
        $newRules = new WatchRules($changes['settings'] + $before['settings'], $now);
        $added = $dropped = [];
        foreach ($before['owners'] as $id => $owner) {
            $proposed = ($changes['owners'][$id] ?? []) + $owner;
            foreach ($owner['repos'] as $repo) {
                $watched = $oldRules->watched($owner, $repo);
                $updated = $newRules->watched($proposed, ['mode' => $changes['repos'][$repo['id']] ?? $repo['mode']] + $repo);
                if ($updated && !$watched) {
                    $added[] = $owner['login'].'/'.$repo['name'];
                } elseif ($watched && !$updated) {
                    $dropped[] = $owner['login'].'/'.$repo['name'];
                }
            }
        }
        sort($added, SORT_NATURAL | SORT_FLAG_CASE);
        sort($dropped, SORT_NATURAL | SORT_FLAG_CASE);
        return compact('added', 'dropped');
    }

    /** Save changes made against $revision. False means someone else saved first and nothing was written. */
    public function persist(array $changes, int $revision, ?int $projectId): bool
    {
        $pdo = $this->db->getConnection();
        $pdo->beginTransaction();
        try {
            $set = implode('', array_map(static fn ($key) => ", $key = ?", array_keys($changes['settings'])));
            $update = $pdo->prepare('UPDATE gumshoe_settings SET revision = revision + 1'.$set.' WHERE watch_id = 1 AND revision = ?');
            $update->execute([...array_values($changes['settings']), $revision]);
            if ($update->rowCount() !== 1) {
                $pdo->rollBack();
                return false;
            }
            $this->checkProject($projectId, $pdo);

            foreach ($changes['owners'] as $id => $owner) {
                if (array_key_exists('token_ref', $owner)) {
                    $owner['token_status'] = $owner['token_ref'] === null ? 'missing' : 'unknown';
                    $owner['token_expires_at'] = null;
                }
                $set = implode(', ', array_map(static fn ($key) => "$key = ?", array_keys($owner)));
                $pdo->prepare("UPDATE gumshoe_owners SET $set WHERE id = ? AND watch_id = 1")
                    ->execute([...array_values($owner), $id]);
            }
            $updateRepo = $pdo->prepare('UPDATE gumshoe_repos SET mode = ?
                WHERE id = ? AND owner_id IN (SELECT id FROM gumshoe_owners WHERE watch_id = 1)');
            foreach ($changes['repos'] as $id => $mode) {
                $updateRepo->execute([$mode, $id]);
            }
            $pdo->commit();
            return true;
        } catch (Throwable $error) {
            $pdo->rollBack();
            throw $error;
        }
    }

    /**
     * Set the mode of repos for an agent. One unknown or ambiguous name refuses the whole call, and so does a repo
     * that a person excluded: only a person may bring that one back.
     *
     * @param list<string> $names
     * @return array{changed: list<array>, added: list<string>, dropped: list<string>}
     */
    public function setModes(array $names, string $mode): array
    {
        for ($try = 1; $try <= 2; $try++) {
            $state = $this->state();
            $repos = $this->repos($state);
            $found = $this->find($repos, $names);
            if ($found['unknown'] !== []) {
                self::refuse('Unknown or ambiguous repos, nothing changed: ', array_map(
                    static fn (array $miss): string => $names[$miss['index']], $found['unknown']));
            }
            $changed = $excluded = [];
            foreach (array_unique($found['ids']) as $id) {
                $repo = $repos[$id];
                if ($repo['mode'] === 'exclude') {
                    $excluded[$id] = $repo['full_name'];
                } elseif ($repo['mode'] !== $mode) {
                    $changed[] = ['repo_id' => (int) $id, 'full_name' => $repo['full_name'], 'previous_mode' => $repo['mode'], 'mode' => $mode];
                }
            }
            if ($excluded !== []) {
                self::refuse('Excluded by a person: ', $excluded, '. Only a person can change these, in Settings, Gumshoe, Sources. Nothing changed.');
            }
            $changes = ['settings' => [], 'owners' => [], 'repos' => array_column($changed, 'mode', 'repo_id')];
            if ($changed === [] || $this->persist($changes, (int) $state['settings']['revision'], $state['settings']['project_id'])) {
                return compact('changed') + $this->watchDiff($state, $changes, time());
            }
        }
        throw new InvalidArgumentException('Sources changed while saving, so nothing was set. Try again.');
    }

    private static function refuse(string $before, array $names, string $after = '.'): never
    {
        $names = array_map(static fn (string $name): string => mb_substr(TaskText::label($name), 0, 150), array_unique($names));
        throw new InvalidArgumentException($before.implode(', ', $names).$after);
    }

    public function checkProject(?int $projectId, ?PDO $pdo = null): void
    {
        if ($projectId === null) {
            return;
        }
        if ($pdo === null) {
            $project = $this->projectModel->getById($projectId);
        } else {
            $lock = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' ? '' : ' FOR UPDATE';
            $query = $pdo->prepare('SELECT is_public FROM projects WHERE id = ?'.$lock);
            $query->execute([$projectId]);
            $project = $query->fetch(PDO::FETCH_ASSOC);
        }
        if (empty($project)) {
            throw new InvalidArgumentException('Choose an existing findings board.');
        }
        if ((int) $project['is_public'] !== 0) {
            throw new InvalidArgumentException(self::PUBLIC_BOARD);
        }
    }
}
