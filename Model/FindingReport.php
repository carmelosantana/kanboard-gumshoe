<?php

namespace Kanboard\Plugin\Gumshoe\Model;

use Kanboard\Plugin\Gumshoe\Advisory\AdvisoryCache;
use PDO;
use PDOStatement;

/** Findings across every repo, read straight from the scan's tables. */
final readonly class FindingReport
{
    private const SELECT = "SELECT f.id, f.group_id, f.ecosystem, f.package, f.priority, f.status, f.last_synced_at,
            g.primary_id, g.malware, g.kev, g.cvss_max, t.id AS task_id, t.project_id, t.is_active, t.reference,
            (SELECT COUNT(*) FROM gumshoe_finding_repos fr JOIN gumshoe_repos r ON r.id = fr.repo_id
                JOIN gumshoe_owners o ON o.id = r.owner_id
                WHERE fr.finding_id = f.id AND fr.state = 'affected' AND o.watch_id = 1) AS affected_repos
        FROM gumshoe_findings f JOIN gumshoe_groups g ON g.id = f.group_id LEFT JOIN tasks t ON t.id = f.task_id";

    public function __construct(private PDO $pdo)
    {
    }

    /**
     * Most urgent first. Findings merged into another are left out.
     *
     * @return array{rows: list<array>, total: int}
     */
    public function page(string $status, ?string $priority, ?int $repoId, int $limit, int $offset): array
    {
        $where = " WHERE f.status <> 'merged'";
        $values = [];
        if ($status !== 'all') {
            $where .= ' AND f.status = ?';
            $values[] = $status;
        }
        if ($priority !== null) {
            $where .= ' AND f.priority = ?';
            $values[] = $priority;
        }
        if ($repoId !== null) {
            // An open finding can already be fixed in this repo and stay open for another one.
            $open = $status === 'open' ? " AND fr.state <> 'fixed'" : '';
            $where .= " AND EXISTS (SELECT 1 FROM gumshoe_finding_repos fr WHERE fr.finding_id = f.id AND fr.repo_id = ?$open)";
            $values[] = $repoId;
        }
        $order = " ORDER BY CASE f.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, f.id";
        return [
            'rows' => array_map(self::ownTask(...), $this->rows(self::SELECT.$where.$order." LIMIT $limit OFFSET $offset", $values)),
            'total' => (int) $this->execute('SELECT COUNT(*) FROM gumshoe_findings f'.$where, $values)->fetchColumn(),
        ];
    }

    /** One finding with at most $limit repos and $limit exposures, or null. */
    public function get(int $id, int $limit): ?array
    {
        $finding = $this->rows(self::SELECT.' WHERE f.id = ?', [$id])[0] ?? null;
        if ($finding === null) {
            return null;
        }
        $aliases = array_column($this->rows('SELECT alias FROM gumshoe_group_aliases WHERE group_id = ? ORDER BY alias',
            [$finding['group_id']]), 'alias');
        $repos = $this->rows('SELECT fr.repo_id, o.login, r.name, fr.state
            FROM gumshoe_finding_repos fr JOIN gumshoe_repos r ON r.id = fr.repo_id JOIN gumshoe_owners o ON o.id = r.owner_id
            WHERE fr.finding_id = ? AND o.watch_id = 1 ORDER BY o.login, r.name, r.id LIMIT '.$limit, [$id]);
        $exposures = $this->rows('SELECT e.repo_id, o.login, r.name, l.path, e.version, e.first_seen, e.last_seen
            FROM gumshoe_exposures e JOIN gumshoe_lockfiles l ON l.id = e.lockfile_id AND l.repo_id = e.repo_id
            JOIN gumshoe_repos r ON r.id = e.repo_id JOIN gumshoe_owners o ON o.id = r.owner_id
            WHERE e.finding_id = ? AND e.active = 1 AND o.watch_id = 1
            ORDER BY o.login, r.name, l.path, e.version LIMIT '.$limit, [$id]);
        return self::ownTask($finding) + [
            'aliases' => array_values(array_diff($aliases, [$finding['primary_id']])),
            'advisory_text' => (new AdvisoryCache($this->pdo))->summary([$finding['primary_id'], ...$aliases]),
            'repos' => $repos,
            'exposures' => $exposures,
        ];
    }

    /** A task counts only while its reference still names this finding. */
    private static function ownTask(array $finding): array
    {
        return $finding['reference'] === 'gumshoe:finding:'.$finding['id'] ? $finding
            : ['task_id' => null, 'project_id' => null, 'is_active' => null] + $finding;
    }

    private function rows(string $sql, array $values): array
    {
        return $this->execute($sql, $values)->fetchAll(PDO::FETCH_ASSOC);
    }

    private function execute(string $sql, array $values): PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        $statement->execute($values);
        return $statement;
    }
}
