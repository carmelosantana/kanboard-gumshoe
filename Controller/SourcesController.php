<?php

namespace Kanboard\Plugin\Gumshoe\Controller;

use InvalidArgumentException;
use Kanboard\Controller\BaseController;
use Kanboard\Core\Controller\AccessForbiddenException;
use Kanboard\Plugin\Gumshoe\Model\OwnerModel;
use Kanboard\Plugin\Gumshoe\Model\Sources;
use Kanboard\Plugin\Gumshoe\Run\RunLog;
use Kanboard\Plugin\Gumshoe\Secrets\Redactor;
use Throwable;

final class SourcesController extends BaseController
{
    private const FLAGS = ['scanning', 'hourly', 'forks', 'archived'];

    public function index(): void
    {
        (new OwnerModel($this->db->getConnection()))->seedDefaults();
        $now = time();
        $state = $this->sources()->overview($now);
        $vault = $this->sources()->vault();
        $tokens = array_fill_keys(Sources::TOKEN_STATUSES, 0);
        foreach ($state['owners'] as &$owner) {
            $owner += $this->tokenInfo($owner, $vault, $now);
            $tokens[$owner['status']]++;
        }
        unset($owner);

        $projects = $this->projectModel->getAll();
        // No findings board chosen yet: project_id is null, and a null array offset is deprecated in PHP 8.5.
        $projectId = $state['settings']['project_id'] ?? null;
        $project = $projectId === null ? null : (array_column($projects, null, 'id')[$projectId] ?? null);
        $warning = !empty($project['is_public']) ? Sources::PUBLIC_BOARD : null;
        $last = (new RunLog($this->db->getConnection()))->recent(1)[0] ?? null;
        $next = $this->nextDue($state['settings'], $vault, $now);
        $this->render('index', $state + compact('tokens', 'projects', 'project', 'warning', 'vault', 'last', 'next'));
    }

    public function review(): void
    {
        $this->submit('review');
    }

    public function owner(): void
    {
        $this->submit('owner');
    }

    public function importPins(): void
    {
        $this->submit('importPins');
    }

    public function save(): void
    {
        $this->submit('save');
    }

    private function submit(string $action): void
    {
        if (!$this->request->isPost()) {
            throw new AccessForbiddenException();
        }
        $this->checkCSRFForm();

        $values = $this->request->getRawFormValues();
        $before = $this->sources()->state();
        $vault = $this->sources()->vault();
        try {
            if (($action === 'owner' || array_key_exists('owner_id', $values))
                && !isset($before['owners'][$this->integer($values['owner_id'] ?? null, 1)])) {
                throw new AccessForbiddenException();
            }
            $revision = $this->integer($values['revision'] ?? null, 0);
            $changes = $this->changes($values, $before, $vault !== null);
            $unknown = [];
            if ($action === 'importPins') {
                $unknown = $this->stagePins($before, $changes, $values['pins'] ?? '');
            }
            $projectId = ($changes['settings'] + $before['settings'])['project_id'];
            $this->sources()->checkProject($projectId);
            $stale = $revision !== (int) $before['settings']['revision'];
            if ($action === 'save') {
                if ($this->sources()->persist($changes, $revision, $projectId)) {
                    $this->response->redirect($this->helper->url->href('SourcesController', 'index', ['plugin' => 'Gumshoe']));
                    return;
                }
                $before = $this->sources()->state();
                $changes = $this->changes($values, $before, $vault !== null);
                $stale = true;
            }
            $this->showReview($before, $changes, $vault, $unknown, $stale);
        } catch (InvalidArgumentException $error) {
            $this->render('review', ['error' => $error->getMessage()], 422);
        }
    }

    private function sources(): Sources
    {
        return new Sources($this->container);
    }

    private function changes(#[\SensitiveParameter] array $values, array $state, bool $vault): array
    {
        $settings = $owners = $repos = [];
        $input = $this->fields($values['settings'] ?? []);
        foreach (self::FLAGS as $name) {
            if (array_key_exists($name, $input)) {
                $settings[$name] = $this->integer($input[$name], 0, 1);
            }
        }
        if (array_key_exists('window_days', $input)) {
            $settings['window_days'] = $this->integer($input['window_days'], 1, 2147483647);
        }
        if (array_key_exists('project_id', $input)) {
            $settings['project_id'] = $this->integer($input['project_id'], 0) ?: null;
        }
        if (array_key_exists('deny_prefixes', $input)) {
            $prefixes = $input['deny_prefixes'];
            if (!is_string($prefixes) || str_contains($prefixes, "\0") || preg_match('//u', $prefixes) !== 1
                || Redactor::redact($prefixes) !== $prefixes) {
                throw new InvalidArgumentException('Enter valid deny prefixes.');
            }
            $settings['deny_prefixes'] = trim($prefixes);
        }

        foreach ($this->fields($values['owners'] ?? []) as $id => $input) {
            if (!isset($state['owners'][$id])) {
                throw new AccessForbiddenException();
            }
            $input = $this->fields($input);
            $owner = [];
            if (array_key_exists('enabled', $input)) {
                $owner['enabled'] = $this->integer($input['enabled'], 0, 1);
            }
            if (array_key_exists('token_ref', $input)) {
                $ref = is_string($input['token_ref']) ? trim($input['token_ref']) : null;
                if (!$vault || $ref === null || ($ref !== '' && !$this->sources()->validRef($ref))) {
                    throw new InvalidArgumentException('Use a Vault reference in the form vault://<int>/token with Server sharing on.');
                }
                $owner['token_ref'] = $ref === '' ? null : $ref;
            }
            $owners[$id] = $this->changedFields($owner, $state['owners'][$id]);
        }

        $currentRepos = $this->sources()->repos($state);
        foreach ($this->fields($values['repos'] ?? []) as $id => $mode) {
            if (!isset($currentRepos[$id])) {
                throw new AccessForbiddenException();
            }
            if (!in_array($mode, ['auto', 'pin', 'exclude'], true)) {
                throw new InvalidArgumentException('Choose Auto, Pin or Exclude for each repository.');
            }
            if ($currentRepos[$id]['mode'] !== $mode) {
                $repos[$id] = $mode;
            }
        }
        $settings = $this->changedFields($settings, $state['settings']);
        $owners = array_filter($owners);
        return compact('settings', 'owners', 'repos');
    }

    private function stagePins(array $state, array &$changes, #[\SensitiveParameter] mixed $input): array
    {
        if (!is_string($input)) {
            throw new InvalidArgumentException('Enter one repository per line.');
        }
        $lines = array_filter(array_map(trim(...), preg_split('/\R/', $input)), static fn (string $line): bool => $line !== '');
        $repos = $this->sources()->repos($state);
        $found = $this->sources()->find($repos, $lines);
        foreach ($found['ids'] as $id) {
            unset($changes['repos'][$id]);
            if ($repos[$id]['mode'] !== 'pin') {
                $changes['repos'][$id] = 'pin';
            }
        }
        return array_unique(array_map(static fn (array $line): string =>
            $line['name'] ?? 'Line '.($line['index'] + 1), $found['unknown']));
    }

    private function showReview(array $before, array $changes, ?object $vault, array $unknown, bool $stale): void
    {
        $now = time();
        ['added' => $added, 'dropped' => $dropped] = $this->sources()->watchDiff($before, $changes, $now);
        $references = $ownerChanges = $repoChanges = [];
        foreach ($before['owners'] as $id => $owner) {
            $ownerChange = $changes['owners'][$id] ?? [];
            $proposed = $ownerChange + $owner;
            if (isset($ownerChange['enabled'])) {
                $ownerChanges[$owner['login']] = $ownerChange['enabled'] ? 'Watching' : 'Off';
            }
            if (array_key_exists('token_ref', $ownerChange)) {
                $proposed['token_status'] = 'unknown';
                $proposed['token_expires_at'] = null;
                $references[$owner['login']] = $this->tokenInfo($proposed, $vault, $now);
            }
            foreach ($owner['repos'] as $repo) {
                $mode = $changes['repos'][$repo['id']] ?? $repo['mode'];
                if ($mode !== $repo['mode']) {
                    $repoChanges[$owner['login'].'/'.$repo['name']] = $mode;
                }
            }
        }
        $boardName = isset($changes['settings']['project_id'])
            ? ($this->projectModel->getById($changes['settings']['project_id'])['name'] ?? 'Unavailable')
            : 'No board selected';
        $revision = $before['settings']['revision'];
        $this->render('review', compact('changes', 'added', 'dropped', 'references', 'unknown', 'revision', 'stale',
            'ownerChanges', 'repoChanges', 'boardName'), $stale ? 409 : 200);
    }

    private function tokenInfo(array $owner, ?object $vault, int $now): array
    {
        $status = $this->sources()->tokenState($owner, $vault !== null, $now);
        $refStatus = null;
        if ($vault !== null && !empty($owner['token_ref']) && $this->sources()->validRef($owner['token_ref'])) {
            try {
                $description = $vault->describe($owner['token_ref']);
                $refStatus = $description->ok ? 'available' : $description->reason;
                $status = $description->ok ? $status : 'refused';
            } catch (Throwable) {
                $status = 'refused';
            }
        }
        return compact('status', 'refStatus');
    }

    private function nextDue(array $settings, ?object $vault, int $now): string
    {
        $next = $this->sources()->nextDue($settings, $vault !== null, $now);
        if ($next['at'] === null) {
            return $next['reason'] === 'paused' ? 'Paused' : 'Waiting for Vault';
        }
        $time = $next['at'] === $now ? 'Now' : $this->helper->dt->datetime($next['at']);
        return $time.($next['reason'] === 'foreman' ? ' via Foreman' : ' on a visit or CLI run');
    }

    private function changedFields(array $values, array $current): array
    {
        return array_filter($values, static fn ($value, $key) => $value !== null && is_int($value)
            ? $value !== (int) $current[$key]
            : $value !== $current[$key], ARRAY_FILTER_USE_BOTH);
    }

    private function fields(mixed $input): array
    {
        if (!is_array($input)) {
            throw new InvalidArgumentException('Invalid Sources form.');
        }
        return $input;
    }

    private function integer(mixed $input, int $min, int $max = PHP_INT_MAX): int
    {
        $value = filter_var($input, FILTER_VALIDATE_INT, ['options' => ['min_range' => $min, 'max_range' => $max]]);
        if ($value === false) {
            throw new InvalidArgumentException('Invalid numeric Sources setting.');
        }
        return $value;
    }

    private function render(string $page, array $data, int $status = 200): void
    {
        $this->response->html($this->helper->layout->config('Gumshoe:sources/'.$page, $data + ['title' => 'Gumshoe · Sources']), $status);
    }
}
