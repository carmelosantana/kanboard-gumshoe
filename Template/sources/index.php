<?php
$e = static fn (mixed $value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$url = fn (string $action): string => $this->url->href('SourcesController', $action, ['plugin' => 'Gumshoe']);
?>
<section class="gumshoe-sources">
    <div class="page-header"><h2><?= t('Sources') ?></h2></div>
    <div class="gumshoe-overview">
        <div class="panel">
            <strong><?= t('%d of %d watched', $counts['watched'], $counts['total']) ?></strong><br>
            <?= t('%d pinned · %d excluded', $counts['pin'], $counts['exclude']) ?>
        </div>
        <div class="panel">
            <strong><?= t('Tokens') ?></strong><br>
            <?php foreach ($tokens as $status => $count): ?>
                <span data-slot="pill"><?= $count ?> <?= $e(t($status)) ?></span>
            <?php endforeach ?>
            <?php if ($tokens['ok'] < array_sum($tokens)): ?>
                <br><a href="#gumshoe-owners" data-needs-token><?= t('Show owners needing a token') ?></a>
            <?php endif ?>
        </div>
        <div class="panel">
            <strong><?= t('Last run') ?></strong> <?= $last === null ? t('Never') : $e($this->dt->datetime($last['started_at']).' · '.$last['status']) ?><br>
            <strong><?= t('Next due') ?></strong> <?= $e($next) ?>
        </div>
        <div class="panel">
            <strong><?= t('Open findings') ?></strong><br>
            <?php foreach ($findings as $priority => $count): ?>
                <span data-slot="pill"><?= $count ?> <?= $e(t($priority)) ?></span>
            <?php endforeach ?>
            <?php if ($project !== null && $warning === null): ?>
                <br><?= $this->url->link(t('Open findings board'), 'BoardViewController', 'show', ['project_id' => $project['id']]) ?>
            <?php endif ?>
        </div>
    </div>
    <?php if ($vault === null): ?>
        <p data-slot="callout" data-tone="warning"><?= t('Gumshoe needs Vault 1.1.0 with Server sharing on.') ?></p>
    <?php endif ?>
    <form method="post" action="<?= $url('review') ?>" class="js-gumshoe-sources">
        <?= $this->form->csrf() ?>
        <input type="hidden" name="revision" value="<?= (int) $settings['revision'] ?>">
        <fieldset class="panel">
            <legend><?= t('Quick settings') ?></legend>
            <div class="gumshoe-controls">
                <?php foreach (['scanning' => 'Scanning on', 'hourly' => 'Hourly recheck', 'forks' => 'Include forks', 'archived' => 'Include archived'] as $key => $label): ?>
                    <label>
                        <input type="hidden" name="settings[<?= $key ?>]" value="0">
                        <input type="checkbox" name="settings[<?= $key ?>]" value="1" <?= $settings[$key] ? 'checked' : '' ?>>
                        <?= t($label) ?>
                    </label>
                <?php endforeach ?>
            </div>
            <label for="gumshoe-project"><?= t('Findings board') ?></label>
            <select id="gumshoe-project" data-slot="control" name="settings[project_id]" aria-describedby="gumshoe-public-board">
                <option value="0"><?= t('No board selected') ?></option>
                <?php foreach ($projects as $option): ?>
                    <option value="<?= (int) $option['id'] ?>" data-public="<?= (int) $option['is_public'] ?>"
                        <?= $option['id'] == $settings['project_id'] ? 'selected' : '' ?>>
                        <?= $e($option['name']) ?><?= $option['is_public'] ? ' '.t('(public)') : '' ?>
                    </option>
                <?php endforeach ?>
            </select>
            <p id="gumshoe-public-board" data-slot="callout" data-tone="warning" role="status" <?= $warning === null ? 'hidden' : '' ?>>
                <?= t('The findings board is public; Gumshoe will not write private repo names to it.') ?>
            </p>
            <label for="gumshoe-window"><?= t('Watch window (days)') ?></label>
            <input id="gumshoe-window" data-slot="control" type="number" min="1" max="2147483647" required
                   name="settings[window_days]" value="<?= (int) $settings['window_days'] ?>">
            <label for="gumshoe-deny"><?= t('Deny prefixes (comma or newline separated)') ?></label>
            <textarea id="gumshoe-deny" name="settings[deny_prefixes]" rows="2"><?= $e($settings['deny_prefixes']) ?></textarea>
        </fieldset>

        <div class="gumshoe-controls" data-slot="toolbar">
            <input type="search" data-slot="toolbar-search" data-repo-search aria-label="<?= t('Filter repositories') ?>" placeholder="<?= t('Filter repos…') ?>">
            <select data-slot="control" data-repo-filter aria-label="<?= t('Watch filter') ?>">
                <?php foreach (['all' => 'All', 'watching' => 'Watching', 'not-watching' => 'Not watching', 'pin' => 'Pinned', 'exclude' => 'Excluded'] as $key => $label): ?>
                    <option value="<?= $key ?>"><?= t($label) ?></option>
                <?php endforeach ?>
            </select>
            <span data-no-results role="status" hidden><?= t('No repositories match.') ?></span>
        </div>

        <div id="gumshoe-owners">
            <?php foreach ($owners as $owner): ?>
                <?= $this->render('Gumshoe:sources/owner', ['owner' => $owner, 'vaultAvailable' => $vault !== null,
                    'ownerUrl' => $url('owner'), 'first' => $owner['id'] == array_key_first($owners)]) ?>
            <?php endforeach ?>
        </div>

        <details class="panel">
            <summary><?= t('Import pins') ?></summary>
            <label for="gumshoe-pins"><?= t('Repository names or GitHub URLs, one per line') ?></label>
            <textarea id="gumshoe-pins" name="pins" rows="4"></textarea>
            <button class="btn" type="submit" formaction="<?= $url('importPins') ?>"><?= t('Review imported pins') ?></button>
        </details>
        <div class="form-actions">
            <button type="submit" class="btn btn-blue"><?= t('Review & save…') ?></button>
        </div>
    </form>
</section>
