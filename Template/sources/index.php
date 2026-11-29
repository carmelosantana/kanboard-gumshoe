<?php
$e = static fn (mixed $value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$url = fn (string $action): string => $this->url->href('SourcesController', $action, ['plugin' => 'Gumshoe']);
?>
<section class="gumshoe-sources" data-slot="settings-page" data-layout="indexed">
    <div data-slot="settings-intro">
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
                    <details>
                        <summary data-needs-token><?= t('Show owners needing a token') ?></summary>
                        <ul>
                            <?php foreach ($owners as $owner): ?>
                                <?php if ($owner['status'] !== 'ok'): ?>
                                    <li><?= $e($owner['login']) ?></li>
                                <?php endif ?>
                            <?php endforeach ?>
                        </ul>
                    </details>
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
    </div>
    <nav data-slot="settings-index" aria-label="<?= t('Settings sections') ?>"></nav>
    <form method="post" action="<?= $url('review') ?>" class="js-gumshoe-sources" data-settings-form>
        <?= $this->form->csrf() ?>
        <input type="hidden" name="revision" value="<?= (int) $settings['revision'] ?>">
        <section id="gumshoe-scanning" class="panel" data-slot="settings-section">
            <header><h3><?= t('Scanning') ?></h3></header>
            <div data-part="body">
                <?php
                $toggles = [
                    'scanning' => [t('Scanning on'), t('Scan watched repositories for vulnerable dependencies and malware.')],
                    'hourly' => [t('Hourly recheck'), t('Check known dependencies for new advisories every hour.')],
                    'forks' => [t('Include forks'), t('Consider forks for automatic watching.')],
                    'archived' => [t('Include archived'), t('Consider archived repositories for automatic watching.')],
                ];
                foreach ($toggles as $key => [$label, $description]):
                    $id = 'gumshoe-'.$key;
                ?>
                    <div data-slot="setting" data-kind="toggle" data-width="xs">
                        <label for="<?= $id ?>"><?= $label ?></label>
                        <p id="<?= $id ?>-desc" class="form-help" data-part="desc"><?= $description ?></p>
                        <div data-part="control">
                            <input type="hidden" name="settings[<?= $key ?>]" value="0">
                            <input type="checkbox" role="switch" data-slot="switch" id="<?= $id ?>"
                                   name="settings[<?= $key ?>]" value="1" aria-describedby="<?= $id ?>-desc"
                                   <?= $settings[$key] ? 'checked' : '' ?>>
                        </div>
                    </div>
                <?php endforeach ?>
            </div>
        </section>

        <section id="gumshoe-findings" class="panel" data-slot="settings-section">
            <header><h3><?= t('Findings') ?></h3></header>
            <div data-part="body">
                <div data-slot="setting" data-width="md">
                    <label for="gumshoe-project"><?= t('Findings board') ?></label>
                    <p id="gumshoe-project-desc" class="form-help" data-part="desc"><?= t('Choose the board where Gumshoe creates tasks for findings.') ?></p>
                    <div data-part="control">
                        <select id="gumshoe-project" data-slot="control" name="settings[project_id]"
                                aria-describedby="gumshoe-project-desc gumshoe-public-board">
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
                    </div>
                </div>
                <div data-slot="setting" data-width="xs">
                    <label for="gumshoe-window"><?= t('Watch window') ?></label>
                    <p id="gumshoe-window-desc" class="form-help" data-part="desc">
                        <?= t('Automatically watch eligible repositories pushed within this many days. Enter a whole number from 1 to 2,147,483,647.') ?>
                    </p>
                    <div data-part="control">
                        <span data-part="with-unit">
                            <input id="gumshoe-window" data-slot="control" type="number" min="1" max="2147483647" required
                                   name="settings[window_days]" value="<?= (int) $settings['window_days'] ?>" aria-describedby="gumshoe-window-desc">
                            <?= t('days') ?>
                        </span>
                        <p id="gumshoe-window-error" data-part="error" hidden></p>
                    </div>
                </div>
                <div data-slot="setting" data-kind="list" data-width="full">
                    <label for="gumshoe-deny"><?= t('Deny prefixes') ?></label>
                    <p id="gumshoe-deny-desc" class="form-help" data-part="desc">
                        <?= t('Enter package prefixes separated by commas or newlines. Gumshoe keeps matching package names out of external advisory queries.') ?>
                    </p>
                    <div data-part="control">
                        <div data-slot="list-editor">
                            <textarea id="gumshoe-deny" name="settings[deny_prefixes]" rows="2" spellcheck="false"
                                      aria-describedby="gumshoe-deny-desc"><?= $e($settings['deny_prefixes']) ?></textarea>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <div class="gumshoe-controls" data-slot="toolbar">
            <input type="search" data-slot="toolbar-search" data-repo-search aria-label="<?= t('Filter repositories') ?>" placeholder="<?= t('Filter repos…') ?>">
            <select data-slot="control" data-repo-filter aria-label="<?= t('Watch filter') ?>">
                <?php foreach (['all' => 'All', 'watching' => 'Watching', 'not-watching' => 'Not watching', 'pin' => 'Pinned', 'exclude' => 'Excluded'] as $key => $label): ?>
                    <option value="<?= $key ?>"><?= t($label) ?></option>
                <?php endforeach ?>
            </select>
            <span data-no-results role="status" hidden><?= t('No repositories match.') ?></span>
        </div>

        <?php foreach ($owners as $owner): ?>
            <?= $this->render('Gumshoe:sources/owner', ['owner' => $owner, 'vaultAvailable' => $vault !== null,
                'ownerUrl' => $url('owner')]) ?>
        <?php endforeach ?>

        <section id="gumshoe-import-pins" class="panel" data-slot="settings-section">
            <header><h3><?= t('Import pins') ?></h3></header>
            <div data-part="body">
                <div data-slot="setting" data-kind="list" data-width="full">
                    <label for="gumshoe-pins"><?= t('Repositories to pin') ?></label>
                    <p id="gumshoe-pins-desc" class="form-help" data-part="desc"><?= t('Enter repository names or GitHub URLs, one per line.') ?></p>
                    <div data-part="control">
                        <div data-slot="list-editor">
                            <textarea id="gumshoe-pins" name="pins" rows="4" spellcheck="false" aria-describedby="gumshoe-pins-desc"></textarea>
                        </div>
                    </div>
                </div>
                <div data-slot="setting" data-kind="action" data-width="md">
                    <span data-part="label"><?= t('Pin import preview') ?></span>
                    <p id="gumshoe-import-review-desc" class="form-help" data-part="desc"><?= t('Check which repositories the import will pin before saving.') ?></p>
                    <div data-part="control">
                        <button class="btn" type="submit" formaction="<?= $url('importPins') ?>"
                                aria-describedby="gumshoe-import-review-desc"><?= t('Review imported pins') ?></button>
                    </div>
                </div>
            </div>
        </section>
        <div class="form-actions" data-slot="save-bar">
            <span data-part="state" role="status"><?= t('All changes saved') ?></span>
            <button type="reset" class="btn" data-action="discard"><?= t('Discard') ?></button>
            <button type="submit" class="btn btn-blue"><?= t('Save') ?></button>
        </div>
    </form>
</section>
