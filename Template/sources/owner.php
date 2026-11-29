<?php
$e = static fn (mixed $value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$id = (int) $owner['id'];
$ref = $owner['token_ref'] ?? '';
$repoPageAvailable = class_exists(\Kanboard\Plugin\Gumshoe\Controller\RepoController::class);
?>
<section data-slot="settings-section" id="gumshoe-owner-<?= $id ?>">
    <header><h3><?= $e($owner['login']) ?></h3></header>
    <div data-part="body">
        <div data-slot="setting" data-kind="toggle" data-width="xs">
            <label for="gumshoe-watch-<?= $id ?>"><?= t('Watch %s', $owner['login']) ?></label>
            <p id="gumshoe-watch-<?= $id ?>-desc" class="form-help" data-part="desc"><?= t('Allow Gumshoe to watch repositories from this owner.') ?></p>
            <div data-part="control">
                <input type="hidden" name="owners[<?= $id ?>][enabled]" value="0">
                <input type="checkbox" role="switch" data-slot="switch" id="gumshoe-watch-<?= $id ?>" name="owners[<?= $id ?>][enabled]"
                       value="1" aria-describedby="gumshoe-watch-<?= $id ?>-desc" <?= $owner['enabled'] ? 'checked' : '' ?>>
            </div>
        </div>
        <?php if ($vaultAvailable): ?>
            <div data-slot="setting" data-width="lg">
                <label for="gumshoe-ref-<?= $id ?>"><?= t('Vault token reference') ?></label>
                <p id="gumshoe-ref-<?= $id ?>-desc" class="form-help" data-part="desc"><?= t('A vault://N/token reference; the token itself stays in Vault.') ?></p>
                <div data-part="control">
                    <input type="text" id="gumshoe-ref-<?= $id ?>" data-slot="control" name="owners[<?= $id ?>][token_ref]"
                           placeholder="<?= t('vault://17/token') ?>" autocomplete="off" aria-describedby="gumshoe-ref-<?= $id ?>-desc"
                           value="<?= preg_match('~\Avault://[1-9][0-9]{0,17}/token\z~', $ref) === 1 ? $e($ref) : '' ?>">
                    <?php if ($owner['refStatus'] !== null): ?>
                        <span data-slot="pill"><?= t('Vault %s', t($owner['refStatus'])) ?></span>
                    <?php endif ?>
                </div>
            </div>
            <div data-slot="setting" data-kind="action" data-width="md">
                <span data-part="label"><?= t('Owner settings preview') ?></span>
                <p id="gumshoe-owner-<?= $id ?>-review-desc" class="form-help" data-part="desc">
                    <?= t('Check how changes for this owner affect repository watching before saving.') ?>
                </p>
                <div data-part="control">
                    <button class="btn" type="submit" name="owner_id" value="<?= $id ?>" formaction="<?= $ownerUrl ?>"
                            aria-describedby="gumshoe-owner-<?= $id ?>-review-desc"><?= t('Review owner settings') ?></button>
                </div>
            </div>
        <?php endif ?>
        <details class="gumshoe-owner" data-owner-repos open>
            <summary>
                <span data-slot="pill"><?= t('Token %s', t($owner['status'])) ?></span>
                <span><?= t('%d of %d watched', $owner['watched'], count($owner['repos'])) ?></span>
            </summary>
            <?php if ($owner['repos'] === []): ?>
                <p><?= t('No repositories discovered.') ?></p>
            <?php else: ?>
                <div class="gumshoe-controls" data-slot="toolbar">
                    <input type="search" data-slot="toolbar-search" data-repo-search aria-label="<?= t('Filter repositories') ?>" placeholder="<?= t('Filter repos…') ?>">
                    <select data-slot="control" data-repo-filter aria-label="<?= t('Watch filter') ?>">
                        <?php foreach (['all' => 'All', 'watching' => 'Watching', 'not-watching' => 'Not watching', 'pin' => 'Pinned', 'exclude' => 'Excluded'] as $key => $label): ?>
                            <option value="<?= $key ?>"><?= t($label) ?></option>
                        <?php endforeach ?>
                    </select>
                    <span data-no-results role="status" hidden><?= t('No repositories match.') ?></span>
                </div>
                <table class="table-striped">
                    <caption id="gumshoe-watch-mode-<?= $id ?>-desc" class="form-help" data-part="desc">
                        <?= t('Pin to keep watching, use Auto to follow the watch rules, or exclude from scans.') ?>
                    </caption>
                    <thead><tr><th scope="col"><?= t('Repository') ?></th><th scope="col"><?= t('Coverage') ?></th><th scope="col"><?= t('Watch mode') ?></th></tr></thead>
                    <tbody>
                        <?php foreach ($owner['repos'] as $repo): ?>
                            <?php
                            $modeId = 'gumshoe-mode-'.(int) $repo['id'];
                            $fullName = $owner['login'].'/'.$repo['name'];
                            $data = json_encode(['name' => $fullName, 'watched' => $repo['watched'], 'mode' => $repo['mode']],
                                JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES
                                | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
                            ?>
                            <tr data-repo="<?= $e($data) ?>">
                                <td>
                                    <strong>
                                        <?php if ($repoPageAvailable): ?>
                                            <a href="<?= $this->url->href('RepoController', 'show', ['plugin' => 'Gumshoe', 'repo_id' => (int) $repo['id']]) ?>"><?= $e($repo['name']) ?></a>
                                        <?php else: ?>
                                            <?= $e($repo['name']) ?>
                                        <?php endif ?>
                                    </strong>
                                    <?php if ($repo['private']): ?>
                                        <span data-slot="pill"><?= t('Private') ?></span>
                                    <?php endif ?>
                                    <br><?= $e(t($repo['reason'])) ?>
                                </td>
                                <td>
                                    <?php if ($repo['outcome'] !== null): ?>
                                        <span data-slot="pill"><?= $e(t($repo['outcome'])) ?></span>
                                    <?php endif ?>
                                    <?php foreach ($repo['gaps'] as $verdict => $count): ?>
                                        <?php if ($count > 0): ?>
                                            <span data-slot="pill"><?= $count ?> <?= $e(t($verdict)) ?></span>
                                        <?php endif ?>
                                    <?php endforeach ?>
                                </td>
                                <td>
                                    <select id="<?= $modeId ?>" name="repos[<?= (int) $repo['id'] ?>]"
                                            aria-label="<?= t('Watch mode for %s', $fullName) ?>" aria-describedby="gumshoe-watch-mode-<?= $id ?>-desc">
                                        <?php foreach (['pin' => 'Pin', 'auto' => 'Auto', 'exclude' => 'Exclude'] as $mode => $label): ?>
                                            <option value="<?= $mode ?>" <?= $repo['mode'] === $mode ? 'selected' : '' ?>><?= t($label) ?></option>
                                        <?php endforeach ?>
                                    </select>
                                </td>
                            </tr>
                        <?php endforeach ?>
                    </tbody>
                </table>
            <?php endif ?>
        </details>
    </div>
</section>
