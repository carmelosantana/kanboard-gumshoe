<?php
$e = static fn (mixed $value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<section id="gumshoe-repo">
    <div class="page-header"><h2><?= $e($repo['login'].'/'.$repo['name']) ?></h2></div>
    <dl>
        <dt><?= t('Scan outcome') ?></dt>
        <dd><span data-slot="pill"><?= $e(t($repo['outcome'] ?? 'Not scanned')) ?></span></dd>
        <dt><?= t('Last complete scan') ?></dt>
        <dd><?= $repo['last_complete_at'] === null ? t('Never') : $e($this->dt->datetime($repo['last_complete_at'])) ?></dd>
    </dl>

    <h3><?= t('Dependencies by ecosystem') ?></h3>
    <?php if ($dependencyCounts === []): ?>
        <div data-slot="empty"><p><?= t('No dependencies recorded.') ?></p></div>
    <?php else: ?>
        <ul>
            <?php foreach ($dependencyCounts as $ecosystem => $count): ?>
                <li><?= $e($ecosystem) ?> <?= $count ?></li>
            <?php endforeach ?>
        </ul>
    <?php endif ?>

    <h3><?= t('Coverage gaps') ?></h3>
    <ul>
        <?php foreach ($gaps as $verdict => $count): ?>
            <li><?= $e(t($verdict)) ?> <?= $count ?></li>
        <?php endforeach ?>
    </ul>

    <?php if ($lockfiles === []): ?>
        <div data-slot="empty"><p><?= t('No lockfiles recorded.') ?></p></div>
    <?php else: ?>
        <table class="table-striped">
            <caption><?= t('Lockfiles') ?></caption>
            <thead><tr><th scope="col"><?= t('Path') ?></th><th scope="col"><?= t('Status') ?></th></tr></thead>
            <tbody>
                <?php foreach ($lockfiles as $file): ?>
                    <tr>
                        <td><?= $e($file['path']) ?></td>
                        <td><span data-slot="pill"><?= $e($file['status']) ?></span></td>
                    </tr>
                <?php endforeach ?>
            </tbody>
        </table>
    <?php endif ?>

    <?php if ($changes === []): ?>
        <div data-slot="empty"><p><?= t('No dependency changes recorded.') ?></p></div>
    <?php else: ?>
        <table class="table-striped">
            <caption><?= t('Recent dependency changes') ?></caption>
            <thead>
                <tr>
                    <th scope="col"><?= t('Date') ?></th>
                    <th scope="col"><?= t('Change') ?></th>
                    <th scope="col"><?= t('Ecosystem') ?></th>
                    <th scope="col"><?= t('Package') ?></th>
                    <th scope="col"><?= t('From version') ?></th>
                    <th scope="col"><?= t('To version') ?></th>
                    <th scope="col"><?= t('Path') ?></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($changes as $change): ?>
                    <tr>
                        <td><?= $e($this->dt->datetime($change['created_at'])) ?></td>
                        <?php foreach (['kind', 'ecosystem', 'name', 'from_version', 'to_version', 'path'] as $key): ?>
                            <td><?= $e($change[$key] ?? '—') ?></td>
                        <?php endforeach ?>
                    </tr>
                <?php endforeach ?>
            </tbody>
        </table>
    <?php endif ?>

    <?php if ($findings === []): ?>
        <div data-slot="empty"><p><?= t('No open findings for this repository.') ?></p></div>
    <?php else: ?>
        <table class="table-striped">
            <caption><?= t('Open findings') ?></caption>
            <thead>
                <tr>
                    <th scope="col"><?= t('Advisory') ?></th>
                    <th scope="col"><?= t('Ecosystem') ?></th>
                    <th scope="col"><?= t('Package') ?></th>
                    <th scope="col"><?= t('Priority') ?></th>
                    <th scope="col"><?= t('Repo state') ?></th>
                    <th scope="col"><?= t('Task') ?></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($findings as $finding): ?>
                    <tr>
                        <td><?= $e($finding['primary_id']) ?></td>
                        <td><?= $e($finding['ecosystem']) ?></td>
                        <td><?= $e($finding['package']) ?></td>
                        <td><span data-slot="pill"><?= $e($finding['priority']) ?></span></td>
                        <td><?= $e($finding['state']) ?></td>
                        <td>
                            <?php if ($finding['task_id'] === null): ?>
                                —
                            <?php else: ?>
                                <?= $this->url->link('#'.(int) $finding['task_id'], 'TaskViewController', 'show', [
                                    'task_id' => (int) $finding['task_id'], 'project_id' => (int) $finding['project_id'],
                                ]) ?>
                            <?php endif ?>
                        </td>
                    </tr>
                <?php endforeach ?>
            </tbody>
        </table>
    <?php endif ?>
</section>
