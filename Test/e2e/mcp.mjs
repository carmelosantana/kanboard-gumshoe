// Every Gumshoe MCP tool over HTTP, on throwaway Kanboards with recorded GitHub, OSV and KEV answers.
// KB_IMAGE=<local Kanboard image> node Test/e2e/mcp.mjs <McpServer checkout> <Foreman checkout> <entrypoint-dev.sh>
// McpServer must be 0.7.0 or later. Needs Docker and Node 20+. PORT picks the first of two loopback ports.
import {execFileSync} from 'node:child_process';
import {resolve} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import assert from 'node:assert/strict';

const [mcpServer, foreman, entry] = process.argv.slice(2).map(path => resolve(path));
assert.ok(entry && process.env.KB_IMAGE, 'Usage: KB_IMAGE=<image> mcp.mjs <McpServer> <Foreman> <entrypoint-dev.sh>');
const gumshoe = resolve(import.meta.dirname, '../..');
const firstPort = Number(process.env.PORT ?? 18240);
const docker = (args, input) => execFileSync('docker', args, {input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe']});
const containers = [];
let calls = 0;
let output = '';

async function kanboard(port, extra = {}) {
    const name = `gumshoe-mcp-e2e-${process.pid}-${port}`;
    const plugins = {McpServer: mcpServer, Gumshoe: gumshoe, GumshoeFixture: gumshoe + '/Test/fixtures/mcp-live', ...extra};
    containers.push(name);
    docker(['run', '--pull=never', '-d', '--name', name, '-p', `127.0.0.1:${port}:80`, '-v', name + ':/var/www/app/data',
        // Foreman 1.1.1 keeps a read cursor open while a job runs, so another process that writes to SQLite, as the
        // image's health check does, makes its next write fail with "database is locked".
        '--no-healthcheck', '--tmpfs', '/var/www/app/plugins:mode=0777', '-v', entry + ':/tmp/entry.sh:ro',
        // A request that slipped past the fixture could not reach the real services.
        ...['api.github.com', 'api.osv.dev', 'www.cisa.gov', 'raw.githubusercontent.com'].flatMap(host => ['--add-host', host + ':127.0.0.1']),
        ...Object.entries(plugins).flatMap(([plugin, path]) => ['-v', `${path}:/var/www/app/plugins/${plugin}:ro`]),
        '--entrypoint', '/bin/bash', process.env.KB_IMAGE, '/tmp/entry.sh']);
    const origin = 'http://127.0.0.1:' + port;
    for (let i = 0; ; ++i) {
        const up = await fetch(origin + '/mcp/health').then(res => res.ok, () => false);
        if (up) break;
        assert.ok(i < 90, 'Kanboard did not start');
        await wait(500);
    }
    const php = code => docker(['exec', '-i', '-u', 'nginx', name, 'php'], `<?php require '/var/www/app/app/common.php';
        $pdo = $container['db']->getConnection(); ${code}`);
    const seed = JSON.parse(php(`
        $container['configModel']->save(['application_url' => 'http://127.0.0.1/']);
        $tokens = new Kanboard\\Plugin\\McpServer\\Auth\\TokenStore($container['db']);
        $issue = static fn (string $name, int $id, string $scope): string => $name.':'.$tokens->issue($id, 'live', $scope, null)['token'];
        $board = $container['projectModel']->create(['name' => 'Findings'], 1, true);
        $manager = $container['userModel']->create(['username' => 'manager', 'password' => bin2hex(random_bytes(8)), 'role' => 'app-manager']);
        $container['projectUserRoleModel']->addUser($board, $manager, 'project-manager');
        $pdo->exec("INSERT INTO gumshoe_owners (login, kind, token_ref) VALUES ('symfony', 'org', 'vault://17/token')");
        $pdo->exec('UPDATE gumshoe_settings SET project_id = '.$board);
        echo json_encode(['board' => $board, 'tokens' => ['admin' => $issue('admin', 1, 'write'),
            'reader' => $issue('admin', 1, 'read'), 'manager' => $issue('manager', $manager, 'write')]]);`));

    const post = (as, path, method, params) => {
        ++calls;
        return fetch(origin + path, {
            method: 'POST', redirect: 'error', signal: AbortSignal.timeout(40000),
            headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + seed.tokens[as]},
            body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}),
        });
    };
    const list = async (as, path) => {
        const {result} = await (await post(as, path, 'tools/list', {})).json();
        return Object.fromEntries(result.tools.filter(tool => tool.name.startsWith('gumshoe_')).map(tool => [tool.name, tool]));
    };
    const call = async (as, tool, args, path = '/mcp/admin') => {
        const response = await post(as, path, 'tools/call', {name: tool, arguments: args});
        assert.equal(response.status, 200, `${tool} HTTP ${response.status}`);
        const {result, error} = await response.json();
        const text = error ? error.message : result.content[0].text;
        output += text;
        return error || result.isError ? {error: text} : JSON.parse(text);
    };
    const report = (action, args = {}) => call('reader', 'gumshoe_report', {action, ...args});
    const start = job => call('admin', 'gumshoe_scan', {action: 'start', job});
    return {name, php, seed, post, list, call, report, start};
}

try {
    const kb = await kanboard(firstPort);
    const {php, call, report, start} = kb;

    // Who sees what.
    const tools = await kb.list('admin', '/mcp/admin');
    assert.deepEqual(Object.keys(tools).sort(), ['gumshoe_report', 'gumshoe_scan', 'gumshoe_watch']);
    assert.deepEqual(Object.keys(await kb.list('reader', '/mcp/admin')), ['gumshoe_report']);
    assert.deepEqual(await kb.list('admin', '/mcp'), {});
    assert.equal((await kb.post('manager', '/mcp/admin', 'tools/list', {})).status, 403);
    assert.equal((await kb.post('manager', '/mcp/admin', 'tools/call', {name: 'gumshoe_report', arguments: {action: 'overview'}})).status, 403);
    assert.match((await call('manager', 'gumshoe_report', {action: 'overview'}, '/mcp')).error, /unknown tool/);
    assert.deepEqual(tools.gumshoe_watch.inputSchema.properties.mode.enum, ['auto', 'pin']);
    const sizes = Object.values(tools).map(tool => JSON.stringify(tool.inputSchema).length);
    assert.ok(Math.max(...sizes) < 5000);
    console.log('PASS lists: admin 3, read-only 1, /mcp none, manager 403; input schemas', sizes.join(', '), 'bytes');

    // Without Vault.
    assert.deepEqual((await report('overview')).blockers, ['vault_unavailable']);
    const blocked = await start('inventory');
    assert.deepEqual([blocked.result, blocked.blockers, blocked.run], ['blocked', ['vault_unavailable'], null]);
    assert.deepEqual((await report('runs')).runs, []);
    console.log('PASS without Vault: overview names the blocker, start is blocked and creates no run');

    // An inventory, slice by slice.
    php(`$container['configModel']->save(['fixture_vault' => '1']);`);
    const first = await start('inventory');
    assert.deepEqual([first.result, first.runs_by, first.run?.status], ['more', 'visits', 'in_progress'], JSON.stringify(first));
    assert.equal((await start('recheck')).result, 'not_started');
    let slices = 1;
    let retries = 0;
    let last = first;
    while (last.result !== 'done' && slices + retries < 12) {
        if (last.result === 'not_started') {
            // Core's daily stats commit the scanner's batch when a task is created, and the scanner waits 60 seconds
            // to recover. Skip the wait, not the recovery. The Foreman run below sits it out.
            assert.equal(last.run.error, 'PDOException', JSON.stringify(last));
            php(`$pdo->exec('UPDATE gumshoe_runs SET retry_at = 0');`);
            ++retries;
        } else ++slices;
        last = await start('inventory');
    }
    assert.deepEqual([last.result, last.run.run_id], ['done', first.run.run_id], JSON.stringify(last));
    const {runs: [run]} = await report('runs', {run_id: first.run.run_id});
    assert.deepEqual([run.status, run.trigger, run.problems, run.error], ['done', 'web', [], null]);
    const {findings: [finding], total} = await report('findings');
    assert.equal(total, 1);
    assert.deepEqual([finding.package, finding.status, finding.task_open, finding.project_id], ['flatmap-stream', 'open', true, kb.seed.board]);
    const detail = await report('finding', {finding_id: finding.finding_id});
    assert.deepEqual(detail.exposures.map(row => [row.full_name, row.path, row.version]), [['symfony/yaml', 'package-lock.json', '0.1.1']]);
    assert.ok(detail.advisory_text.length > 10 && detail.advisory_text.length <= 1000);
    console.log(`PASS inventory: run ${run.run_id} done in ${slices} slices and ${retries} retries, 1 finding with task ${finding.task_id}`);

    // Repos.
    const {repos: [watched]} = await report('repos');
    assert.deepEqual([watched.full_name, watched.outcome], ['symfony/yaml', 'complete']);
    const repo = await report('repo', {repo_id: watched.repo_id});
    assert.deepEqual([repo.dependencies, repo.findings[0].finding_id, repo.truncated], [{npm: 1}, finding.finding_id, false]);
    assert.deepEqual((await report('findings', {repo_id: watched.repo_id})).total, 1);
    assert.deepEqual((await report('overview')).repos, {total: 2, watched: 1, pinned: 0, excluded: 0});
    console.log('PASS repos: list, one repo, findings by repo and the overview agree');

    // Dismiss by closing the task.
    assert.equal((await call('admin', 'close_task', {task_id: finding.task_id}, '/mcp')).error, undefined);
    assert.equal((await report('findings')).findings[0].task_open, false);
    const recheck = await start('recheck');
    assert.equal(recheck.result, 'done', JSON.stringify(recheck));
    assert.equal((await report('findings')).total, 0);
    assert.equal((await report('findings', {status: 'dismissed'})).findings[0].finding_id, finding.finding_id);
    console.log('PASS dismissal: close_task, then a recheck, lists the finding as dismissed');

    // Modes.
    const setMode = (repos, mode) => call('admin', 'gumshoe_watch', {action: 'set_mode', repos, mode});
    const pinned = await setMode(['symfony/idle'], 'pin');
    assert.deepEqual([pinned.changed[0].previous_mode, pinned.added], ['auto', ['symfony/idle']]);
    assert.equal((await report('repos', {watch: 'pinned'})).repos[0].full_name, 'symfony/idle');
    const undone = await setMode(['symfony/idle'], pinned.changed[0].previous_mode);
    assert.deepEqual([undone.dropped, (await report('repos', {watch: 'pinned'})).total], [['symfony/idle'], 0]);
    php(`$pdo->exec("UPDATE gumshoe_repos SET mode = 'exclude' WHERE name = 'idle'");`);
    assert.match((await setMode(['symfony/yaml', 'symfony/idle'], 'pin')).error, /Excluded by a person: symfony\/idle/);
    assert.deepEqual([(await report('repos', {watch: 'excluded'})).total, (await report('repos', {watch: 'pinned'})).total], [1, 0]);
    console.log('PASS modes: pin, undo, and an excluded repo refuses the whole call');

    // Refusals.
    const refused = [
        [await setMode(['symfony/yaml'], 'exclude'), /./], [await setMode(['symfony/nope'], 'pin'), /symfony\/nope/],
        [await setMode(Array(51).fill('symfony/yaml'), 'pin'), /50/],
        [await report('finding', {finding_id: 999}), /Unknown finding_id/], [await report('repo', {repo_id: 999}), /Unknown repo_id/],
        [await report('runs', {run_id: 999}), /Unknown run_id/], [await report('findings', {limit: 51}), /./],
        [await start('everything'), /./],
        [await call('reader', 'gumshoe_scan', {action: 'start', job: 'recheck'}), /unknown tool/],
        [await call('reader', 'gumshoe_watch', {action: 'set_mode', repos: ['symfony/yaml'], mode: 'pin'}), /unknown tool/],
    ];
    refused.forEach(([result, message], i) => assert.match(String(result.error), message, 'refusal ' + i));
    console.log('PASS refusals:', refused.length, 'bad, out-of-range or read-only-token calls');

    // With Foreman.
    const fm = await kanboard(firstPort + 1, {Foreman: foreman});
    fm.php(`$container['configModel']->save(['fixture_vault' => '1']);`);
    const queued = await fm.start('inventory');
    assert.deepEqual([queued.result, queued.runs_by], ['more', 'foreman'], JSON.stringify(queued));
    const history = () => JSON.parse(fm.php(`echo json_encode($pdo->query('SELECT job_id, "trigger", status FROM foreman_runs ORDER BY id')
        ->fetchAll(PDO::FETCH_ASSOC));`));
    assert.deepEqual(history(), [{job_id: 'gumshoe.inventory', trigger: 'web', status: 'more'}]);
    docker(['exec', '-u', 'nginx', '-w', '/var/www/app', fm.name, './cli', 'foreman:run', '--job', 'gumshoe.inventory']);
    const {runs: [finished]} = await fm.report('runs', {run_id: queued.run.run_id});
    assert.equal(finished.status, 'done');
    assert.equal((await fm.report('findings')).findings[0].task_open, true);
    fm.php(`$container['foremanRunner']->tick('manual', time() + 10, 'gumshoe.osv-recheck');`);
    assert.deepEqual(history().at(-1), {job_id: 'gumshoe.osv-recheck', trigger: 'manual', status: 'done'});
    console.log('PASS Foreman: start is in its history, foreman:run finishes the same run, Run now works');

    assert.doesNotMatch(output, /fixture_secret|vault:\/\/|\/var\/www/);
    console.log('PASS no reply holds a token, a Vault reference or a server path;', calls, 'MCP requests');
} finally {
    for (const name of containers) {
        for (const args of [['rm', '-fv', name], ['volume', 'rm', name]]) {
            try { docker(args); } catch {}
        }
    }
}
