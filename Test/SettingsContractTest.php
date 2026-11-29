<?php

namespace Kanboard\Plugin\Gumshoe\Test;

use Dom\HTMLDocument;
use Kanboard\Core\Http\Request;
use Kanboard\Core\Http\Response;
use Kanboard\Plugin\Gumshoe\Controller\SourcesController;
use Kanboard\Plugin\Gumshoe\Plugin;
use KanboardTests\units\Base;

use function Kanboard\Plugin\Gumshoe\Schema\version_1;

require_once 'tests/units/Base.php';
require_once __DIR__.'/ReleasesConnection.php';

final class SettingsContractTest extends Base
{
    use ReleasesConnection;

    public function testSourcesRendersTheSettingsContract(): void
    {
        require_once __DIR__.'/../Schema/'.ucfirst(DB_DRIVER).'.php';
        $pdo = $this->container['db']->getConnection();
        version_1($pdo);
        $project = $this->container['projectModel']->create(['name' => 'Findings', 'is_public' => 1]);
        $pdo->prepare("UPDATE gumshoe_settings SET project_id = ?, window_days = 30,
            deny_prefixes = 'example/private-', scanning = 1, hourly = 1, forks = 1, archived = 1 WHERE watch_id = 1")
            ->execute([$project]);
        $pdo->exec("INSERT INTO gumshoe_owners (watch_id, login, kind, token_ref) VALUES
            (1, 'symfony', 'org', 'vault://17/token'), (1, 'laravel', 'org', 'vault://18/token')");
        $pdo->prepare('UPDATE gumshoe_owners SET token_expires_at = ? WHERE login = ?')
            ->execute([time() + 30 * 86400, 'symfony']);
        $pdo->prepare("INSERT INTO gumshoe_repos (owner_id, name, github_id, pushed_at, mode) VALUES
            (1, 'console', 1, ?, 'pin'), (2, 'framework', 2, ?, 'auto'), (1, 'process', 3, ?, 'exclude')")
            ->execute([time(), time(), time()]);
        $this->container['vaultSecrets'] = new class {
            public function available(): bool
            {
                return true;
            }

            public function describe(string $ref): object
            {
                return (object) ['ok' => true];
            }
        };
        $_SESSION['user'] = $this->container['userModel']->getById(1);
        $this->route('SourcesController', 'index', 'Gumshoe');
        (new Plugin($this->container))->initialize();
        $response = $this->createMock(Response::class);
        $response->expects($this->once())->method('html')->willReturnCallback(function ($html, $status): void {
            $this->assertSame(200, $status);
            $this->assertSettingsContract($html, 'indexed', '#config-section .sidebar-content');

            $document = HTMLDocument::createFromString($html, LIBXML_NOERROR);
            $page = $document->querySelector('[data-slot="settings-page"]');
            $intro = $page->querySelector('[data-slot="settings-intro"]');
            $this->assertNotNull($intro);
            $tokenLinks = $intro->querySelectorAll('li a[href^="#gumshoe-owner-"]');
            $this->assertCount(1, $tokenLinks);
            $this->assertSame('#gumshoe-owner-2', $tokenLinks->item(0)->getAttribute('href'));
            $this->assertSame('Token settings for laravel', trim($tokenLinks->item(0)->textContent));
            $index = $page->querySelector('nav[data-slot="settings-index"]');
            $this->assertNotNull($index);
            $this->assertSame('', trim($index->textContent));
            $form = $page->querySelector('form[data-settings-form]');
            $this->assertSame($this->sourcesUrl('review'), $form->getAttribute('action'));
            $sections = [];
            foreach ($form->querySelectorAll('[data-slot="settings-section"]') as $section) {
                $sections[$section->id] = trim($section->querySelector('h3')?->textContent ?? '');
            }
            $this->assertSame([
                'gumshoe-scanning' => 'Scanning', 'gumshoe-findings' => 'Findings',
                'gumshoe-owner-1' => 'symfony', 'gumshoe-owner-2' => 'laravel', 'gumshoe-import-pins' => 'Import pins',
            ], $sections);

            $this->assertCount(4, $form->querySelectorAll('#gumshoe-scanning [data-slot="switch"][type="checkbox"]'));
            foreach ([
                'settings[project_id]' => 'md', 'settings[window_days]' => 'xs', 'settings[deny_prefixes]' => 'full',
                'owners[1][enabled]' => 'xs', 'owners[1][token_ref]' => 'lg', 'pins' => 'full',
            ] as $name => $width) {
                $control = $form->querySelector('[name="'.$name.'"]:not([type="hidden"])');
                $this->assertNotNull($control, $name);
                $row = $control->closest('[data-slot="setting"]');
                $this->assertNotNull($row, $name);
                $this->assertSame($width, $row->getAttribute('data-width'), $name);
                $this->assertSame($control->id, $row->querySelector('label')->getAttribute('for'));
            }

            $board = $form->querySelector('#gumshoe-project');
            $this->assertContains('gumshoe-public-board', explode(' ', $board->getAttribute('aria-describedby')));
            $callout = $form->querySelector('#gumshoe-public-board[data-public-board-warning]');
            $this->assertNotNull($callout);
            $this->assertFalse($callout->hasAttribute('hidden'));
            $this->assertStringContainsString('days', $form->querySelector('[data-part="with-unit"]')->textContent);
            $this->assertCount(2, $form->querySelectorAll('[data-slot="list-editor"]'));
            $this->assertCount(2, $form->querySelectorAll('[data-repo-search]'));
            $this->assertCount(2, $form->querySelectorAll('[data-repo-filter]'));
            $this->assertCount(2, $form->querySelectorAll('[data-no-results]'));
            $this->assertCount(0, $form->querySelectorAll('[data-slot="settings-section"].panel'));
            foreach (['gumshoe-owner-1' => 2, 'gumshoe-owner-2' => 1] as $id => $count) {
                $owner = $form->querySelector('#'.$id);
                foreach (['data-repo-search', 'data-repo-filter', 'data-no-results'] as $attribute) {
                    $this->assertCount(1, $owner->querySelectorAll('['.$attribute.']'));
                }
                $table = $owner->querySelector('table');
                $this->assertNotNull($table);
                $descriptions = $table->querySelectorAll('[data-part="desc"].form-help');
                $this->assertCount(1, $descriptions);
                $desc = $descriptions->item(0);
                $this->assertStringContainsString('Pin to keep watching', $desc->textContent);
                $controls = $table->querySelectorAll('tr[data-repo] select[name^="repos["]');
                $this->assertCount($count, $controls);
                foreach ($controls as $control) {
                    $this->assertNull($control->closest('[data-slot="setting"]'));
                    $this->assertSame($desc->id, $control->getAttribute('aria-describedby'));
                    $this->assertNotSame('', $control->getAttribute('aria-label'));
                }
            }
            $this->assertSame('vault://17/token', $form->querySelector('#gumshoe-ref-1')->getAttribute('value'));

            foreach (['owner' => 2, 'importPins' => 1] as $action => $count) {
                $this->assertCount($count, $form->querySelectorAll(
                    '[data-kind="action"] button[type="submit"][formaction="'.$this->sourcesUrl($action).'"]'
                ));
            }
            $bar = $form->querySelector('[data-slot="save-bar"]');
            $this->assertSame('All changes saved', trim($bar->querySelector('[data-part="state"]')->textContent));
            $this->assertSame('Discard', trim($bar->querySelector('button[data-action="discard"]')->textContent));
        });
        $this->container['response'] = $response;
        (new SourcesController($this->container))->index();
    }

    public function testKitModulesRequestSettingsOnlyForTheSettingsController(): void
    {
        (new Plugin($this->container))->initialize();
        foreach (['index', 'owner', 'importPins', 'review', 'save'] as $action) {
            $this->assertSame(['settings'], $this->modules('SourcesController', $action, 'Gumshoe'));
        }
        $this->assertSame([], $this->modules('RunController', 'index', 'Gumshoe'));
        $this->assertSame([], $this->modules('DashboardController', 'show', ''));
        $this->assertSame([], $this->modules('SourcesController', 'index', 'Other'));
    }

    private function modules(string $controller, string $action, string $plugin): array
    {
        $this->route($controller, $action, $plugin);
        $router = $this->container['router'];
        $requested = [];
        return $this->container['hook']->merge('kit:modules', $requested, [$router->getController(), $router->getPlugin()]);
    }

    private function route(string $controller, string $action, string $plugin): void
    {
        $this->container['request'] = new Request($this->container, [
            'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/index.php', 'SCRIPT_NAME' => '/index.php',
        ], compact('controller', 'action', 'plugin'), []);
        $this->container['router']->dispatch();
    }

    private function sourcesUrl(string $action): string
    {
        return html_entity_decode($this->container['helper']->url->href('SourcesController', $action, ['plugin' => 'Gumshoe']));
    }

    private function assertSettingsContract(string $html, string $layout, string $contentSelector): void
    {
        $document = \Dom\HTMLDocument::createFromString($html, LIBXML_NOERROR);
        $content = $document->querySelector($contentSelector);
        $this->assertNotNull($content);
        $pages = $content->querySelectorAll('[data-slot="settings-page"]');
        $this->assertCount(1, $pages);
        $page = $pages->item(0);
        $this->assertContains($layout, ['split', 'indexed']);
        $this->assertSame($layout, $page->getAttribute('data-layout'));

        $forms = $content->querySelectorAll('form[data-settings-form]');
        $this->assertCount(1, $forms);
        $form = $forms->item(0);
        $this->assertTrue($page->contains($form));
        $bars = $content->querySelectorAll('[data-slot="save-bar"]');
        $this->assertCount(1, $bars);
        $bar = $bars->item(0);
        $this->assertTrue($form->contains($bar));
        $this->assertTrue($bar->classList->contains('form-actions'));
        $submit = $bar->querySelector('button[type="submit"]');
        $this->assertNotNull($submit);
        $this->assertSame('Save', trim($submit->textContent));

        $settings = $page->querySelectorAll('[data-slot="setting"]');
        $this->assertGreaterThan(0, $settings->length);
        foreach ($settings as $setting) {
            $description = $setting->querySelector('[data-part="desc"].form-help');
            $this->assertNotNull($description);
            $this->assertNotSame('', trim($description->textContent));
            $width = $setting->getAttribute('data-width');
            $widthOptional = in_array($setting->getAttribute('data-kind'), ['toggle', 'action', 'readonly'], true);
            if (!$widthOptional || $setting->hasAttribute('data-width')) {
                $this->assertContains($width, ['xs', 'sm', 'md', 'lg', 'full']);
            }
        }

        foreach ($content->querySelectorAll('label[for]') as $label) {
            $id = $label->getAttribute('for');
            $this->assertNotNull($document->getElementById($id), 'Missing control for label targeting ' . $id);
        }
        $this->assertCount(0, $content->querySelectorAll('[style]'));
    }
}
