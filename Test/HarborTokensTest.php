<?php

namespace Kanboard\Plugin\Gumshoe\Test;

use Kanboard\Core\Http\Request;
use Kanboard\Plugin\Gumshoe\Plugin;
use KanboardTests\units\Base;

require_once 'tests/units/Base.php';
require_once __DIR__.'/ReleasesConnection.php';

final class HarborTokensTest extends Base
{
    use ReleasesConnection;

    // Gumshoe's stylesheet currently uses spacing and layout only.
    private const KIT_TOKENS = [];

    public function testOwnCssHexOnlyAsTokenFallbacks(): void
    {
        $tokens = PLUGINS_DIR.'/Harbor/Assets/css/tokens.css';
        if (is_readable($tokens)) {
            $declarations = file_get_contents($tokens);
            foreach (self::KIT_TOKENS as $token) {
                $this->assertMatchesRegularExpression('/'.preg_quote($token, '/').'\s*:/', $declarations);
            }
        }

        $css = preg_replace('~/\*.*?\*/~s', '', file_get_contents(__DIR__.'/../Assets/css/gumshoe.css'));
        $this->assertDoesNotMatchRegularExpression('/\bvar\(\s*--[\w-]+\s*\)/i', $css);
        $css = preg_replace_callback(
            '~\bvar\(\s*(--[\w-]+)\s*,(?:[^()]++|(?&group))*\)(?(DEFINE)(?<group>\((?:[^()]++|(?&group))*\)))~i',
            static fn (array $match): string => in_array($match[1], self::KIT_TOKENS, true) ? 'var()' : $match[0],
            $css
        );
        $this->assertDoesNotMatchRegularExpression('/#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|oklch)\(/i', $css);
    }

    public function testTemplatesHaveNoStaticStyle(): void
    {
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(__DIR__.'/../Template'));
        foreach ($files as $file) {
            if ($file->getExtension() === 'php') {
                $this->assertDoesNotMatchRegularExpression(
                    '~\bstyle\s*=\s*["\x27](?!--[\w-]+:\s*<\?=)~i',
                    file_get_contents($file->getPathname()),
                    $file->getPathname()
                );
            }
        }
    }

    public function testAssetsLoadOnlyOnOwnRoutes(): void
    {
        $plugin = new Plugin($this->container);
        $plugin->initialize();
        $this->route('DashboardController', 'show', '');
        $plugin->onStartup();
        $assets = $this->container['helper']->hook;
        $this->assertStringNotContainsString('Gumshoe/Assets/css/gumshoe.css', $assets->asset('css', 'template:layout:css'));
        $this->assertStringNotContainsString('Gumshoe/Assets/js/gumshoe.js', $assets->asset('js', 'template:layout:js'));

        $this->route('SourcesController', 'index', 'Gumshoe');
        $plugin->onStartup();
        $this->assertStringContainsString('Gumshoe/Assets/css/gumshoe.css', $assets->asset('css', 'template:layout:css'));
        $this->assertStringContainsString('Gumshoe/Assets/js/gumshoe.js', $assets->asset('js', 'template:layout:js'));
    }

    private function route(string $controller, string $action, string $plugin): void
    {
        $this->container['request'] = new Request($this->container, [
            'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/index.php', 'SCRIPT_NAME' => '/index.php',
        ], compact('controller', 'action', 'plugin'), []);
        $this->container['router']->dispatch();
    }
}
