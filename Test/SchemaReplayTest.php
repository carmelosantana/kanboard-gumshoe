<?php

require_once 'tests/units/Base.php';

use KanboardTests\units\Base;
use const Kanboard\Plugin\Gumshoe\Schema\VERSION;

final class SchemaReplayTest extends Base
{
    public function testRerunningEveryVersionOnAMigratedSchemaIsANoOp(): void
    {
        require_once __DIR__.'/../Schema/'.ucfirst(DB_DRIVER).'.php';
        $db = $this->container['db'];
        $pdo = $db->getConnection();
        $migrate = static function () use ($pdo): void {
            for ($version = 1; $version <= VERSION; $version++) {
                ('Kanboard\Plugin\Gumshoe\Schema\version_'.$version)($pdo);
            }
        };
        $migrate();
        $pdo->exec('UPDATE gumshoe_settings SET window_days = 20');

        // A second first request can start at version zero before the first one commits.
        $migrate();

        $this->assertSame(20, (int) $db->table('gumshoe_settings')->findOneColumn('window_days'));
        $this->assertSame(1, $db->table('gumshoe_state')->count());
    }
}
