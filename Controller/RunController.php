<?php

namespace Kanboard\Plugin\Gumshoe\Controller;

use Kanboard\Controller\BaseController;
use Kanboard\Plugin\Gumshoe\Run\RunLog;

final class RunController extends BaseController
{
    public function index(): void
    {
        $log = new RunLog($this->db->getConnection());
        $runs = $log->recent();
        foreach ($runs as &$run) {
            $run['summary'] = [];
            foreach ($log->summary($run) as $key => $count) {
                $run['summary'][] = match ($key) {
                    'listed_owners' => 'Owners listed '.$count,
                    'failed_owners' => 'Owners failed '.$count,
                    default => $count.' '.str_replace('_', ' ', $key),
                };
            }
        }
        unset($run);

        $this->response->html($this->helper->layout->config('Gumshoe:run/index', [
            'title' => 'Gumshoe · Run log',
            'runs' => $runs,
        ]));
    }
}
