<?php

namespace Kanboard\Plugin\Gumshoe\Controller;

use Kanboard\Controller\BaseController;
use Kanboard\Plugin\Gumshoe\Model\RepoReport;

final class RepoController extends BaseController
{
    public function show(): void
    {
        $id = filter_var($this->request->getStringParam('repo_id'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $report = $id === false ? null : (new RepoReport($this->db->getConnection()))->get($id);
        if ($report === null) {
            $this->response->html($this->helper->layout->app('app/notfound', ['title' => t('Page not found')]), 404);
            return;
        }

        $this->response->html($this->helper->layout->config('Gumshoe:repo/show', ['title' => 'Gumshoe · Repository'] + $report));
    }
}
