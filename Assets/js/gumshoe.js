KB.component('gumshoe-sources', function (form) {
    this.render = function () {
        var project = form.querySelector('#gumshoe-project');
        var warning = form.querySelector('[data-public-board-warning]');
        var initial = new Map(new FormData(form));

        function updateBoardWarning() {
            warning.hidden = project.selectedOptions[0]?.dataset.public !== '1';
        }

        project.addEventListener('change', updateBoardWarning);
        form.addEventListener('reset', function () {
            setTimeout(updateBoardWarning, 0);
        });

        form.querySelectorAll('[data-owner-repos]').forEach(function (owner) {
            var search = owner.querySelector('[data-repo-search]');
            if (!search) return;

            var filter = owner.querySelector('[data-repo-filter]');
            var noResults = owner.querySelector('[data-no-results]');
            var rows = Array.from(owner.querySelectorAll('[data-repo]'), function (row) {
                return {element: row, data: JSON.parse(row.dataset.repo)};
            });

            function applyFilter() {
                var query = search.value.trim().toLowerCase();
                var mode = filter.value;
                var anyMatch = false;
                rows.forEach(function (row) {
                    var repo = row.data;
                    var matchesMode = mode === 'all' || (mode === 'watching' && repo.watched)
                        || (mode === 'not-watching' && !repo.watched) || repo.mode === mode;
                    var visible = matchesMode && repo.name.toLowerCase().includes(query);
                    row.element.hidden = !visible;
                    anyMatch = anyMatch || visible;
                });
                noResults.hidden = anyMatch;
            }

            search.addEventListener('input', applyFilter);
            filter.addEventListener('change', applyFilter);
            form.addEventListener('reset', function () {
                setTimeout(applyFilter, 0);
            });
        });

        var page = form.closest('[data-slot="settings-page"]');
        page.querySelectorAll('[data-token-owner-link]').forEach(function (link) {
            link.addEventListener('click', function (event) {
                var sectionLink = page.querySelector('[data-slot="settings-index"] a[href="' + link.hash + '"]');
                if (sectionLink) {
                    event.preventDefault();
                    sectionLink.click();
                }
            });
        });

        form.addEventListener('formdata', function (event) {
            initial.forEach(function (value, name) {
                var submitted = event.formData.getAll(name);
                if (/^(settings|owners|repos)\[/.test(name) && submitted[submitted.length - 1] === value) {
                    event.formData.delete(name);
                }
            });
        });
    };
});
