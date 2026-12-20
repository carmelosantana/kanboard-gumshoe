# Changelog

## 1.2.1 — 2026-12-20

- Skip optional Vault integration tests when the installed Vault runtime is unavailable on older PHP versions.
- No change to plugin behavior.

## 1.2.0 — 2026-12-19

- MCP tools for app admins through McpServer 0.7.0: read findings, repos and scan runs, start a scan, and pin repos.
- Foreman's "Run now" button works for Gumshoe jobs. It was recorded as a failure before, as were runs started by a Foreman host.
- Replaying installation now preserves watch settings and the writer lease.

## 1.1.3 — 2026-12-15

- Updated Symfony YAML from 7.4.25 to 7.4.26.

## 1.1.2 — 2026-12-11

- Removed a PHP 8.5 warning on the Sources page.
- "Show owners needing a token" opens and closes its list.
- Tiles no longer stretch to the tallest one.

## 1.1.1 — 2026-12-07

- Updated Symfony YAML from 7.4.23 to 7.4.25.
- Updated test doubles for Kanboard 1.2.58 and added PHP 8.4, 8.5, and 8.6 CI coverage.

## 1.1.0 — 2026-11-30

- Use Harbor 2.3.0’s indexed settings layout for Sources, with field descriptions and a single Save bar that opens the existing review.
- Route template text through Kanboard’s translation helper.

## 1.0.0 — 2026-11-24

First release.

- Watches GitHub repos across a user account and orgs: recently pushed repos by default, with per-repo pin and
  exclude, and forks, archived repos and owners switchable.
- Reads `composer.lock`, `package-lock.json` (v1–3), `pnpm-lock.yaml` (v6+ and workspaces) and GitHub Actions
  `uses:` refs through the GitHub API, under size, count and YAML limits, and records what changed on every scan.
- Matches dependencies against OSV (including `MAL-*` malware), GitHub's malware advisories and CISA KEV, with an
  hourly OSV recheck for known packages.
- Sends only packages with public-registry evidence to OSV; private, denied and unqueryable packages show as coverage
  gaps. Admin deny prefixes.
- One task per advisory group and package on a private board, one subtask per affected repo; repos are marked fixed
  only after a complete scan. Closing a task dismisses it; it reopens only on escalation. Crash-safe task creation
  and alias merges keep the active task.
- GitHub tokens are read from Vault's consumer API (consumer `Gumshoe`, field `token`) and never stored.
- One fenced writer lease with resumable phases; runs via Foreman (`gumshoe.inventory`, `gumshoe.osv-recheck`), the
  `gumshoe:scan` command or a page-visit fallback.
- Settings → Gumshoe: Sources, Run log and per-repo pages.
- Schemas for SQLite, MySQL/MariaDB and PostgreSQL.
