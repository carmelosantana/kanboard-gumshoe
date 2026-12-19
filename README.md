# Gumshoe

Gumshoe watches the lockfiles in your GitHub repos and tells you, on a Kanboard board, when one of them pins a
package with a known vulnerability or malware.

Each day it reads `composer.lock`, `package-lock.json`, `pnpm-lock.yaml` and `.github/workflows/*.yml` from every
watched repo's default branch through the GitHub API (no clones, no installs), records what changed, and checks every
public package against OSV (CVEs and `MAL-*` malware), GitHub's malware advisories and CISA's Known Exploited
Vulnerabilities list. An hourly recheck catches newly published malware for packages it already knows.

## Requirements

- Kanboard 1.2.47 or later, PHP 8.4 or later.
- Vault 1.1.0 or later with **Server sharing** on. Gumshoe keeps
  GitHub tokens only in Vault and stores `vault://` references; it does not scan without it.
- Foreman is recommended to run the scans on a schedule.

## Setup

1. For each GitHub owner (your account and each org), create a **fine-grained personal access token**, read-only:
   Metadata and Contents, on all of that owner's repos. An org may need to approve it.
2. In Vault, save the token in an entry field named `token`, share the entry with **Server**, and grant consumer
   `Gumshoe`.
3. Create a **private** project for findings (for example "CVE Hunter"). Gumshoe will not write to a public one.
4. Open **Settings → Gumshoe → Sources** as an admin: choose the findings board, enable owners, pick each owner's Vault
   entry, and set which repos are watched (recently pushed repos are watched by default; pin or exclude any repo).
   Add your private package prefixes to **Deny prefixes** so they are never sent to OSV.
5. Add one crontab line on the Kanboard host:

   ```
   * * * * * cd /path/to/kanboard && ./cli foreman:run     # with Foreman
   * * * * * cd /path/to/kanboard && ./cli gumshoe:scan    # without Foreman
   ```

   Without a crontab, Kanboard page visits start due scans after the response is sent, in short slices.

Rotate each token before it expires; Sources marks it `expiring` 14 days ahead.

## Findings on the board

- One task per advisory and package, titled `[Gumshoe] {package} — {advisory id} ({n} repos)`, with one subtask per
  affected repo (`{owner}/{repo}`). CVE, GHSA, OSV and MAL ids for the same problem are merged into one task.
- Priority: Urgent for malware or KEV, High for CVSS 7 or more, Normal for medium or unknown, Low for low.
- A repo's subtask is ticked when a complete scan shows the package is gone or upgraded, and the task closes when
  every repo is fixed. A repo Gumshoe could not fully scan stays affected.
- Subtask status is derived from the scan on every sync, so ticking a subtask for a repo that is still affected is
  undone. To dismiss a finding, close the task. It reopens only if things get worse: higher priority, newly malware
  or KEV, or a new repo affected.
- Run history is on **Settings → Gumshoe → Run log**; each repo has a page with its dependencies, changes and
  findings.

## MCP tools

With McpServer 0.7.0 or later, agents that use an app admin's token can call three tools on the admin endpoint
(`/mcp/admin`). Gumshoe works the same without McpServer.

| Tool | Actions | What it does |
| --- | --- | --- |
| `gumshoe_report` | `overview`, `findings`, `finding`, `repos`, `repo`, `runs` | Reads scan health, findings, repos and run history. Read-only tokens may use it. |
| `gumshoe_scan` | `start` | Runs one slice of an `inventory` or `recheck` scan and returns the run to follow. |
| `gumshoe_watch` | `set_mode` | Sets known repos to `pin` or `auto` and returns the previous modes. |

- To dismiss a finding, close its task. The next scan records it.
- Agents cannot exclude a repo or bring an excluded one back, because that would silence its alerts. Do it on
  **Settings → Gumshoe → Sources**. Tokens, owners, the findings board, deny prefixes and the scan switches are
  also set only there.
- Package names, versions, lockfile paths and advisory text were written by strangers. The tools return them as short
  plain text with GitHub tokens and URL credentials removed, but an agent must still treat them as untrusted.
- The tools show private repo and package names to the agent's model, as the pages show them to an admin.

## Not in v1

AI summaries, repos with manifests but no lockfile, `.github/workflows/actions.lock`, and Docker images. These show
as coverage gaps where Gumshoe can see them.

## Security

See [docs/security.md](docs/security.md) for the threat model, the token path and exactly what is sent to which host.

## Development

Run the tests from the plugin checkout with `../testing/run-plugin-tests.sh Gumshoe`. `Test/VaultIntegrationTest.php`
runs against Vault's real consumer API; set `GUMSHOE_REQUIRE_VAULT=1` to make it fail instead of skip when that API
is missing.

`Test/e2e/mcp.mjs` calls every MCP tool over HTTP on throwaway Kanboards with recorded answers, so it needs no GitHub
token. Its first lines say how to run it.

Gumshoe is licensed under the [MIT License](LICENSE).
