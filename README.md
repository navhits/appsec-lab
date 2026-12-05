# VulnLab

A small, **intentionally vulnerable** Flask app for AppSec practice, built for Cloudflare Python Workers with a D1 database. Walkthrough for each flaw: [TESTING.md](TESTING.md).

Vulnerabilities: SQL injection (directory search and login), IDOR, reflected XSS, open redirect, mass assignment.

## Layout

```
src/worker.py        Flask app + `Default = wsgi.entrypoint(app)`; queries D1 only
src/templates/       UI
migrations/          D1 schema and seed users (applied with wrangler)
wrangler.jsonc       Worker config (python_workers flag, D1 binding `DB`)
pyproject.toml       deps: flask; dev: workers-py
```

## Run locally

Needs `uv` 0.13.4 or newer and Node.

```bash
npx wrangler d1 migrations apply vulnlab --local     # create tables + seed users
uv run pywrangler dev                                # http://localhost:8787
```

Local D1 data lives in `.wrangler/state`. Delete that folder and re-apply migrations to reset.

## Deploy

```bash
npx wrangler d1 create vulnlab                        # paste the database_id into wrangler.jsonc
npx wrangler d1 migrations apply vulnlab --remote
uv run pywrangler deploy
```

Set `compatibility_date` in `wrangler.jsonc` to today's date first.

## Semgrep on pull requests

One rule per file in `semgrep-rules/`. The workflow [.github/workflows/semgrep.yml](.github/workflows/semgrep.yml) runs on `pull_request` only and scans with `--baseline-commit <PR base>`, so only findings **introduced by the PR** fail the check. The deliberate flaws already on `main` don't.

On findings it posts one **summary comment** (updated in place on each push) and a **review with inline comments** on the affected lines (script: `.github/scripts/semgrep-comment.js`). Findings on lines outside the diff appear only in the summary. PRs from forks get a read-only token, so they get the failing check but no comments.

| Rule file | Catches |
|---|---|
| `sqli-tainted-query.yml` | Request data reaching `query` / `one` / `prepare` / `execute` |
| `sqli-string-built-query.yml` | SQL built with `+`, f-strings, `%`, `.format()` |
| `xss-jinja-safe-filter.yml` | `\|safe` in templates |
| `xss-markup-or-template-string.yml` | Request data in `Markup`, `render_template_string`, `make_response` |
| `open-redirect.yml` | Request data reaching `redirect()` |
| `idor-request-id-in-lookup.yml` | Request `id` used in a lookup (heuristic, review manually) |
| `mass-assignment-unpack.yml` | `Model(**request.json)`, `.update(request.json)` |
| `mass-assignment-dynamic-columns.yml` | INSERT/UPDATE columns built from request keys |

```bash
uvx semgrep scan --config semgrep-rules/ src
```

## Lock it down

The app gives away admin access (mass assignment, login SQLi) and all user data (SQLi, IDOR). Put **Cloudflare Access** (Zero Trust → Access → Applications) in front of the hostname, allow only your team, and delete the Worker and D1 database when finished. Never store real data in it.
