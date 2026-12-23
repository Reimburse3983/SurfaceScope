# SurfaceScope

[![Tests](https://github.com/Reimburse3983/SurfaceScope/actions/workflows/tests.yml/badge.svg)](https://github.com/Reimburse3983/SurfaceScope/actions/workflows/tests.yml)

Built as a hands-on project to learn AI-powered development and web attack surface discovery.

A local-first, passive external attack surface monitoring starter for authorized domains. SurfaceScope turns public certificate and DNS observations into a persistent asset inventory, email-policy findings, and snapshot comparisons.

**Status:** v0.3.0 starter | Python 3.11+ | Apache-2.0

## Quick start (Windows PowerShell)

Extract the project, open its folder in VS Code, and run:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m surfacescope
```

Open http://127.0.0.1:8000. Add a domain you own or are authorized to monitor, confirm authorization, select its saved scope, and click **Run assessment**. An internet connection is required to collect new data. Existing saved snapshots remain viewable without one.

### Linux / macOS

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m surfacescope
```

### Docker

```bash
docker compose up --build
```

The app is published on localhost port 8000. Its SQLite database persists in a Docker volume. Stop with `docker compose down`.

## Live passive data

Live passive collection is the default and only assessment mode. No extra configuration or API keys are needed. Requests begin only after you start an assessment.

SurfaceScope queries public crt.sh certificate records and Google Public DNS over HTTPS. Neither requires an API key for this starter. Provider availability and usage policies can change. Requests disclose the queried domain to those services. The target's web servers are not directly probed. Live requests are bounded, concurrent and fail partially; CT results have a size and asset cap. Historical records may not describe current infrastructure. Subdomain collection attempts all retained certificate names, capped at 500 names (including any root entry), with six workers and a 120-second scheduling budget; in-flight requests may finish after the budget. Provider errors and budget-exhausted checks are marked incomplete. Certificate transparency cannot enumerate every possible hostname, private DNS name, or wildcard-generated name. No guessed labels, IP probes, or third-party alias expansion are performed. The app does not verify domain ownership; scope confirmation is a local operator attestation, not authentication.

## Implemented

- Local FastAPI API, interactive browser dashboard, OpenAPI docs at `/docs`.
- Persistent SQLite scopes and snapshots, live history (old demo records, if present, are not shown).
- Scoped certificate name normalization and deduplication, including nested subdomains.
- Automatic A, AAAA and CNAME lookups for discovered subdomains with a searchable table, per-query status, coverage count, and DNS change history.
- Root DNS A, AAAA, MX, NS, TXT and DMARC lookups.
- SPF and DMARC policy observations; failed queries never become missing-record findings.
- New / no-longer-observed assets compared with a usable previous snapshot. Partial collections cannot infer removals.
- Source evidence, provider status, JSON export.
- Unit and API tests, Docker Compose, CI workflow.

## Architecture

```mermaid
flowchart TD
    UI[Local dashboard] --> API[FastAPI]
    API --> S[Scope gate]
    S --> P[Live passive collectors]
    P --> N[Normalize and deduplicate]
    N --> SD[Subdomain DNS checks]
    SD --> R
    R --> DB[(SQLite snapshots)]
    DB --> C[Snapshot comparison]
    C --> UI
```

- `surfacescope/core.py`: validation, scope boundary, policy rules
- `surfacescope/collectors.py`: public-data providers
- `surfacescope/store.py`: SQLite and change tracking
- `surfacescope/app.py`: API and local scope gate
- `surfacescope/static/`: dependency-free dashboard
- `tests/`: offline regression tests

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests exercise domain validation, scope authorization, provider parsing with mocked responses, failure handling, mocked live snapshots, automatic subdomain checks, partial DNS results, out-of-scope filtering, deadline handling, DNS change tracking, UI routes, and rejection of legacy assessment modes. CI runs them on pushes and pull requests. Live providers and Docker deployment are not exercised by these tests.

## Development

Clone this repository:

```bash
git clone https://github.com/Reimburse3983/SurfaceScope.git
cd SurfaceScope
```

Follow the quick-start instructions above. Create feature branches and open pull requests for focused improvements. This is an AI-assisted learning project: the roadmap distinguishes planned features from shipped functionality.

## Roadmap (not implemented)

- Add CIDR/asset ownership evidence and confidence scoring.
- Add RDAP and optional indexed-service provider adapters with caching and quotas.
- Add scheduled monitoring and reporting.
- Add a passive-first, separately authorized website posture assessment module.
- Add CVE correlation with version confidence and explicit unverified findings.
- Add authentication, audit logs, and per-organization permissions before any shared deployment.

## Security and limitations

This is a single-user local development tool, not a production multi-tenant service. Do not expose it publicly. No port scanning, exploit validation, credential testing, crawling, or direct website scanning is implemented. Subdomain address resolution is not a website uptime or security check. DNS data and certificate records are observations rather than proof that a service is currently live, owned by the organization, or vulnerable. Email records are limited policy indicators; not a complete mail security audit. A vanished observation is not a confirmed decommissioned asset. No automatic risk score is assigned in this version. Never publish third-party private findings or secrets.

Apache-2.0 license. See SECURITY.md and CONTRIBUTING.md.
