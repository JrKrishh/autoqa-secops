# autoqa-secops

An autonomous, multi-agent QA and security-testing platform for web apps and REST APIs.
It discovers a target's surface from an OpenAPI spec or by crawling, runs a battery of
specialised security and functional agents against it, and turns the raw results into a
structured findings report.

~5,500 lines of Python across 87 modules. No external scanner is wrapped — the SQLi, XSS,
CSRF, auth and header probes are implemented directly.

> ### ⚠️ Authorised use only
> This tool sends **real** SQL-injection, XSS and CSRF payloads at whatever target you point
> it at. Only run it against systems **you own or have explicit written permission to test.**
> Unauthorised scanning is illegal in most jurisdictions. You are responsible for how you use it.

## What it does

- **API discovery** — parses an OpenAPI/Swagger spec, catalogues endpoints, and generates
  test cases; an interceptor captures live request/response pairs.
- **Security agents** — dedicated probes for:
  - **SQL injection** — classic, union-based, blind, and time-based payload classes
  - **Cross-site scripting** (reflected/stored)
  - **CSRF** token presence and enforcement
  - **Authentication & authorization** weaknesses
  - **Cookie** flags (HttpOnly / Secure / SameSite)
  - **Security headers** (CSP, HSTS, X-Frame-Options, …)
  - **Dependency** scanning
- **UI agents** — a crawler and journey generator that drive the app through Playwright to
  exercise real user flows.
- **Analysis** — a result analyzer and report generator that de-duplicate raw agent output,
  attach a payload class to every finding, and produce a structured report.
- **Orchestration** — an agent orchestrator with a job queue and a small memory layer so
  runs are coordinated rather than fired blindly.

## Architecture

```
autoqa_secops/
├── agents/
│   ├── api/         # OpenAPI parser, catalog, test generator, interceptor, executor
│   ├── security/    # sqli, xss, csrf, auth, cookies, headers, dependencies, classifier
│   └── ui/          # crawler, journey generator, executor
├── analyzer/        # result analyzer, report generator
├── orchestrator/    # agent orchestration
├── queue/           # job queue
├── memory/          # run/context memory
├── autofix/         # remediation suggestions
├── api/             # service layer / routes
├── models/          # shared data models
└── cli/             # command-line entry point
```

Each security agent takes an injectable async HTTP client (a typed `Protocol`), so agents are
unit-testable against a fake client with no network, and every finding is emitted as a
structured record rather than a printed line.

## Install

```bash
git clone https://github.com/JrKrishh/autoqa-secops.git
cd autoqa-secops
python -m pip install -e ".[dev]"
python -m playwright install    # for the UI agents
```

Requires Python 3.8+.

## Test

```bash
pytest
```

The test suite mirrors the package layout (`tests/agents`, `tests/analyzer`, …) and uses
Hypothesis for property-based cases; security agents are tested against a fake HTTP client,
so the suite runs fully offline.

## Stack

Python · FastAPI · Playwright · Pydantic · httpx · Redis · Docker · pytest · Hypothesis

## Status

Working multi-agent platform with a mirrored test suite. Personal project — not a maintained
product, and not a substitute for a professional security assessment.

## License

MIT — see [LICENSE](LICENSE).
