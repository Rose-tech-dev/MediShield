# MediShield Toolkit

A local security analysis workbench with Python engines, a Node.js API, a web
interface, and a CLI. Analyze injection-like syntax, phishing indicators,
labeled sensitive-data patterns, and software risk in CycloneDX or SPDX
inventories. This is a portfolio prototype with explicit limits, reproducible
tests, and no hospital protection or compliance claims.

## Run locally

Requirements: Node.js 22 or newer and Python 3.9 or newer. Python uses only the
standard library.

    cd backend
    npm ci
    npm start

Open http://localhost:3847. Create your owner password on first use (at least 12
characters). Subsequent visits use the same password. Authentication data lives
in the Git-ignored .medishield directory. Restarting signs out active sessions.

On Windows the backend selects the py launcher automatically. Set PYTHON for
another Python executable. The service binds only to loopback.

## CLI

Run from the project root; replace py with python3 on macOS/Linux:

    py medishield_cli.py inject --input "admin' OR 1=1--" --json
    py medishield_cli.py phish --url "http://hospital-login.tk/verify" --json
    py medishield_cli.py data --input "Patient MRN: PAT-12345 DOB: 12/05/1990" --json
    py medishield_cli.py sbom --file device.cdx.json --criticality life_sustaining --json

The backend sends bounded JSON over stdin, so inputs never appear in its Python
process arguments. URL analysis is offline and does not visit destinations.
SBOM review accepts CycloneDX or SPDX JSON up to 512 KB. It prioritizes
vulnerabilities embedded in CycloneDX files; it does not query an external CVE
feed. SPDX provides inventory coverage only. A report with no findings does not
prove that software is secure. Use an authorized SBOM and scanner output.

## Verify

From backend:

    npm run check

This runs Python engine/CLI tests, real API and safeguard tests, and the labeled
evaluation. Playwright is included for repeatable browser regression checks.

    npm run test:ui
    npm run verify

The browser suite uses installed Chrome on Windows. On other systems, install
its test browser once with npx playwright install chromium. The suite uses an
isolated temporary owner account and local port 3848; your owner password and
local data directory are untouched. The verify command runs all local checks.

[Evaluation and limitations](docs/EVALUATION.md)
[Security and configuration](docs/SECURITY.md)
[Architecture and decisions](docs/ARCHITECTURE.md)

CI is configured for Windows/Linux, Node 22/24, and Python 3.12, with a separate
Chromium browser job. Publishing a GitHub repository and executing hosted CI
are separate steps.

## API

GET /api/health is public. Scans require an owner session or a configured
MEDISHIELD_API_KEY bearer key.

| Method | Endpoint | JSON request |
|---|---|---|
| GET | /api/auth/status | No body |
| POST | /api/auth/setup | password; first local owner only |
| POST | /api/auth/login | password |
| POST | /api/auth/logout | empty object |
| GET | /api/evaluation | No body |
| POST | /api/scan/injection | input, optional context |
| POST | /api/scan/phishing | input, URL, or both |
| POST | /api/scan/data | input |
| POST | /api/scan/sbom | sbom, optional device_criticality |
| POST | /api/scan/full | input, URL, or both |

Text: 12,000 characters. URLs: 2,048. SBOM: 512 KB. Unknown fields and
incorrect types are rejected. Defaults: 60 scans/minute, four concurrent
processes, eight seconds per process. Full Scan applies that timeout to each
invocation.

Scores are heuristic, not probabilities. Findings do not prove exploitability.
No matches do not establish safety. Data previews redact detected values; this
is not comprehensive anonymization or encryption.
