# Architecture and decisions

MediShield is a local, single-owner security analysis workbench. It accepts text
and URL strings for manual review and CycloneDX/SPDX JSON software inventories.
It does not intercept traffic or enforce policy in hospital applications.

## Request path

Browser → loopback Express → origin/authentication checks → strict schema →
rate limit → bounded Python process → JSON result → escaped UI.

The same Python engines are available through the CLI, API, tests, and evaluator.

## Decisions

1. **Explainable rules with an explicit scope.** Syntax combinations replace
   punctuation-only injection rules. Patient identifiers require labels and
   validated values. Phishing uses combinations of signals instead of hospital
   vocabulary alone. Scores are ordinal heuristics, never probabilities.
2. **One local owner.** Loopback binding, local Host validation, exact browser
   origin checks, a salted scrypt password, and random expiring owner sessions
   define the supported deployment. There are no hardcoded credentials.
3. **One scanner interface.** A validated JSON request travels over stdin to the
   CLI. Runtime, output, and concurrency are capped. A persistent worker pool
   could reduce startup overhead if measured demand justified its complexity.
4. **SBOM scope is explicit.** CycloneDX vulnerabilities already present in an
   imported BOM can be prioritized with a user-selected device context. SPDX
   contributes inventory coverage only. No live advisory feed is queried, and
   scores are triage heuristics, not clinical risk assessments.

## Ownership

| Location | Responsibility |
|---|---|
| backend/app.js | Schemas, security headers, routes, errors |
| backend/lib/auth.js | Owner password and sessions |
| backend/lib/python-runner.js | Process lifecycle and limits |
| engines/ | Detection and reports |
| backend/public/ | Navigation, forms, accessible results |
| evaluation/ | Synthetic corpus and reproducible metrics |
| tests/ | Engine, CLI, API, process-limit, and browser checks |

Scans do not persist inputs. The explicit CLI audit command writes only what its
caller supplies; use synthetic identifiers for demonstrations.
