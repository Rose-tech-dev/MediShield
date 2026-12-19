# Supported threat model

This is a single-owner workbench on a trusted local computer, intended for
development and manual analysis of authorized inputs. It has not undergone an
independent security assessment.

## Controls

- Loopback-only binding, local Host allowlist, and exact browser origin checks.
- Public top-level HTML navigation is allowed so the app opens from external
  hyperlinks. Cross-site API access and state-changing requests remain blocked.
- Owner password setup once, then password login. Passwords use a random salt
  and scrypt: N=32768, r=8, p=1, 64-byte output.
- Random 256-bit session tokens stored hashed in bounded process memory.
  Cookies are HttpOnly, SameSite=Strict, host-only, and expire after eight hours.
  Server restarts revoke sessions.
- Five unsuccessful authentication attempts per 15 minutes per IP; 60 scan
  requests per minute per IP by default.
- Strict schemas: strings only, no unknown fields, 12,000-character text limit,
  2,048-character URL limit, 512 KB SBOM limit, and 2 MB request body limit.
- No shell execution. Inputs use stdin rather than visible process arguments.
  Defaults: eight-second scanner timeout, 1 MiB combined output limit, four
  concurrent scanner processes.
- Restrictive Content Security Policy, Helmet headers, no permissive CORS, and
  no-store API responses.
- Detected data values are redacted from report previews. Server logs contain
  no scan inputs, scanner stderr, or passwords.
- URLs are parsed offline. No destination is fetched or expanded.

## Configuration

Set environment variables in the process that starts npm start:

| Variable | Default | Purpose |
|---|---|---|
| PORT | 3847 | Local port |
| HOST | 127.0.0.1 | Loopback only |
| PYTHON | py on Windows; python3 elsewhere | Python executable |
| MEDISHIELD_DATA_DIR | .medishield/ in the project | Password hash storage |
| MEDISHIELD_API_KEY | unset | Optional bearer key for local API clients; at least 32 characters |
| MEDISHIELD_RATE_LIMIT | 60 | Scans per minute; maximum 600 |
| MEDISHIELD_SCAN_TIMEOUT_MS | 8000 | Timeout; 100–30000 ms |
| MEDISHIELD_SCAN_CONCURRENCY | 4 | Concurrent scanners; maximum 8 |

Keep API keys out of source control and command histories. No secrets ship with
the project. The local authentication directory is ignored by Git.

## Limits

Cookies use supported local HTTP, so the Secure flag is unset. Do not expose this
configuration through a public reverse proxy. Remote or multiuser deployment
needs TLS, managed identity, role-based authorization, shared sessions and rate
limits, operational monitoring, and independent review.

Local malware and computer administrators are outside this threat model.
Windows file modes inherit filesystem permissions; Node mode arguments do not
configure Windows ACLs.

Rules can miss names, identifiers, new attack forms, and context-dependent
threats. Public means no configured pattern matched; it does not authorize
publication. Redaction is not comprehensive anonymization or encryption. The
old demonstration encryption helpers have been removed.

To reset a forgotten password, stop the service and deliberately move auth.json
out of MEDISHIELD_DATA_DIR, restart, and create a new password. This is an
administrative reset on the local computer.
