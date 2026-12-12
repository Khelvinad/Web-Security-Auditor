# Web Security Auditor
## Technical Specification v1.0

- **Status:** Proposed implementation baseline; not implemented or security-certified.
- **Target release:** v0.1.0 — local-first, security-first, SaaS-ready.
- **Date:** 2026-12-12
- **Repository:** `web-security-auditor`
- **Time budget:** 24 elapsed hours; approximately 18 working hours.

## 1. Product objective and scope

Build an independent, non-intrusive web security configuration assessment engine with explainable results, bounded networking, a web UI and reproducible test fixtures. Intended for developers auditing their own or explicitly authorized targets. The result describes sampled endpoints, not the security of an entire site.

### Release priorities

- **P0:** secure HTTP/TLS transport; root endpoint HTTP-to-HTTPS assessment; TLS certificate verification and metadata; HTTP headers; bounded CSP and cookie parsing; observational CORS and technology disclosure; rule catalog; scoring and coverage; API; web UI; JSON export; lab, tests, Docker, CI and documentation.
- **P1:** persistent SQLite history, asset management, assessment comparison, PDF reports, DNS security observations, technology fingerprints and mixed content observations.
- **P2:** identity and tenant authorization, domain ownership verification, isolated workers, quotas, scheduled assessments, notifications, PostgreSQL and production egress controls. Billing is optional and deferred.
- **Out of scope:** public arbitrary-target scanning, crawling, port scanning, exploitation, fuzzing, credentialed requests, secret discovery, CVE matching, full cipher enumeration and assertions of OWASP compliance.

## 2. Architecture and stack

Use a modular monolith with dependency injection at boundaries. The engine must be callable without FastAPI or React. Only the transport opens network connections; rules consume immutable observations and return deterministic results.

```mermaid
flowchart TD
    U[Browser / React] --> A[FastAPI / Scan service]
    A --> O[Orchestrator / Request budget]
    O --> G[Target guard / Authorization]
    G --> T[Secure transport / Pinned connection]
    T --> W[Authorized target or fixed lab]
    T --> C[HTTP and TLS observations]
    C --> R[Pure rule registry]
    R --> S[Scoring and evidence report]
    S --> A
    A -. optional persistence .-> D[(Scan repository)]
```

| Layer | Choice | Rationale |
|---|---|---|
| Language | Python 3.12 | Familiar ecosystem, typed models, TLS and testing libraries |
| API | FastAPI + Pydantic | OpenAPI and schema validation |
| HTTP | PycURL / libcurl | Explicit hostname-to-IP mapping while preserving host identity |
| TLS | Python ssl + socket | Verified handshake using an approved numeric peer address |
| DNS | dnspython | Bounded A/AAAA resolution |
| Frontend | React + TypeScript + Vite + Tailwind | Small interactive SPA |
| Testing | pytest, Vitest | Deterministic rule and integration tests |
| Quality | Ruff, ESLint, pip-audit, npm audit | Lint, types and dependency visibility |
| Infrastructure | Docker Compose, GitHub Actions | Reproducible local setup and CI |
| Storage | JSON export P0; SQLite P1 | Avoid persistence complexity before the scanner works |

**Transport decision gate:** validate PycURL/libcurl features and native dependencies in an isolated integration test before implementation proceeds. Do not replace pinning with DNS pre-check plus a normal unpinned client. If transport verification fails, ship lab-only rather than allowing external requests. Pin exact supported dependency versions during setup, commit lockfiles and record the TLS runtime and trust source. No runtime compatibility or security claim has been tested yet.

## 3. Authorized target and security boundary

### 3.1 Scope

Production-style local mode binds to loopback and denies all targets until the operator supplies an explicit exact-host allowlist. Public targets are DNS hostnames only, HTTP on port 80 and HTTPS on port 443. Input accepts a root URL only (empty path or `/`); no query, fragment, userinfo, arbitrary port, raw IP or user-supplied header. Host canonicalization and the transport must agree; reject ambiguous or malformed representations, control characters, non-ASCII input and percent-encoded host syntax in v0.1. No implicit subdomain authorization. Authorization attestation supplements the allowlist; it is not proof of ownership.

A redirect may follow a safe path on an explicitly authorized host if the operator authorizes redirect destinations in that host's scope; by default allow only root, with explicit paths configured by the operator. Reject queries, fragments, unsafe syntax and HTTPS-to-HTTP downgrade. Record blocked redirect as an observation; do not send the next request. Cross-host redirects require independent allowlist authorization. Do not send cookies, credentials, authorization or referer headers. No user-configurable proxy or browser execution.

Lab mode is a separate server-side configuration with fixed target IDs and exact lab endpoints on an isolated network. No arbitrary internal destination is accepted. Restrict lab traffic to the designated fixture addresses and ports. Lab mode must not be enabled in an externally accessible deployment.

### 3.2 Network invariants (release blockers)

1. Every outbound attempt, including TLS and each redirect, must receive a validated target object, not a raw user URL.
2. Canonicalize and authorize before DNS. Resolve A and AAAA using a bounded resolver with no search-domain expansion. Reject incomplete/error responses when address validation cannot be established; absence of one record family is fine if the other is safely resolved.
3. Validate every returned address. Reject mixed permitted/forbidden sets, non-global, multicast and special-purpose ranges according to explicit policy and IANA registries; normalize mapped addresses and reject unsupported transition forms. Do not assume `is_private` alone is enough.
4. Connect only to one approved numeric address. HTTP transport uses libcurl resolve mapping, hostname/SNI and certificate verification; TLS collector dials the approved address with original hostname verification. No implicit re-resolution or uncontrolled retries. Check connected peer as a secondary assertion, not the primary defense.
5. Disable automatic redirects, ambient proxies, cookie jars, netrc, protocol switching and uncontrolled connection reuse; use a fresh isolated handle per hop. Allow HTTP(S) only. Never disable certificate checks for the sake of scanning.
6. Use monotonic scan deadline, per-operation limits, header/body streaming bounds and fail-closed errors. Do not store raw target bodies. Request identity encoding; do not automatically decompress content. Stop reads at configured limits.
7. Treat every target response as hostile: preserve separate header instances, cap parsing, redact cookie values, nonces and possible secrets; render evidence as text, never as active HTML. Do not log raw headers, paths containing sensitive material or exception traces to clients.
8. Use local same-origin UI/API, validate API Host and Origin as appropriate, accept only JSON POST with strict schema, deny cross-origin requests and enforce rate/concurrency limits. Do not trust arbitrary forwarded client identity. Use no-store responses.
9. Network-level egress policy is defense in depth and is mandatory before any hosted live scanner; Docker alone is not an egress boundary. Test network isolation separately.

### 3.3 Resource budget (proposed defaults)

| Control | Limit |
|---|---:|
| Overall scan | 30 s monotonic deadline |
| DNS | 3 s total per resolution |
| TCP connect | 3 s, capped by remaining deadline |
| HTTP request / TLS operation | 5 s, capped by remaining deadline |
| Redirect hops | 5 total |
| HTTP requests | 10 total |
| Separate TLS connections | 4 total |
| Response header bytes | 64 KiB per response, including repeated header blocks |
| Response body bytes | 512 KiB per response |
| API request body | 8 KiB |
| Active scans | 2 global; 1 per target |
| Rate limit | 3 accepted scans/minute globally and per client in local mode |

No unbounded queue. Blocking work runs in a bounded worker; timeouts do not release capacity until the underlying network operation actually terminates. Use remaining budget in every operation. Any omitted check due to a budget/error becomes NOT_TESTED or ERROR, never PASS.

## 4. Data model and scanning workflow

- `TargetScope`: operator-approved host, scheme, ports, path policy, mode, scope ID.
- `ValidatedTarget`: canonical URL, approved numeric IPs, selected IP, original hostname, scope reference.
- `ScanBudget`: deadline, counters, byte limits.
- `HttpObservation`: canonical URL, status, bounded ordered header pairs, redirect outcome, content type, completion status, timestamp; transient sensitive values discarded after parsing.
- `TlsObservation`: endpoint, actual peer, verification outcome, certificate dates/issuer, negotiated protocol/cipher, timestamp; handshake failure reason distinguished from certificate verification failure.
- `RuleDefinition`: stable ID, version, category, weight, applicability, evaluator, remediation, references.
- `CheckResult`: rule ID, endpoint, status, classification, severity, confidence, redacted evidence, expected/observed, impact, remediation and references.
- `Assessment`: UUID, target/scope reference, scan profile/version, start/end UTC, lifecycle status, observations summary, checks, score, coverage, limits and limitations.

Workflow: validate scope -> collect root HTTP and HTTPS observations with shared budget -> record redirect chain -> perform verified TLS inspection against the same pinned destination for the HTTPS endpoint where applicable -> run pure rules -> aggregate score -> serialize safe report. Prioritize HTTPS collection even if HTTP redirect is blocked or absent, provided HTTPS is authorized. For redirects, each observation is scoped to its actual endpoint. Do not silently reuse evidence across distinct hosts or endpoints. v0.1 scores the requested root target: HTTP transport checks use its HTTP chain; other rules use the successfully retrieved HTTPS HTML/API representation, or HTTP representation only when no trusted HTTPS response exists and the limitations are explicit. Redirected final representations are labeled with their actual URL; comparison across different final endpoints is invalid by default. If both schemes fail, return partial/failed with unknown rules.

## 5. Security rule catalog — 22 rules

The following rules are configuration observations, not exploitation tests. PASS means only that the listed condition was observed. WARN implies context is needed. FAIL means a specific control failed. INFO never reduces the score. The listed weights are global points. Severity is a default maximum for the stated evidence, not CVSS.

| ID | Condition and evidence | Result / default severity | Weight |
|---|---|---|---:|
| HTTPS-001 | Root HTTP returns an allowed redirect chain to verified HTTPS; directly serves non-redirect content instead | PASS / FAIL Medium; timeout or blocked scope = unknown | 10 |
| HTTPS-002 | HTTPS is observed offering an HTTP redirect; record status and sanitized Location without following | FAIL Medium; PASS only on evaluated chain without downgrade | 5 |
| TLS-001 | Verified TLS handshake succeeds or explicit certificate verification fails | PASS / FAIL High; other handshake errors = ERROR | 20 |
| TLS-002 | Trusted certificate expires within 30 days; record validity dates | WARN Low / PASS; failed verification = unknown here, avoid double penalty | 0 |
| TLS-003 | Negotiated protocol and cipher, issuer and certificate metadata | INFO; does not enumerate supported versions or ciphers | 0 |
| HDR-001 | HSTS on a trusted HTTPS response; valid positive max-age / missing / explicitly zero or invalid | PASS / WARN Low / FAIL Medium | 12 |
| HDR-002 | X-Content-Type-Options is nosniff on applicable HTML/script/style responses | PASS / WARN Low; duplicate/invalid values WARN | 5 |
| HDR-003 | Explicit valid Referrer-Policy on HTML; absent or unsupported syntax | PASS / WARN Low; browser defaults may apply | 3 |
| HDR-004 | Effective supported CSP frame-ancestors or consistent valid X-Frame-Options limits embedding on HTML | PASS / WARN Medium; ambiguous effective policy unknown | 5 |
| HDR-005 | Permissions-Policy, COOP and CORP observed | INFO; no universal required policy | 0 |
| CSP-001 | Enforcing CSP response header observed on HTML | PASS / WARN Medium; Report-Only does not count; meta policies not assessed | 8 |
| CSP-002 | Effective script policy permits inline scripts without supported nonce/hash constraints; handle script-src-elem and script-src-attr fallbacks | WARN Medium / PASS; unsupported effective semantics unknown | 7 |
| CSP-003 | Effective script policy permits unsafe-eval | WARN Medium / PASS; unsupported effective semantics unknown | 4 |
| CSP-004 | Effective object-src (or fallback) restricts object resources to none | PASS / WARN Low; unknown if policy unsupported | 3 |
| CSP-005 | Explicit base-uri restricts to none or self | PASS / WARN Low; no default-src fallback | 3 |
| COOKIE-001 | Observed, non-deletion cookie lacks Secure | WARN Medium for HTTPS/session-like context, else Low; PASS if all relevant cookies comply | 6 |
| COOKIE-002 | Configured session-name heuristic finds cookie without HttpOnly | WARN Medium / PASS for observed candidates; unknown purpose remains explicit | 5 |
| COOKIE-003 | SameSite=None without Secure, or absent/invalid SameSite on suspected session cookie | FAIL Low for incompatible pair; WARN Low for context-dependent policy; otherwise PASS | 4 |
| COOKIE-004 | __Host- or __Secure- prefix requirements violated (Secure, HTTPS, Path=/ and no Domain where applicable) | FAIL Low / INFO for valid observed prefixes; unsupported variants not claimed | 0 |
| CORS-001 | Record ACAO, ACAC, allowed methods/headers and Vary without sending Origin | INFO; absence or wildcard alone is not vulnerability | 0 |
| CORS-002 | ACAO wildcard with ACAC true on observed response | WARN Low: incompatible with credentialed browser access, not data theft | 0 |
| INFO-001 | Server, X-Powered-By, X-AspNet-Version or bounded generator metadata | INFO; fingerprint is not proof of exact version or CVE | 0 |

### Rule applicability and parser constraints

- Header checks on successfully collected appropriate representations; no assumption that a missing response means a missing header. HSTS from HTTP is not effective. A certificate failure is a confirmed observed trust/identity failure, not an exploitation claim.
- CSP: parse semicolon directives, ASCII whitespace, first occurrence of duplicate directives, fallback chains and supported source tokens. Analyze script element and attribute contexts separately; `unsafe-inline` can be ignored in the presence of applicable nonce/hash expressions. Never claim XSS. If multiple enforcing policies, complex `strict-dynamic`, ambiguous syntax or unsupported constructs prevent reliable effective analysis, return NOT_TESTED for affected checks. CSP-001 measures header presence only, not policy strength. If no enforcing header is observed, CSP-002–005 are NOT_APPLICABLE because no header policy exists to analyze; CSP-001 carries the full 25-point CSP category in that case (profile-defined conditional weighting). Do not double penalize frame-ancestors in CSP category. Do not expose nonce values.
- Cookies: process each Set-Cookie header separately (never comma-split). Ignore clearly identified deletion cookies for security flags; malformed/ambiguous values are unknown. Use a documented conservative configurable session-name heuristic (not proof of auth). Aggregate per rule using worst observed applicable outcome; do not penalize repeatedly for multiple cookies. When no cookies are observed on an unauthenticated response, mark cookie rules NOT_TESTED for coverage; when cookies exist but none are suspected session cookies, COOKIE-002 is NOT_TESTED. A cookie with missing SameSite may have a browser default. Preserve names/flags only after redaction; never return raw values.
- CORS: observations only; no origin reflection probe in MVP. All CORS rules are unweighted because behavior and data sensitivity are not established. A future authorized profile may include bounded origin probes. Header-only CORS checks cannot demonstrate browser exploitability.
- All rules return a result, including skipped rules. If scope or unsupported parsing prevents assessment, expose reasons. For mixed valid/unknown subchecks, prioritize an observed failure, otherwise return unknown rather than overstate PASS.

## 6. Findings and scoring

Statuses: `PASS`, `FAIL`, `WARN`, `INFO`, `NOT_APPLICABLE`, `NOT_TESTED`, `ERROR`.

Classification on findings: `confirmed_vulnerability`, `confirmed_misconfiguration`, `potential_misconfiguration`, `informational`; null for PASS/unknown. No v0.1 rule claims exploitability by default. Severity: `critical`, `high`, `medium`, `low`, `info`; null for no finding. Confidence: `high`, `medium`, `low`; separate from severity. Exact observed configuration can have high confidence while impact remains conditional.

Scoring profile `config-v1`: transport 35, headers 25, CSP 25, cookies 15. CORS, certificate-expiry notice and metadata are intentionally unweighted. These are project-defined weights, not OWASP or CVSS. Conditional CSP weighting is explicitly recorded per assessment. A finding is not synonymous with a score deduction.

For applicable weighted rules, PASS=1, WARN=0.5, FAIL=0. Exclude NOT_APPLICABLE from applicable weight; include ERROR/NOT_TESTED in applicable weight but not evaluated weight. INFO must have zero weight. If an applicable weighted rule cannot reliably return PASS/WARN/FAIL, do not assign INFO. Score = 100 * earned/evaluated weight. Coverage = 100 * evaluated/applicable weight. If no evaluated weight, score is null; if no applicable weight, coverage is null. Display one decimal and record exact numerator/denominator.

Grades: A >=90; B >=80; C >=70; D >=60; F <60, using unrounded score. Suppress letter grade for coverage <80%, or when TLS-001/HTTPS-001 is unknown; show score as partial, prominently show highest severity and limitations. If a high-severity trust failure exists, display a prominent failed-trust indicator independently of grade. A score is not assurance of safety. Comparisons require identical profile version, effective weights, endpoint/scope and comparable coverage; otherwise compare individual evidence rather than claiming a regression in score.

Example: 70 evaluated points, 60 earned, 100 applicable -> score 85.7, coverage 70.0%, grade withheld.

## 7. API contract and SaaS boundaries

Single-instance local HTTP API. FastAPI OpenAPI generated from schemas. Same-origin UI in deployed local mode; dev proxy via Vite. No unauthenticated public service.

| Method | Route | Contract |
|---|---|---|
| GET | `/api/v1/health` | Process health only; no outbound requests |
| GET | `/api/v1/rules` | Versioned metadata, applicability, weights and references |
| POST | `/api/v1/scans` | Bounded synchronous request; returns completed/partial/failed assessment |
| GET | `/docs` | Local OpenAPI viewer |

Example request (illustrative; not a real scan):

```json
{"target_url":"https://demo.example/","authorization_confirmed":true}
```

For lab requests use a separate fixed `lab_target_id` field instead of `target_url`; require exactly one, and reject lab IDs outside lab mode. `authorization_confirmed` is required for external mode. No user-supplied resolver, headers or network limits.

Response shape:

```json
{
  "id": "<uuid>",
  "status": "partial",
  "target": "https://demo.example/",
  "profile": "config-v1",
  "rule_catalog_version": "1.0",
  "started_at": "2026-12-12T00:00:00Z",
  "finished_at": "2026-12-12T00:00:01Z",
  "score": {"value": 85.7, "coverage": 70.0, "grade": null, "earned_weight": 60, "evaluated_weight": 70, "applicable_weight": 100},
  "highest_severity": "medium",
  "checks": [],
  "observations": {},
  "limitations": ["Illustrative schema only; omitted checks are not an actual assessment."]
}
```

HTTP 422 invalid schema/URL, 403 unauthorized/blocked initial destination, 429 rate or capacity limit with Retry-After when meaningful, 500 sanitized unexpected failure. Once an authorized assessment starts, target-side failures and limits are represented in the report with HTTP 200 and partial/failed lifecycle status. Never expose raw stack traces or disallowed internal destination details in client error messages. Error envelope includes stable error code, safe message and correlation ID.

P1 persistence uses `ScanRepository` abstraction behind service layer, not ORM inside rules. P2 model: Workspace -> Membership -> Verified Asset -> Scan -> CheckResult. Server derives tenant ownership from authenticated identity, never a client workspace ID alone. Verify every asset and reauthorize every scan/redirect; domain proof alone does not authorize other hosts or private destinations. Add transactional jobs, idempotency, quotas, retention, audit logs and isolated workers before hosted multi-tenant release. Do not create fake authentication or billing placeholders in MVP UI.

## 8. Frontend and reporting

- Scan workspace: target input, scope explanation, authorization confirmation, loading, errors and fixture selection in lab mode only.
- Assessment report: score + coverage, trust warning, endpoint and timestamp, category summary, severity filter and detailed checks with evidence, impact, remediation and references.
- Methodology: rule catalog, scoring, exclusions and limitations.
- Export versioned JSON from the API result; no raw response data, secrets or active HTML. No fabricated scan results; clearly label static demonstration fixtures.

## 9. Repository layout

```text
web-security-auditor/
  backend/
    app/
      main.py
      config.py
      api/
      core/
      security/
      collectors/
      rules/
      scoring/
      reporting/
    tests/{unit,integration,fixtures}/
    pyproject.toml
    uv.lock
    Dockerfile
  frontend/
    src/{components,features,pages,lib,types}/
    package.json
    package-lock.json
    Dockerfile
  lab/
  docs/{technical-spec.md,architecture.md,threat-model.md,rule-catalog.md,scoring.md,limitations.md,demo.md}
  .github/workflows/ci.yml
  compose.yaml
  .env.example
  .gitignore
  README.md
  SECURITY.md
  LICENSE
```

## 10. Test matrix and release gate

| Suite | Required examples |
|---|---|
| URL / scope | Canonical exact host, disallowed scheme/port/path, credentials, malformed input, cross-host redirect, downgrade |
| DNS / IP | Public permitted; private, loopback, link-local, special and mapped addresses blocked; mixed set denied; resolver timeout |
| Transport integration | Pinned destination observed, no second resolver lookup or proxy, hostname/SNI verification, no unauthorized redirect connection, body/header caps, slow response, deadline |
| TLS | Local test CA, trusted hostname, expired and mismatched certificate, handshake timeout; no bypass of verification |
| Rules | Secure and weak case for each weighted rule; absent vs unobserved response, ambiguous CSP, nonce/hash, duplicate directives, separate cookies and CORS wildcard |
| Scoring | All pass, warning, failure, zero evaluated weight, partial coverage, conditional CSP weight, no cookies, suppressed grades |
| API / UI | Scope denied, bad request, body cap, rate/concurrency cap, origin/host guard, partial scan, evidence redaction and text rendering |
| Release | Clean install, Docker Compose local start, offline CI, dependency audit triage, real fixture-generated example JSON |

Unit tests do not access the network. Integration tests use controlled fixtures and a local CA. CI must not scan arbitrary public websites. Aim for 35–50 meaningful parameterized test cases initially, not a quota that replaces assertions. Require passing security boundary tests before external mode is enabled. No external mode if any boundary test remains unimplemented or failing.

## 11. Roadmap (24 elapsed hours)

| Hours | Milestone / exit gate |
|---|---|
| 0–1 | Confirm spec, initialize Git, dependencies and test harness |
| 1–4 | Target guard + transport spike + boundary tests |
| 4–8 | Collectors, rule registry and core rule tests |
| 8–10.5 | Score, report and FastAPI integration |
| 10.5–14.5 | Rest |
| 14.5–17 | React workspace and report UI |
| 17–19 | Integration, Docker and CI |
| 19–22 | Documentation, real fixture demo and release |
| 22–24 | Buffer/rest |

If behind schedule: omit P1, then remove zero-weight extras and simplify supported CSP rules explicitly; preserve coverage semantics, boundary tests, TLS validation, report and documentation. If safe external transport is not verified, release lab-only with a clear limitation. Do not release a public scanning service in v0.1.

## 12. References

- OWASP SSRF Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP Secure Headers: https://owasp.org/www-project-secure-headers/
- OWASP WSTG: https://wstg.owasp.org/
- MDN CSP: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy
- MDN Set-Cookie: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie
- MDN CORS: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS
- RFC 9325: https://www.rfc-editor.org/rfc/rfc9325.html
- RFC 9110: https://www.rfc-editor.org/rfc/rfc9110.html
- libcurl RESOLVE: https://curl.se/libcurl/c/CURLOPT_RESOLVE.html
- libcurl PROXY: https://curl.se/libcurl/c/CURLOPT_PROXY.html
- libcurl FOLLOWLOCATION: https://curl.se/libcurl/c/CURLOPT_FOLLOWLOCATION.html
- libcurl protocol restrictions: https://curl.se/libcurl/c/CURLOPT_PROTOCOLS_STR.html
- Python 3.12 SSL: https://docs.python.org/3.12/library/ssl.html
- FastAPI concurrency: https://fastapi.tiangolo.com/async/
- IANA address registries: https://www.iana.org/assignments/iana-ipv4-special-registry/ and https://www.iana.org/assignments/iana-ipv6-special-registry/

## 13. Decisions to revisit after transport spike

Exact dependency versions and libcurl feature availability, trust store alignment, actual operation deadline behavior, local fixture networking and egress enforcement, CSP parser supported subset, and severity/score calibration. No implementation, benchmark, GitHub repository or deployment is claimed by this specification.
