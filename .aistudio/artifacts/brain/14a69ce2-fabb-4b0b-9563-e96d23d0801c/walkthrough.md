# Security Summary

**Reviewed Files**: 24
**Issues Resolved**: 4

An end-to-end inspection of the source codebase, configuration templates, SQLite persistence layer, client components, and dependency lockfile confirmed **zero personal identifiers (PII), zero hardcoded API keys or credentials, zero raw HTML injection sinks, and zero known dependency vulnerabilities** (`bun audit`: 0 issues across 268 packages). Four hardening gaps that could affect friends cloning and running the app locally were fixed before GitHub release.

### Issues Resolved

| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Cross-Origin Request Forgery | `server.ts` | 1642 | State-changing `/api/*` routes (`POST`, `PATCH`) accepted requests regardless of browser `Origin`, `Referer`, or `Sec-Fetch-Site`, allowing malicious third-party tabs to trigger local scans or write CVE rows when running on `localhost:3000`. | Medium | Fixed | Added `/api` middleware validating `Host` syntax, blocking `Sec-Fetch-Site: cross-site`, and verifying `Origin` / `Referer` hostnames match `Host` or `X-Forwarded-Host`. |
| Unbounded Batch Imports & Field Lengths | `server.ts` | 1771, 1971 | Bulk CVE imports (`POST /api/db/cves`) and memory classification updates (`PATCH /api/memory/classify`) looped over arrays of unlimited size and stored uncapped strings. | Low | Fixed | Enforced max `500` items on `/api/db/cves` and `50` items on `/api/memory/classify`, bounded string lengths, and clamped numeric ranges. |
| Uncapped Outbound Feed Response | `server.ts` | 266 | Outbound intelligence fetches to allowlisted domains buffered unlimited incoming bytes and forwarded redirect targets without a client URI scheme check. | Low | Fixed | Added an `8 MB` streaming byte limit (`MAX_FETCH_BYTES`) that aborts oversized responses and re-validates redirect targets through `sanitizeHttpsUrl`. |
| Unsafe External Link & Ollama URI Schemes | `src/utils/urlSafety.ts`, `src/components/DashboardOverview.tsx`, `src/components/PDoomTab.tsx`, `src/services/ollamaService.ts` | 1, 240, 545, 11 | Feed article links and user-configured `ollamaEndpoint` values were rendered or fetched without re-checking that the URL used `http:` or `https:`. | Medium | Fixed | Added `safeExternalHref` before rendering `<a href>` tags in `DashboardOverview` and `PDoomTab`, and `sanitizeOllamaEndpoint` before issuing Ollama requests or saving settings. |

### Safeguards Verified

| Area | File | How It's Protected |
|---|---|---|
| Personal Info & Secrets | `.gitignore`, `.env.example`, `LICENSE` | Source files contain zero emails, usernames, tokens, or secrets; `.gitignore` ignores `data/`, `.env*`, and logs; `README.md` instructs uploaders never to commit `data/sentinel.db`. |
| Database Queries & Path Safety | `server.ts` | All SQLite reads and writes use parameterized prepared statements (`db.prepare` + `stmt.bind`); database export paths confirm containment within `data/`. |
| Outbound Request Allowlist | `server.ts` | `fetchAllowlistedUrl` restricts all outbound intelligence requests to `ALLOWED_HOSTS` (CISA, NVD, arXiv, HN Algolia, Yahoo Finance, Nasdaq, Stooq) over `http:`/`https:` only. |
| Safe Rendering & Process Execution | `src/`, `server.ts` | React escapes all rendered text with zero raw HTML or dynamic script evaluation sinks; local system checks use read-only Node filesystem/`os`/`net` probes rather than shell execution. |
| Loopback Local Launch | `package.json`, `README.md` | Added `npm run start:local` (`HOST=127.0.0.1 tsx server.ts`) so local users never expose host scan telemetry or SQLite records to LAN/Wi-Fi peers. |

---

## PoC Verification

### Cross-Origin Request Forgery on Local Mutating Routes

#### Summary
| Field | Value |
|---|---|
| Issue Type | Cross-Origin Request Forgery on `/api/*` |
| Impact | Medium |
| Affected File | `server.ts:1642` |
| Test Scenario | `POST /api/scan/run` with `Origin: https://evil.example` and `POST /api/pdoom/recalculate` with `Sec-Fetch-Site: cross-site` |

#### How It Was Fixed
Added same-origin and host-integrity middleware on `/api` in `server.ts` that parses the `Host` header, blocks `Sec-Fetch-Site: cross-site` on mutating HTTP methods, and compares any supplied `Origin` or `Referer` hostname against `Host` and `X-Forwarded-Host`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Untrusted cross-site request arrives at `app.use('/api', ...)` (`server.ts:1642`). | Enters middleware guard |
| 2 | Guard checks `Sec-Fetch-Site` (`server.ts:1653`) and `Origin` hostname (`server.ts:1669`). | Mismatch detected (`evil.example` vs `127.0.0.1`) |
| 3 | Responds immediately with HTTP `403` JSON error; verified with same-origin request (`Origin: http://127.0.0.1:3000`) returning HTTP `200`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Cross-origin browser tabs are blocked with HTTP `403` before reaching local scan, feed sync, or database handlers while same-origin requests continue normally.

---

### Unbounded CVE & Signal Classification Batches

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unbounded Batch Payload & Unclamped Input |
| Impact | Low |
| Affected File | `server.ts:1771`, `server.ts:1971` |
| Test Scenario | `POST /api/db/cves` with 505 items and `PATCH /api/memory/classify` with 55 items |

#### How It Was Fixed
Added explicit item-count caps (`500` for CVEs, `50` for memory classifications), truncated text fields, and clamped CVSS and factor scores before running parameterized SQLite statements.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Same-origin request containing 505 CVE objects hits `POST /api/db/cves` (`server.ts:1770`). | Array length checked (`505 > 500`) |
| 2 | Handler returns HTTP `400` (`CVE batch exceeds maximum limit of 500 items per request`) before entering the SQLite loop. | Oversized batch rejected |
| 3 | Identical boundary check at `PATCH /api/memory/classify` (`server.ts:1971`) rejects 55 entries with HTTP `400`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Oversized import or classification arrays are rejected upfront with HTTP `400` prior to database writes.

---

### Uncapped Outbound Feed Response

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unbounded Upstream HTTP Buffering |
| Impact | Low |
| Affected File | `server.ts:266` |
| Test Scenario | Simulated oversized upstream response (> 8 MB) or invalid redirect location from an allowlisted feed |

#### How It Was Fixed
Tracked accumulated chunk bytes in `fetchAllowlistedUrl` against `MAX_FETCH_BYTES` (`8 * 1024 * 1024`) and validated redirect targets with `sanitizeHttpsUrl` prior to recursive following.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Upstream response triggers `res.on('data', ...)` (`server.ts:266`). | Byte counter increments |
| 2 | When `totalBytes > MAX_FETCH_BYTES`, `res.destroy()` and `req.destroy(...)` abort the stream immediately. | Memory growth halted |
| 3 | HTTP redirects check `sanitizeHttpsUrl(...)` (`server.ts:250`) before re-entering `ALLOWED_HOSTS` verification. | **Handled Safely** |

#### Conclusion
**Fix Verified** - External responses cannot exhaust server memory or follow non-HTTP/HTTPS redirect schemes.

---

### Unsafe External Link & Ollama Endpoint Schemes

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unvalidated URL Scheme Rendering / Fetching |
| Impact | Medium |
| Affected File | `src/utils/urlSafety.ts:1`, `src/components/DashboardOverview.tsx:240`, `src/components/PDoomTab.tsx:545` |
| Test Scenario | Cached item or tampered local setting containing `javascript:alert(1)` or `file:///etc/passwd` |

#### How It Was Fixed
Added `safeExternalHref` (omitting anchor links unless `protocol === 'http:'` or `'https:'`) across external feed and signal memory tables, and `sanitizeOllamaEndpoint` (defaulting to `http://localhost:11434` on non-HTTP/HTTPS inputs) in `App.tsx` and `ollamaService.ts`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | URL string `javascript:alert(1)` is passed to `safeExternalHref` (`src/utils/urlSafety.ts:1`). | `parsed.protocol` is `'javascript:'` |
| 2 | Helper returns `null`, omitting the `<a href>` anchor element (`DashboardOverview.tsx:251`, `PDoomTab.tsx:555`). | Clickable script URI never rendered |
| 3 | Passing `file:///etc/passwd` to `ollamaService.ts` returns safe fallback `http://localhost:11434` via `sanitizeOllamaEndpoint`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Non-HTTP/HTTPS URIs cannot be rendered as clickable links or queried as Ollama endpoints.
