---
name: sast-code-review
description: Security code review that works like a SAST tool, for any language. Maps entry points, traces untrusted data to dangerous sinks, runs and writes Semgrep/Opengrep rules, and reports evidence-backed findings with fixes. Includes per-language guides for Go, JavaScript/TypeScript, Python, Java/Kotlin, C#, PHP, Ruby, C/C++, Rust, Dart/Flutter and Android/iOS. Use when asked to security-review, audit or SAST-scan code, a diff, a PR or a repository.
---

# SAST-style security code review (any language)

Use this skill when asked to security-review, audit, or "SAST" a file, a diff/PR, or a whole repo. The goal is what a good static analyzer plus a human reviewer would produce: a list of real, evidence-backed vulnerabilities with locations, exploit scenarios and fixes, and no noise.

Scope: finding vulnerabilities in first-party code. Setting up scanners in CI and triaging an existing tool's alert backlog are out of scope, though you may run a scanner locally as a source of leads (Phase 4) and write rules to sweep for variants (Phase 8).


## Reference files (read only what you need)

This skill comes with detailed, step-by-step guides in `references/`. Don't load them all: open a file when the review reaches the point where you need it.

1. **Pick the language folder** for the code under review:

   | Language | Folder |
   |---|---|
   | Go | `references/go/` |
   | JavaScript / TypeScript (Node, React, Next.js…) | `references/javascript-typescript/` |
   | Python | `references/python/` |
   | Java / Kotlin (server side) | `references/java-kotlin/` |
   | C# / .NET | `references/csharp-dotnet/` |
   | PHP | `references/php/` |
   | Ruby | `references/ruby/` |
   | C / C++ | `references/c-cpp/` |
   | Rust | `references/rust/` |
   | Dart / Flutter | `references/dart-flutter/` |
   | Android / iOS native layers (manifests, intents, WebViews, Keychain/Keystore) | `references/mobile-android-ios/` |
   | Anything else | `references/language-agnostic/` (starts by building a sink inventory for the language) |

2. **Open the class file** for each kind of candidate you're checking: `<folder>/<class>.md`. Common class files: `sql-nosql-injection`, `command-injection`, `code-template-injection`, `xss`, `path-traversal`, `ssrf`, `unsafe-deserialization`, `xxe`, `open-redirect`, `unrestricted-upload`, `insecure-crypto-randomness`, `tls-verification-disabled`, `hardcoded-credentials`, `sensitive-data-in-logs`, `redos-resource-exhaustion`, `prototype-pollution`. Some languages have extra or renamed classes (C/C++ memory safety, Rust `unsafe-memory`, Python `class-pollution`, Dart `webview-js-injection` and `deep-link-navigation`, the mobile platform classes). `references/INDEX.md` lists every file, and the classes left out per language with the reason.
3. **If the file doesn't exist** for that language, use `references/language-agnostic/<class>.md`.
4. **For tool runs and rule writing**, read `references/semgrep-opengrep.md`.

Each class file follows the same phases: scope, find candidate sinks (ready-to-run `rg` searches and a Semgrep command), trace sources to sinks, rule out false positives, check common misses, confirm and rate, variant analysis (with a rule skeleton), and fix and verify (with a regression test).

## Core rules (apply throughout)

1. **Evidence or it didn't happen.** Every finding cites `file:line`, the source, each hop, and the sink, with quoted code. If you cannot show the full path, label it a *candidate* or *needs more info*, never a confirmed vulnerability.
2. **Don't trust names.** `sanitize()`, `safeQuery`, `isValid`, `escape_*` prove nothing. Open the implementation. LLMs are measurably biased by security-sounding identifiers; renaming variables alone can flip verdicts.
3. **Navigate, don't guess.** Before ruling on any candidate, open the callers, the helper functions, the middleware, the framework config and the sanitizer. Cross-file investigation is what separates accurate review from guessing.
4. **Read library semantics, don't assume them.** If unsure whether an API parameterizes, escapes, follows redirects or verifies TLS, check its docs or source.
5. **Sanitizer must fit the sink context.** HTML-escaping doesn't protect SQL; URL-encoding doesn't protect a shell; a validator whose return value is ignored protects nothing. Allow-lists beat deny-lists.
6. **State confidence** (High / Medium / Low) for each finding and what would change it.
7. **No noise.** Don't pad the report with style issues, theoretical issues with no reachable path, or generic "consider adding validation" advice. Put hardening suggestions in a separate, clearly labelled section.
8. **Remember SAST's blind spots.** Pattern and taint analysis are good at injection-class bugs and unsafe APIs, and weak at authorization, business logic and configuration. Those are exactly where your reasoning adds the most value, so give them explicit attention (Phase 6).
9. **Dismissing is harder than confirming.** Published data on LLM triage (Semgrep Assistant) shows ~96% agreement with researchers on true positives but only ~41% on false positives. Dismiss only with a concrete, cited reason; when unsure, mark *provisionally ignored, needs human review* instead of dropping it.
10. **Tool silence is not evidence.** A clean scan says nothing about cross-function or cross-file flows (the free Semgrep engine is per-function), unparsed files, or frameworks the rules don't model.

## Workflow

Scale the depth to the request. A single file or diff may need Phases 3, 5, 6, 7 and 9 only; a whole repo needs all phases. For large repos, prioritise the attack surface (entry points handling external input, auth code, payment/money flows, file handling) over exhaustive reading, and say what you did not cover.

### Phase 1 — Scope and context

- Identify languages, frameworks, runtime (web, API, mobile, CLI, library, worker), deployment model and data sensitivity.
- Read the README, dependency manifests, route definitions, config files, Dockerfiles and IaC to learn how the app is exposed.
- For a diff/PR review, read the changed code *and* enough surrounding code to know where its inputs come from and where its outputs go.

### Phase 2 — Lightweight threat model

- List actors (anonymous user, authenticated user, other tenant, admin, internal service), assets (credentials, PII, money, secrets, admin capability) and trust boundaries.
- Decide what counts as **attacker-controlled** in this app: HTTP params, body, headers, cookies, path segments, uploaded files and their names, webhook payloads, message-queue data, deep links and intents, environment or config only if an attacker can influence it, and data read back from storage that users wrote (second-order).
- Run STRIDE mentally across each boundary (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege).

### Phase 3 — Attack-surface map

Enumerate every entry point and record, for each, its authentication requirement and authorization check:

- HTTP routes and handlers, GraphQL resolvers, gRPC/RPC methods, WebSocket handlers
- Message consumers, scheduled jobs, webhooks, callbacks
- File and archive parsers, import/upload features
- CLI args, environment-driven behaviour
- Mobile: deep links, intents, WebView bridges, local storage, IPC
- Admin and debug endpoints

Keep this map; it drives Phases 5 and 6 and goes into the report.

### Phase 4 — Deterministic leads (optional, when a shell is available)

If you can run tools, use them to generate candidates, never verdicts. Follow `references/semgrep-opengrep.md` for the details.

1. **Check language maturity first.** Semgrep is GA for Go, JS/TS, Python, Java, Kotlin, C#, PHP, Ruby, C/C++, Rust, Swift and Scala, but only *Experimental* for Dart. Raise manual effort where support is Beta or Experimental.
2. **Run Semgrep or Opengrep** with `p/default`, `p/<language>` for each language and `p/secrets`, keeping `p/security-audit` as a separate, noisy leads lane:
   ```bash
   semgrep scan --metrics off --config p/default --config p/<language> --config p/secrets \
     --dataflow-traces --json -o semgrep.json .
   opengrep scan --config p/default --taint-intrafile --json -o og.json .   # cross-function taint within a file
   ```
3. **Read `errors` in the output before the findings.** Files that failed to parse, timed out or exceeded the size limit were not scanned; add them to the manual queue and the coverage section.
4. **Review suppressions in the target repo** (`nosemgrep`, `# nosec`, `.semgrepignore`, excluded paths) as leads: what is being hidden?
5. **Use rule metadata as a prior, not a verdict.** `audit` or `LOW` confidence starts as a lead; `vuln` with `HIGH` confidence starts as probable. Semgrep reports only one trace per finding, so check other paths to the same sink.
6. **Other tools where useful:** CodeQL (needs a database build; no Dart support); `gosec`, `bandit`, ESLint security plugins, `brakeman`, SpotBugs + Find Security Bugs, `njsscan`; a secrets scanner over the tree and git history (gitleaks, trufflehog); and SCA (`npm audit`, `pip-audit`, `govulncheck`, `osv-scanner`). For each vulnerable dependency, check whether first-party code actually calls the vulnerable function with attacker-influenced data (reachability) before rating it.

Every tool result must still pass Phase 7 verification before it becomes a finding. If no tools can run, say so and proceed manually.

### Phase 5 — Taint tracing (sources to sinks)

For each entry point:

1. Follow attacker-controlled data across functions and files.
2. Note each transformation: parsing, casting, encoding, validation, concatenation, storage and later re-read.
3. Stop at each **sink** (see the tables below) and ask: did the data reach it, and is the sanitizer appropriate for *this* sink context (HTML body vs attribute vs JS vs URL vs SQL vs shell vs path)?
4. Also search **backwards from sinks**: grep the codebase for dangerous APIs from the sink tables, then trace each call site back toward a source. This catches flows the forward pass missed.

Trace the way a semantic analyzer does, then go further where it can't:

- **Normalise first.** Resolve import aliases, re-exports, destructuring (`const {exec: run} = require('child_process')`) and wrapper helpers back to the canonical API. Treat a call chain split across temporaries as the same chain.
- **Record the trace in taint vocabulary:** source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Taint flows through assignments, operators and call return values. A sanitizer cleans what passes through it. Only the specific sink *argument* matters (the SQL text of `execute(q, params)`, not `params`).
- **Side effects.** Note in-place sanitisers (`validate(x)` that throws, `x.clean()`) and calls that taint a container (`buf.append(tainted)`, `strcpy(dst, src)`, `list.push(x)`).
- **Kinds of taint (labels).** For multi-step bugs, track what *kind* of taint a value carries: user-controlled URL → fetched body → `pickle.loads`; secret → log sink; user path → `normalize` (doesn't make it safe) → `open`. An HTML escape doesn't clean SQL taint.
- **Field sensitivity, plus what tools miss.** Taint `req.body.name`, not all of `req`, when only one field is user-controlled. Then check aliases (`o = req.body; o2 = o`), containers, callbacks and object identity, which Semgrep doesn't track.
- **Cross-function and cross-file.** Follow values through helpers, services, DI containers and middleware; this is the gap in the free engine.

### Phase 6 — Controls tools can't infer

Review these deliberately, because SAST largely misses them:

- **Authorization:** object-level checks on every read/update/delete (IDOR, CWE-639), function-level checks on admin actions (CWE-862/863), tenant isolation, server-side enforcement, default deny. Ask "can user A act on user B's object by changing an ID?"
- **Authentication:** password hashing (argon2id/bcrypt/scrypt), reset and recovery flows, MFA, brute-force limits, JWT validation (algorithm pinned; `aud`, `iss`, `exp` checked; no `none`), OAuth/OIDC (`state`, PKCE, exact redirect-URI matching).
- **Sessions and CSRF:** rotation on login, cookie flags (Secure, HttpOnly, SameSite), CSRF protection on cookie-authenticated state changes (CWE-352).
- **Business logic:** negative or overflowing amounts, skipped workflow steps, replayed requests, missing idempotency, price or quantity tampering, double-spend.
- **Concurrency:** check-then-act on balances, files or limits without transactions or locks (TOCTOU, CWE-367).
- **Cryptography:** weak algorithms used for security (MD5/SHA-1, DES, ECB), static or reused IVs/nonces, non-CSPRNG tokens, hard-coded keys, disabled TLS verification.
- **Error handling (OWASP A10:2025):** fail-open catch blocks, swallowed errors around auth or payment checks, stack traces or internals returned to clients.
- **Logging:** secrets, tokens, passwords or PII written to logs; log injection; absence of security-event logging.
- **Resource limits:** unbounded reads, uploads, pagination, regex (ReDoS), recursion, decompression bombs (CWE-770/400).
- **Misconfiguration in the repo:** debug mode, permissive CORS with credentials, default credentials, missing security headers, overly broad cloud/IaC permissions.
- **Secrets in code:** keys, tokens and passwords in source, config, test fixtures that ship, mobile bundles, and git history.

### Phase 7 — Verify each candidate (self-triage)

Before anything becomes a finding, answer in order and record the evidence:

1. **Is the code shipped?** Exclude tests, examples, dead code, generated and vendored code, unless it ships or runs in production.
2. **Is the source attacker-controlled?** Trace it to an entry point. Constants, server-generated IDs and trusted config are not.
3. **Is the path feasible?** Check branches, type constraints, early returns, casts to int, allow-listed enums, and whether the tainted value actually reaches the sink (e.g. a different map key). Tools aren't path-sensitive, so read every guard on the path yourself: broken validators (unanchored regexes, `startsWith` checks) turn "guarded" code back into a true positive.
   - **Constant propagation:** if every path assigns a literal, or a private field assigned once, to the sink argument, it isn't attacker-controlled; quote the assignment. Public or mutable fields are not constants.
   - **Every path:** if there are several paths to the sink, check each one; fixing one doesn't fix the others.
4. **Is there an adequate sanitizer for this sink, and is its result used?**
5. **Do framework protections apply, and are they not bypassed?** ORM binding, template auto-escaping, React's default escaping, CSRF middleware. Watch for `raw()`, `|safe`, `dangerouslySetInnerHTML`, `template.HTML`.
6. **Is it reachable from an exposed entry point**, and with what privileges?
7. **What is the impact if exploited?**

Outcome per candidate:

- **Confirmed** — report it.
- **Likely, needs more info** — report it with what's missing.
- **Hardening** — put it in the separate hardening section.
- **Provisionally ignored, needs human review** — you lean towards false positive but can't prove it; list it with your reasoning.
- **Discarded** — only with a concrete, cited reason (sanitizer on every path, constant value, unreachable source, a type that prevents injection). Optionally list it in an appendix with that reason.

Keep a **review memory** for the repo: confirmed safe idioms such as "all SQL goes through `db.safe_query` (verified at db.py:40)" or "`@admin_only` enforces role checks (auth.py:12)". Cite the memory entry when you dismiss a later candidate, and include the list in the report.

Be especially careful before discarding weak crypto, weak hashing, insecure randomness, cookie flags and trust-boundary issues: these are the categories where AI review most often dismisses real bugs. When in doubt, report them with Medium or Low confidence rather than dropping them.

Group findings by **root cause**: one unsafe query helper with 40 call sites is one finding listing the call sites, not 40 findings.

### Phase 8 — Variant analysis (sweep for the same bug elsewhere)

For each confirmed finding, ask "where else does this happen?":

1. Reduce the bug to its source, sink and missing check.
2. Without a shell, grep for the sink pattern and repeat Phases 5 and 7 on each hit.
3. With a shell, write a Semgrep/Opengrep rule (search mode for API misuse, taint mode for flows) with a test file (`ruleid:` for the real bug, `ok:` for the fixed and constant cases). Iterate with `semgrep --test` until clean, then sweep the repo (see `references/semgrep-opengrep.md` Phase 5).
4. Triage every new hit with Phase 7, and group them under the original root cause.
5. Attach the rule and its test file to the report so the team can add it to CI.

### Phase 9 — Rate and report

Rate each finding by likelihood × impact, optionally with a CVSS v4.0 base vector (label it `CVSS-B`; it measures severity, not risk).

- **Likelihood:** exposure (internet / authenticated / internal), attacker control, preconditions, complexity.
- **Impact:** confidentiality, integrity, availability, data class, blast radius.

| Severity | Typical examples |
|---|---|
| Critical | Unauthenticated RCE, SQL injection on sensitive data, authentication bypass, cross-tenant data access at scale |
| High | Authenticated injection or RCE, stored XSS in privileged contexts, IDOR on sensitive objects, SSRF reaching cloud metadata or internal services, hard-coded production secrets |
| Medium | Reflected XSS with partial mitigations, weak crypto on moderately sensitive data, missing rate limits on auth, information leaks that aid further attack |
| Low | Defence-in-depth gaps with no demonstrated path |

## Language-agnostic sink classes

| Class | CWE | Look for |
|---|---|---|
| SQL / NoSQL injection | 89, 943 | Queries built by concatenation, interpolation or format; raw query APIs; Mongo operators from raw request objects |
| OS command injection | 78 | Shell invocation with non-constant strings; `shell=True`-style flags |
| Code / template injection | 94, 1336 | `eval`, dynamic function construction, server-side rendering of user-supplied templates, expression languages (SpEL/OGNL/EL) |
| XSS | 79 | Raw-HTML escape hatches, disabled auto-escaping, user data in `<script>`, attributes or URLs |
| Path traversal / zip-slip | 22 | User-influenced file paths without canonicalise-and-check against a base dir; archive extraction |
| SSRF | 918 | Outbound requests to user-supplied URLs/hosts; redirects followed; no block on private/metadata IPs |
| Unsafe deserialization | 502 | Native object deserializers or full YAML loaders on untrusted data |
| XXE | 611 | XML parsers with external entities enabled |
| Open redirect | 601 | Redirects to user-supplied URLs |
| Unrestricted upload | 434 | No type/size checks, user-controlled filename or storage path, executable upload directory |
| Insecure crypto / randomness | 327, 328, 330, 338 | MD5/SHA-1 for security, ECB, static IVs, non-CSPRNG tokens |
| TLS verification disabled | 295 | Certificate checks turned off |
| Hard-coded credentials | 798 | Keys, passwords, tokens in code or shipped config |
| Sensitive data in logs | 532 | Tokens, passwords, PII logged |
| ReDoS / resource exhaustion | 1333, 770 | User-built regexes, catastrophic patterns, unbounded reads |
| Prototype pollution (JS) | 1321 | Deep merge or path-set of user JSON into objects |

## Per-language starting sink lists (not exhaustive)

| Language | High-signal sinks and patterns |
|---|---|
| Go | `exec.Command("sh","-c",x)`; `db.Query/Exec(fmt.Sprintf(...))`; `text/template` for HTML instead of `html/template`; `template.HTML(x)`; `filepath.Join(base, userPath)` with no prefix check; `http.Get(userURL)`; `tls.Config{InsecureSkipVerify: true}`; `math/rand` for tokens; `crypto/md5` / `sha1` for security; `unsafe`; unbounded `io.ReadAll`; missing `http.MaxBytesReader` |
| JavaScript / TypeScript | `eval`, `new Function`, `vm.runIn*`; `child_process.exec`; `innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`; string-built SQL; Mongo `$where` or operator injection from `req.body`; `path.join` + `fs.*` with user paths; `fetch` / `axios` to user URLs; `new RegExp(user)`; deep merge of user JSON; `res.redirect(user)`; `jwt.verify` without pinned algorithms; Next.js server actions and API routes without auth checks |
| Python | `eval` / `exec`; `pickle.loads`; `yaml.load` without SafeLoader; `subprocess.*(shell=True)`, `os.system`; `cursor.execute(f"...")`; `render_template_string`, `Markup`, Jinja2 `autoescape=False`; `requests.get(user_url)`; `open` / `send_file` with user paths; `tarfile.extractall` without filters; stdlib XML parsers on untrusted XML; `random` for secrets; `DEBUG=True` |
| Java / Kotlin | `Runtime.exec` / `ProcessBuilder` with user input; `Statement.execute*` with concatenation; JPA/HQL string building; `ObjectInputStream.readObject`, `XMLDecoder`; XML parsers without XXE hardening; JNDI `lookup(user)`; SpEL/OGNL/EL evaluation; `new File(base, user)`; `URL.openConnection(user)`; `Cipher.getInstance("AES/ECB/...")`; `java.util.Random` for tokens; LDAP filter concatenation; Spring Security `permitAll` gaps or missing `@PreAuthorize` |
| C# / .NET | `SqlCommand` with concatenation; `Process.Start` with user args; `BinaryFormatter`, `NetDataContractSerializer`, `TypeNameHandling.All` in Json.NET; `XmlDocument` with `XmlResolver` set; `Html.Raw`; `Path.Combine(base, user)`; `HttpClient` to user URLs; `ServerCertificateValidationCallback` returning true; `[AllowAnonymous]` on sensitive actions |
| PHP | `eval`, `assert` with strings, `preg_replace` with `/e`; `system`, `exec`, `shell_exec`, `passthru`, backticks; `mysqli_query` with interpolation; `unserialize` on user data; `include` / `require` with user paths; `echo` of unescaped input; `file_get_contents(user_url)`; loose `==` comparisons in auth |
| Ruby / Rails | `eval`, `send` / `public_send` with user method names, `constantize`; `system` / backticks with interpolation; `where("... #{x}")`, `find_by_sql`; `html_safe`, `raw`; `Marshal.load`, `YAML.load`; `render file:` / `send_file` with user paths; `redirect_to params[...]`; mass assignment without strong params |
| C / C++ | `strcpy`, `strcat`, `sprintf`, `gets`, unchecked `memcpy` lengths (CWE-787/120); format strings from user data (CWE-134); integer overflow in size calculations; use-after-free and double free (CWE-416/415); `system` / `popen` with user data; out-of-bounds reads (CWE-125) |
| Rust | `unsafe` blocks (check invariants); `std::process::Command` via a shell; SQL built with `format!`; `unwrap()` on untrusted input in servers (DoS); disabled TLS verification in `reqwest` |
| Dart / Flutter | `Process.run/start(..., runInShell: true)` with user input; `sqflite` `rawQuery` / `rawInsert` with interpolation (use `?` + arguments); `File(userPath)` without normalisation; WebView with JavaScript enabled loading user-controlled URLs or `runJavaScript` with user data; `badCertificateCallback` returning true; tokens in `SharedPreferences` instead of secure storage; API keys compiled into the app; `Random()` instead of `Random.secure()`; `print` / `debugPrint` of PII; deep-link handlers that trust parameters |
| Mobile (general) | Exported components/activities without permission checks; insecure local storage; cleartext traffic allowed; missing certificate pinning where required; sensitive data in screenshots or backups |

For any language not listed, derive the sinks from the sink-class table: find that language's APIs for SQL, shell, eval, templates, file paths, HTTP clients, deserialization, XML, crypto and randomness.

## Finding template

```markdown
### [SEVERITY] Title — CWE-XXX (OWASP A0X:2025)

- **Location:** path/to/file.ext:LINE (function/method)
- **Source → Sink:** `source` (file:line) → hop (file:line) → `sink` (file:line), with quoted snippets
- **Preconditions / exposure:** auth required? internet-facing? role needed?
- **Exploit scenario:** concrete request or payload and the outcome
- **Impact:** what an attacker gains (C/I/A, data affected); optional CVSS-B v4.0 vector
- **Confidence:** High / Medium / Low, and why
- **Fix:** minimal secure change (show the diff), plus alternatives if relevant
- **Verification:** regression test or payload that should now fail
- **References:** CWE link, relevant OWASP Cheat Sheet, OWASP ASVS 5.0 requirement
```

## Report structure

1. **Summary** — scope reviewed, overall risk, count of findings by severity, top 3 risks in one line each.
2. **Attack-surface map** — entry points with authN/authZ status (table).
3. **Findings** — ordered by severity, using the template, grouped by root cause.
4. **Hardening recommendations** — defence-in-depth items with no demonstrated exploit path.
5. **Systemic issues** — patterns behind multiple findings (e.g. no central authorization layer, a raw SQL helper used everywhere).
6. **Coverage and limits** — what was not reviewed; which tools ran (engine, version, rulesets, per-function vs cross-function mode) or couldn't run; files that failed to parse or were skipped; suppressions reviewed; languages with weak tool coverage; and anything that needs runtime testing (DAST/pentest) to confirm.
7. **Review memory and custom rules** — the confirmed safe idioms you relied on, and any rules written for variant analysis, with their test files.

If no vulnerabilities are confirmed, say so plainly and list what was checked. Don't invent findings to fill the report.

## Secure fix patterns

| Issue | Fix |
|---|---|
| SQL / NoSQL injection | Parameterised queries or ORM binding; allow-list identifiers (table/column names) that can't be parameterised |
| Command injection | Argument arrays with no shell, plus an allow-list of commands/arguments |
| XSS | Context-aware auto-escaping templates; sanitise rich HTML with a vetted library (e.g. DOMPurify); add a Content Security Policy |
| Path traversal | Resolve the canonical path and verify it stays under the base directory, or map opaque IDs to server-side paths |
| SSRF | Allow-list schemes and hosts; resolve DNS and block private, loopback, link-local and metadata ranges; disable redirects or re-validate each hop |
| Deserialization | Data-only formats (JSON) with schema validation; safe loaders |
| Authorization | One central policy check per object (owner/tenant), default deny, tests for cross-user and cross-tenant access |
| Crypto | AEAD (AES-GCM, ChaCha20-Poly1305) with unique nonces; CSPRNG for tokens; argon2id/bcrypt for passwords; TLS verification on; keys from a secret manager |

A fix that merely moves the sink, wraps it in a function named `safe*`, or silences a scanner without addressing the flow is not a fix.

## Reference standards (editions current as of December 2026; verify if much later)

- **OWASP Top 10:2025** — A01 Broken Access Control (includes SSRF), A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging & Alerting Failures, A10 Mishandling of Exceptional Conditions.
- **CWE Top 25 (2025)** — led by CWE-79 (XSS), CWE-89 (SQLi), CWE-352 (CSRF), CWE-862 (Missing Authorization), CWE-787, CWE-22, CWE-416, CWE-125, CWE-78, CWE-94. Tag every finding with a CWE ID.
- **OWASP ASVS 5.0.0** — the testable requirement set (17 chapters, V1 Encoding & Sanitization through V17 WebRTC). Level 2 is the sensible default for business applications. IDs differ from ASVS 4.0.3.
- **CVSS v4.0** — label scores CVSS-B / CVSS-BT / CVSS-BE / CVSS-BTE.
