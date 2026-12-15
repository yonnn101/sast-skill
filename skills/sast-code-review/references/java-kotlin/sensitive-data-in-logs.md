# Sensitive data in logs and log injection review for Java/Kotlin (CWE-532, CWE-117, CWE-209)

OWASP Top 10:2025 — A09 Security Logging & Alerting Failures (error leakage: A10 Mishandling of Exceptional Conditions). Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/sensitive-data-in-logs.md`.

Passwords, tokens, card data, national IDs or other personal data are written to logs, crash reports or error responses; or user input forges log entries (log injection).

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on sensitive data in logs and log injection; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Java/Kotlin frameworks and libraries in use: read `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile` or `mvn dependency:tree` output.
2. Note which class-relevant libraries are present: SLF4J/Logback/Log4j 2, Lombok `@ToString`/`@Data`, Spring Boot actuator, `logging.level.*`, Spring `CommonsRequestLoggingFilter`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `@RestController`/`@Controller` methods, `@RequestMapping` and friends, JAX-RS resources, servlets and filters, Ktor routes, `@KafkaListener`/`@RabbitListener`/`@JmsListener`, `@Scheduled` jobs, GraphQL resolvers, RMI/JMX endpoints.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{java,kt,kts,xml,properties,yml,yaml}' -g '!**/src/test/**' \
  -e 'log(ger)?\.(info|debug|warn|error|trace)\(.*(password|token|secret|request|body|header)' \
  -e '@Data\b|@ToString(\(|\s|$)' \
  -e 'CommonsRequestLoggingFilter|setIncludePayload\(true\)|setIncludeHeaders\(true\)' \
  -e 'logging\.level\.org\.springframework\.web=DEBUG|org\.apache\.http\.wire' \
  -e 'log4j-core.*2\.(0|1[0-6])\.|printStackTrace\(\)'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `log.info("user {}", user)` where `toString()` includes secrets | Lombok `@Data`/`@ToString` print every field |
| `CommonsRequestLoggingFilter` with payloads/headers | Bodies and `Authorization` |
| HTTP client wire logging (`org.apache.http.wire`, OkHttp `Level.BODY`) | Tokens and bodies |
| `server.error.include-stacktrace=always`, `e.printStackTrace()` to responses | Error disclosure |
| Log4j 2 versions before 2.17.1 | Log4Shell-class lookup injection (CVE-2021-44228 and follow-ups) |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/java --config p/kotlin --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/java --config p/kotlin --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: CodeQL for Java/Kotlin, SpotBugs with Find Security Bugs, PMD, OWASP Dependency-Check or `osv-scanner`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `HttpServletRequest.getParameter/getHeader/getInputStream`, JAX-RS `@QueryParam`/`@PathParam`, Ktor `call.parameters`/`call.receive`, message payloads, uploaded files.
2. List fields of logged objects; check production log levels and actuator exposure (`/actuator/env`, `/actuator/heapdump`).
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `@ToString.Exclude` on secret fields; Logback masking patterns; IDs only; `server.error.include-*` set to `never`.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Exposed actuator endpoints leaking env and heap dumps.
- Exception messages containing SQL with bound values.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Which fields does the logged object, request, response or error actually contain?
2. Does this logging run in production at the configured level?
3. Where do the logs go (files, SIEM, third-party SaaS, device logs), and who can read them?
4. Are CR/LF neutralised for user data in text logs?

Exploit illustration for the finding's scenario:

- Read access tokens from a log aggregation tool that support staff or vendors can access, then replay them.

Severity guide:

| Severity | When |
|---|---|
| High | Passwords, tokens, full card numbers/CVV or national IDs logged in production, especially to third parties. |
| Medium | Personal data in logs, stack traces returned to clients, or log injection affecting monitoring. |
| Low | Verbose errors with little information, or debug logging limited to non-production builds. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l java .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-sensitive-data-in-logs-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l java <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-sensitive-data-in-logs-variant
  languages: [java, kotlin]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # secret-bearing values (passwords, tokens, card numbers, Authorization headers)
  pattern-sanitizers:
    - pattern: SANITIZER       # the redaction helper
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the logger or print call, with the logged value bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-532"]
    owasp: ["A09:2025 - Security Logging & Alerting Failures"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```java
@Data
public class Credentials {
    private String username;
    @ToString.Exclude private String password;
}
// application.yml
// server.error.include-stacktrace: never
// management.endpoints.web.exposure.include: health,info
```

Verify the fix:

1. Add a regression test (JUnit 5 with Spring `MockMvc`/`WebTestClient` or Ktor `testApplication`) that sends the exploit input and asserts it is rejected or treated as data:

```java
@Test
void loginDoesNotLogPassword(CapturedOutput output) throws Exception {
    mockMvc.perform(post("/login").param("username", "a").param("password", "S3cret-Test-Value"));
    assertFalse(output.getAll().contains("S3cret-Test-Value"));
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-532, CWE-117, CWE-209

- **Location:** path/to/file:LINE (function)
- **Source → Sink:** `source` (file:line) → hop (file:line) → `sink` (file:line), with quoted snippets
- **Preconditions / exposure:** authentication needed? internet-facing? role?
- **Exploit scenario:** concrete input and outcome
- **Impact:** what an attacker gains; optional CVSS-B v4.0 vector
- **Confidence:** High / Medium / Low, and why
- **Fix:** minimal secure diff
- **Verification:** regression test and re-scan
- **References:** CWE entry, OWASP Cheat Sheet, OWASP ASVS 5.0 requirement
```
