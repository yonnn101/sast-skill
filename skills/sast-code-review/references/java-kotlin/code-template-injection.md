# Code, expression and template injection review for Java/Kotlin (CWE-94, CWE-95, CWE-917, CWE-1336)

OWASP Top 10:2025 — A05 Injection. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/code-template-injection.md`.

User input becomes code, an expression or template source that the application evaluates. Passing user data *into* a template is normally safe; letting users control the template or expression text is not.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on code, expression and template injection; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Java/Kotlin frameworks and libraries in use: read `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile` or `mvn dependency:tree` output.
2. Note which class-relevant libraries are present: Spring Expression Language (SpEL), OGNL (Struts), MVEL, JEXL, Jakarta EL, Thymeleaf, FreeMarker, Velocity, Groovy, `javax.script` (Nashorn/GraalJS), reflection.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `@RestController`/`@Controller` methods, `@RequestMapping` and friends, JAX-RS resources, servlets and filters, Ktor routes, `@KafkaListener`/`@RabbitListener`/`@JmsListener`, `@Scheduled` jobs, GraphQL resolvers, RMI/JMX endpoints.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{java,kt,kts,xml,properties,yml,yaml}' -g '!**/src/test/**' \
  -e 'parseExpression\(|SpelExpressionParser|StandardEvaluationContext' \
  -e 'Ognl\.|MVEL\.|JexlEngine|ELProcessor|createValueExpression\(' \
  -e 'new Template\(|Velocity\.evaluate\(|freemarker|StringTemplateLoader' \
  -e 'GroovyShell|ScriptEngineManager|\.eval\(' \
  -e 'Class\.forName\([a-z]|\.getMethod\([a-z].*\.invoke\(' \
  -e 'return\s+"[^"]*"\s*\+\s*[a-z]+\s*;\s*//?.*|return\s+[a-z]+\s*\+\s*"::'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `parser.parseExpression(user).getValue(new StandardEvaluationContext())` | SpEL with type access → RCE |
| OGNL/MVEL/JEXL/EL evaluation of user strings | Expression injection → RCE |
| FreeMarker/Velocity templates built from user strings | SSTI |
| Thymeleaf view names from input (`return "page::" + param`) | Fragment expression injection |
| `GroovyShell.evaluate(user)`, `ScriptEngine.eval(user)` | Code execution |
| `Class.forName(user).getDeclaredConstructor().newInstance()` | Arbitrary class instantiation |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/java --config p/kotlin --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/java --config p/kotlin --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: CodeQL for Java/Kotlin, SpotBugs with Find Security Bugs, PMD, OWASP Dependency-Check or `osv-scanner`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `HttpServletRequest.getParameter/getHeader/getInputStream`, JAX-RS `@QueryParam`/`@PathParam`, Ktor `call.parameters`/`call.receive`, message payloads, uploaded files.
2. Trace any controller return value that is a view name built from input.
3. For SpEL, check which `EvaluationContext` is used.
4. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
5. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
6. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
7. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
8. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
9. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
10. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- SpEL with `SimpleEvaluationContext.forReadOnlyDataBinding()`; templates loaded from classpath with data models; reflection through allow-listed maps.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- SpEL in `@Value`/`@PreAuthorize` built dynamically from config editable by users.
- Error pages or messages interpolating user data into EL (`ConstraintValidatorContext.buildConstraintViolationWithTemplate(user)`).
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Is the evaluated text (code, expression or template source) built from or stored as user input?
2. Who can write stored templates or expressions, and is that lower privilege than the code they can run?
3. Is dynamic dispatch (by method, class or module name) restricted to an allow-list?
4. Is any sandbox in use, and is it a real security boundary? (Most are not.)

Exploit illustration for the finding's scenario:

- Template probe: `{{7*7}}`, `${7*7}` or `#{7*7}` renders `49`.
- Escalation walks the object graph to reach process execution.

Severity guide:

| Severity | When |
|---|---|
| Critical | User-controlled code or template source reachable without strong privilege, giving remote code execution. |
| High | Requires an authenticated or semi-privileged role such as an editor. |
| Medium | Formula injection, or a confirmed-limited sandbox. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l java .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-code-template-injection-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l java <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-code-template-injection-variant
  languages: [java, kotlin]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request or stored template input
  pattern-sanitizers:
    - pattern: SANITIZER       # an allow-list lookup
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the eval/compile/render-from-string call, with the code or template bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-94"]
    owasp: ["A05:2025 - Injection"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```java
EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
Expression exp = parser.parseExpression("price * quantity"); // constant expression
Object v = exp.getValue(ctx, order);

// View names: fixed strings only
@GetMapping("/page") String page() { return "page"; }

// Bean validation: never pass user data as the message template
ctx.buildConstraintViolationWithTemplate("{invalid.name}").addConstraintViolation();
```

Verify the fix:

1. Add a regression test (JUnit 5 with Spring `MockMvc`/`WebTestClient` or Ktor `testApplication`) that sends the exploit input and asserts it is rejected or treated as data:

```java
@Test
void viewNameNotInjectable() throws Exception {
    mockMvc.perform(get("/page").param("section", "__${T(java.lang.Runtime).getRuntime().exec('id')}__::x"))
        .andExpect(status().is4xxClientError());
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-94, CWE-95, CWE-917, CWE-1336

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
