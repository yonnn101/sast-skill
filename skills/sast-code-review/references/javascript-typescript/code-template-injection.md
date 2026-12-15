# Code, expression and template injection review for JavaScript/TypeScript (CWE-94, CWE-95, CWE-917, CWE-1336)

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

1. Identify the JavaScript/TypeScript frameworks and libraries in use: read `package.json` and the lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`).
2. Note which class-relevant libraries are present: `vm`, `vm2` (abandoned), `isolated-vm`, EJS, Pug, Handlebars, Nunjucks, lodash `template`, `mathjs`, `expr-eval`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Express/Fastify/Koa routes, NestJS controllers and resolvers, Next.js route handlers (`app/**/route.ts`), server actions (`'use server'`), API routes (`pages/api`), middleware, GraphQL resolvers, WebSocket handlers, queue workers, CLI scripts, and in the browser: URL, `postMessage`, storage and API responses.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{js,jsx,ts,tsx,mjs,cjs}' -g '!*.test.*' -g '!*.spec.*' -g '!dist' -g '!.next' \
  -e '\beval\(|new Function\(' \
  -e 'set(Timeout|Interval)\(\s*["`a-z]' \
  -e 'vm\.(runIn|Script|compileFunction)|vm2' \
  -e 'ejs\.(render|compile)\(|pug\.(render|compile)\(|Handlebars\.compile\(|nunjucks\.renderString\(|_\.template\(' \
  -e 'require\(\s*[a-zA-Z_]|import\(\s*[a-zA-Z_]'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `eval(x)`, `new Function(x)`, `setTimeout(string)` | Executes code |
| `vm.runInNewContext(x)` / `vm2` | Not a security boundary; escapes are known |
| `ejs.render(userTemplate)`, `pug.compile(user)`, `Handlebars.compile(user)`, `nunjucks.renderString(user)`, `_.template(user)` | Template source from user (SSTI) |
| `require(user)` / `import(user)` | Loads attacker-chosen module paths |
| `mathjs.evaluate(user)` (older versions), `expr-eval` with functions exposed | Expression evaluation |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/javascript --config p/typescript --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/javascript --config p/typescript --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: CodeQL for JavaScript/TypeScript, `eslint-plugin-security`, `njsscan`, `npm audit` / `osv-scanner`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `req.query`, `req.params`, `req.body`, `req.headers`, `req.cookies`, Next.js `searchParams`/`params`/`request.json()`/`formData()`/server action arguments, GraphQL `args`, WebSocket messages, and in the browser `location.*`, `document.referrer`, `postMessage` data, `localStorage`, API responses.
2. For each sink, trace the code or template text, including templates stored in a database or CMS.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `res.render('view', data)` with templates from disk; `JSON.parse` for data; dispatch through an object map of allowed functions; `isolated-vm` with strict limits for truly necessary user scripts.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `ejs.render(str, data, opts)` where `opts` comes from the request (EJS option gadgets).
- Template strings composed with user input before `compile`.
- Excel/CSV exports of user data (formula injection: prefix `=`, `+`, `-`, `@` cells).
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

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l javascript .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-code-template-injection-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l javascript <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-code-template-injection-variant
  languages: [javascript, typescript]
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

```ts
// Before: const result = eval(req.body.expr)
const ops = { add: (a: number, b: number) => a + b, mul: (a: number, b: number) => a * b } as const;
const { op, a, b } = z.object({ op: z.enum(['add', 'mul']), a: z.number(), b: z.number() }).parse(req.body);
const result = ops[op](a, b);

// Templates: source from disk only
res.render('welcome', { name });
```

Verify the fix:

1. Add a regression test (Jest or Vitest with `supertest` for HTTP handlers) that sends the exploit input and asserts it is rejected or treated as data:

```ts
test('expression endpoint does not evaluate code', async () => {
  const res = await request(app).post('/calc').send({ op: 'process.exit()', a: 1, b: 2 });
  expect(res.status).toBe(400);
});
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
