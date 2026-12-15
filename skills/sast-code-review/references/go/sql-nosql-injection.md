# SQL and NoSQL injection review for Go (CWE-89, CWE-943)

OWASP Top 10:2025 — A05 Injection. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/sql-nosql-injection.md`.

Attacker-controlled data changes the structure of a database query instead of being bound as a value. In SQL this is string-built statements; in NoSQL it is usually attacker-supplied operators (`$ne`, `$gt`, `$where`, `$regex`) or server-side JavaScript.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on SQL and NoSQL injection; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Go frameworks and libraries in use: read `go.mod` and `go.sum`.
2. Note which class-relevant libraries are present: `database/sql`, `pgx`, `sqlx`, `gorm`, `ent`, `sqlc`, `squirrel`, `go-sqlite3`, MongoDB `mongo-driver`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `http.HandleFunc`/`mux.Handle` handlers, Gin/Echo/Fiber/chi routes, gRPC service methods, message consumers (Kafka, NATS, RabbitMQ), cron jobs, `os.Args`/`flag` CLI input.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.go' -g '!*_test.go' \
  -e 'fmt\.Sprintf\(.*(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY)' \
  -e '\.(Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext)\([^"`]*\+' \
  -e '\.Raw\(|\.Exec\(fmt' \
  -e '\.(Where|Order|Group|Having|Select|Joins)\([a-zA-Z_]+\)' \
  -e 'bson\.(M|D)\{.*\$where|\$regex'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `db.Query/Exec(fmt.Sprintf(...))` or `+` concatenation | Builds SQL text from data |
| pgx `conn.Query(ctx, builtSQL)` | Same; pgx binds only `$n` arguments |
| GORM `.Raw(fmt.Sprintf(...))`, `.Exec(built)` | Raw SQL with interpolated data |
| GORM `.Where(userString)` with a single string argument | GORM treats a lone string as a SQL condition |
| GORM `.Order(user)`, `.Group(user)`, `.Select(user)`, `.Joins(user)` | Identifiers can't be bound; needs an allow-list |
| sqlx `Select/Get(&v, built)`, `sqlx.In` with built strings | Built query text |
| squirrel `sq.Expr(built)`, `.Where("a = " + x)` | Raw expressions |
| mongo-driver filters from decoded request maps (`bson.M(reqMap)`), `$where`, `$regex` from input | Operator injection, server-side JS, ReDoS |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/golang --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/golang --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `gosec ./...`, CodeQL for Go, `govulncheck ./...` for vulnerable dependencies. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `r.URL.Query()`, `r.FormValue`, `r.PostForm`, `r.Header`, `r.Cookie`, `r.Body` decoded with `json.NewDecoder`, `mux.Vars`/`chi.URLParam`, Gin `c.Query`/`c.Param`/`c.PostForm`/`c.ShouldBind*`/`c.GetHeader`, Echo `c.QueryParam`/`c.Param`/`c.Bind`, Fiber `c.Query`/`c.Params`/`c.BodyParser`, gRPC request messages, message payloads, `os.Getenv` where attackers can influence it.
2. For each non-constant query string, find every `fmt.Sprintf` verb or `+` operand and trace it to its origin.
3. For GORM, check whether `.Where` receives a string with `?` placeholders and separate arguments, or a single built string.
4. For MongoDB, check whether filters are built from `map[string]interface{}` decoded from JSON (which allows `{"$ne": ...}`) or from typed structs.
5. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
6. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
7. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
8. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
9. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
10. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
11. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Placeholders with separate arguments: `db.QueryContext(ctx, "... WHERE id = $1", id)`, `?` for MySQL/SQLite.
- GORM `.Where("name = ?", name)`, `.Where(&User{Name: name})`, `.First(&u, id)` with an integer `id`.
- `sqlc`-generated code (queries are constant).
- Identifiers picked from a `map[string]string` allow-list.
- Values parsed with `strconv.Atoi`/`ParseInt` with the error handled before use.
- Mongo filters built from typed structs or explicit `bson.D{{"field", value}}` where `value` is a string or number.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `ORDER BY` / `LIMIT` built with `fmt.Sprintf` in otherwise parameterised code.
- GORM `.Where(fmt.Sprintf(...))` or `.Where(userInput)` hidden in a repository helper.
- `LIKE` with user `%`/`_` (not injection, but full scans).
- Second-order: a value stored safely, later read and formatted into another query.
- Mongo `$regex` with user input (also ReDoS on the database).
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Is the query text non-constant, and does a non-constant part come from an attacker-controlled source?
2. Is the tainted part a value (should be bound) or an identifier such as a column, table or sort direction (needs an allow-list)?
3. Is any binding or allow-list present, and does it cover every interpolated piece?
4. For NoSQL: can a filter value arrive as an object or array instead of a scalar?
5. Which database account runs the query, and what can it read or change?

Exploit illustration for the finding's scenario:

- String context: `' OR '1'='1' --` returns every row.
- Numeric context: `1 OR 1=1`.
- ORDER BY: `(CASE WHEN (SELECT ...) THEN name ELSE id END)` extracts data one bit at a time.
- MongoDB login bypass: `{"username": "admin", "password": {"$ne": null}}`.

Severity guide:

| Severity | When |
|---|---|
| Critical | Unauthenticated, reaches sensitive data, allows writes or bypasses authentication. |
| High | Authenticated injection, or blind injection with data extraction. |
| Medium | Injection limited to non-sensitive data or tightly constrained by types. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l go .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-sql-nosql-injection-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l go <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-sql-nosql-injection-variant
  languages: [go]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request input you traced in Phase 3
  pattern-sanitizers:
    - pattern: SANITIZER       # integer/UUID parsing, the project's own query builder
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the query call, with the SQL text bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-89"]
    owasp: ["A05:2025 - Injection"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```go
// Parameterised value
row := db.QueryRowContext(ctx, "SELECT id, email FROM users WHERE email = $1", email)

// GORM
db.Where("email = ? AND tenant_id = ?", email, tenantID).First(&u)

// Identifier allow-list
var sortCols = map[string]string{"name": "name", "created": "created_at"}
col, ok := sortCols[c.Query("sort")]
if !ok { col = "created_at" }
db.Order(col + " DESC").Find(&rows)

// Mongo: typed filter, scalar value
filter := bson.D{{Key: "username", Value: req.Username}} // req.Username is a string field
```

Verify the fix:

1. Add a regression test (`go test` with `net/http/httptest`) that sends the exploit input and asserts it is rejected or treated as data:

```go
func TestSearchRejectsInjection(t *testing.T) {
    req := httptest.NewRequest("GET", "/users?email="+url.QueryEscape("' OR '1'='1"), nil)
    rec := httptest.NewRecorder()
    router.ServeHTTP(rec, req)
    if strings.Count(rec.Body.String(), "\"id\"") > 0 {
        t.Fatal("injection payload returned rows")
    }
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-89, CWE-943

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
