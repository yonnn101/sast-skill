# Cross-site scripting review for Go (CWE-79)

OWASP Top 10:2025 — A05 Injection (CWE-79 is #1 in the 2025 CWE Top 25). Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/xss.md`.

Untrusted data is rendered into HTML, JavaScript, CSS or a URL without encoding for that exact context, so it runs as script in another user's browser. Types: reflected, stored and DOM-based.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on cross-site scripting; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Go frameworks and libraries in use: read `go.mod` and `go.sum`.
2. Note which class-relevant libraries are present: `html/template`, `text/template`, `templ`, Gin `c.HTML`/`c.String`/`c.Data`, Echo `c.HTML`, `bluemonday`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `http.HandleFunc`/`mux.Handle` handlers, Gin/Echo/Fiber/chi routes, gRPC service methods, message consumers (Kafka, NATS, RabbitMQ), cron jobs, `os.Args`/`flag` CLI input.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.go' -g '!*_test.go' \
  -e '"text/template"' \
  -e 'template\.(HTML|JS|URL|HTMLAttr|CSS|JSStr|Srcset)\(' \
  -e 'c\.(Data|String|HTML)\(' \
  -e 'w\.Write\(\[\]byte\(|fmt\.Fprint(f|ln)?\(w,' \
  -e 'Content-Type", "text/html'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `text/template` rendering HTML | No contextual escaping at all |
| `template.HTML(x)`, `template.JS(x)`, `template.URL(x)`, `template.HTMLAttr(x)` | Marks data as trusted and disables escaping |
| `fmt.Fprintf(w, ...)` / `w.Write` / Gin `c.String`, `c.Data` with user data and an HTML content type | Raw output |
| `templ.Raw(x)` / `@templ.Raw` | Bypasses templ escaping |
| User data in `href`/`src` attributes | `html/template` filters `javascript:` URLs, but `template.URL(x)` disables that |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/golang --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/golang --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `gosec ./...`, CodeQL for Go, `govulncheck ./...` for vulnerable dependencies. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `r.URL.Query()`, `r.FormValue`, `r.PostForm`, `r.Header`, `r.Cookie`, `r.Body` decoded with `json.NewDecoder`, `mux.Vars`/`chi.URLParam`, Gin `c.Query`/`c.Param`/`c.PostForm`/`c.ShouldBind*`/`c.GetHeader`, Echo `c.QueryParam`/`c.Param`/`c.Bind`, Fiber `c.Query`/`c.Params`/`c.BodyParser`, gRPC request messages, message payloads, `os.Getenv` where attackers can influence it.
2. Confirm which template package each file imports (`html/template` vs `text/template`).
3. For each `template.HTML/JS/URL` conversion, trace its argument; a constant or sanitised value is fine.
4. For raw writes, check the response `Content-Type` and whether user data is included.
5. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
6. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
7. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
8. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
9. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
10. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
11. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `html/template` with user data passed as plain strings (contextual auto-escaping).
- `template.HTML(bluemonday.UGCPolicy().Sanitize(x))` for rich text.
- JSON APIs using `c.JSON`/`json.NewEncoder` with `Content-Type: application/json`.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `text/template` imported in a file that renders HTML emails or pages.
- Error pages that echo the request path or query.
- Markdown rendered to HTML (e.g. goldmark with `html.WithUnsafe()`) then wrapped in `template.HTML`.
- User uploads served with `http.ServeContent` and a sniffed `text/html` type.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. What is the exact output context (HTML body, quoted attribute, unquoted attribute, script block, event handler, URL, CSS)?
2. Does the encoding or sanitizer match that context, and is it applied after every later transformation?
3. Who sees the rendered output (the attacker only, other users, administrators)?
4. Is there a strict Content Security Policy and are session cookies HttpOnly?

Exploit illustration for the finding's scenario:

- Body: `<img src=x onerror=alert(document.domain)>`.
- Script string: `';alert(1);//` or `</script><script>alert(1)</script>`.
- URL: `javascript:alert(document.domain)`.

Severity guide:

| Severity | When |
|---|---|
| High | Stored XSS seen by other users or admins, or reflected XSS on the main authenticated origin without CSP. |
| Medium | Reflected XSS needing interaction, with partial mitigations. |
| Low | Self-XSS with no delivery path. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l go .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-xss-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l go <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-xss-variant
  languages: [go]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request or stored user content
  pattern-sanitizers:
    - pattern: SANITIZER       # the HTML sanitizer or encoder
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the raw-HTML sink (escape hatch or raw response write), with the value bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-79"]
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
import "html/template" // never text/template for HTML

tmpl := template.Must(template.New("p").Parse(`<p>Hello, {{.Name}}</p><a href="{{.URL}}">site</a>`))
tmpl.Execute(w, map[string]string{"Name": name, "URL": userURL}) // URL is filtered; javascript: becomes #ZgotmplZ

// Rich text: sanitize, then mark as HTML
safe := template.HTML(bluemonday.UGCPolicy().Sanitize(bio))
```

Verify the fix:

1. Add a regression test (`go test` with `net/http/httptest`) that sends the exploit input and asserts it is rejected or treated as data:

```go
func TestProfileEscapesName(t *testing.T) {
    rec := httptest.NewRecorder()
    renderProfile(rec, "<script>alert(1)</script>")
    if strings.Contains(rec.Body.String(), "<script>alert(1)") {
        t.Fatal("unescaped script in output")
    }
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-79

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
