# Cross-site scripting review for Python (CWE-79)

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

1. Identify the Python frameworks and libraries in use: read `pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock` or `Pipfile.lock`.
2. Note which class-relevant libraries are present: Django templates, Jinja2/Flask, FastAPI `HTMLResponse`, `markupsafe`, `bleach` (deprecated) / `nh3`, `markdown`/`mistune`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Django views and DRF viewsets/serializers, Flask routes and blueprints, FastAPI path operations and dependencies, GraphQL resolvers (Graphene, Strawberry), Celery/RQ tasks, management commands, CLI (`argparse`, `click`, `typer`), file and archive processors.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.py' -g '!test_*.py' -g '!*_test.py' -g '!tests/**' -g '!migrations/**' \
  -e 'mark_safe\(|format_html\(|SafeString' \
  -e '\|\s*safe|autoescape\s+(off|false)' \
  -e 'Markup\(' \
  -e 'HTMLResponse\(|make_response\(\s*f["\x27]|HttpResponse\(\s*f?["\x27]' \
  -e 'Environment\('
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `mark_safe(x)`, `SafeString(x)` | Disables Django escaping |
| `{{ x\|safe }}`, `{% autoescape off %}` | Template escape hatches |
| `Markup(x)`, `Markup(f"...{x}")` | Disables Jinja2 escaping |
| `HttpResponse(f"<p>{x}</p>")`, Flask `make_response(f"...")`, FastAPI `HTMLResponse(f"...")` | Raw HTML |
| `jinja2.Environment()` without `autoescape=select_autoescape()` | Autoescape is off by default outside Flask |
| Markdown rendered with raw HTML allowed and then marked safe | HTML injection |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/python --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/python --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `bandit -r .`, CodeQL for Python, `pip-audit`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: Django `request.GET/POST/body/FILES/headers/COOKIES`, DRF `request.data`/`query_params`, Flask `request.args/form/json/files/headers/cookies/values`, FastAPI path/query/body parameters and `Request`, Celery task arguments, environment variables an attacker can influence, files and archives.
2. Trace values passed into `mark_safe`/`Markup` and into templates using `|safe`.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Default Django/Flask autoescaping; `format_html("<b>{}</b>", x)` (escapes args); `nh3.clean(x)` before `mark_safe`.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `json_script` not used for data in `<script>` blocks (use `{{ data|json_script:"id" }}`).
- Admin `list_display` methods returning `mark_safe` strings with user data.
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

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l python .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-xss-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l python <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-xss-variant
  languages: [python]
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

```python
from django.utils.html import format_html
def badge(user):
    return format_html('<span class="badge">{}</span>', user.display_name)
# Rich text
import nh3
safe_html = mark_safe(nh3.clean(user_html))
# Jinja2 outside Flask
env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())
```

Verify the fix:

1. Add a regression test (pytest with Django's test client, Flask's `test_client()` or FastAPI's `TestClient`) that sends the exploit input and asserts it is rejected or treated as data:

```python
def test_profile_escapes(client):
    r = client.get("/profile", {"name": "<script>alert(1)</script>"})
    assert "<script>alert(1)" not in r.content.decode()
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
