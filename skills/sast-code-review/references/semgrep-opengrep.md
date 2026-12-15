# Semgrep / Opengrep for SAST reviews: scanning, triage and variant analysis

Reference for the `sast-code-review` skill. Use it when you can run commands in the target repository. Without a shell, still apply the "How Semgrep thinks" section when tracing by hand.

## Ground rules

- **Tool results are leads, not verdicts.** Every hit goes through the verification steps in `SKILL.md` (Phase 7) before it becomes a finding.
- **Silence is not evidence.** Zero findings proves nothing about flows across functions or files (the free engine is per-function), about unparsed files, or about frameworks the rules don't model.
- **Dismissing is harder than confirming.** Semgrep's own published triage data shows LLM agreement of ~96% on true positives but only ~41% on false positives. Dismiss only with a concrete, cited reason: a sanitizer on *every* path, a constant value, an unreachable source, or a type that makes injection impossible. When unsure, mark the item *provisionally ignored, needs human review*; never delete it.
- **Never run discovered secrets against live services** unless the engagement explicitly authorises it.
- **Licensing:** Semgrep-maintained registry rules are under the Semgrep Rules License v1.0 (since 13 Dec 2024): internal, non-competing use only. Reference them by ruleset ID (`--config p/...`); don't copy their YAML into skills, reports or products. Rules you write yourself are yours.
- **Versions are time-sensitive.** As of Dec 2026: Semgrep 1.18x (1.189.0 was used to test the rules below), Opengrep 2.1.0. Run `semgrep --version` / `opengrep --version` and check `--help` before relying on any flag below.

## How Semgrep thinks (use this model when tracing by hand too)

Semgrep parses each language into one **Generic AST**, parses patterns (written in the target language) into the same tree, and matches structurally. It then lowers functions to an IL/CFG for dataflow. In practice:

| Engine behaviour | What it means for your manual review |
|---|---|
| **Import aliasing** — `subprocess.Popen` matches `from subprocess import Popen as p; p(...)` | Resolve aliases, re-exports and destructuring (`const {exec: run} = require('child_process')`) back to the canonical API before judging. |
| **Ellipsis `...`** — any arguments, statements or chain links within a block | Reason "X; ... Y" inside one block, then check what `...` can't cover: other blocks, other functions, callbacks, async code. |
| **Constant propagation** (on by default, intraprocedural) | If every path assigns a literal, or a private field assigned once, to the sink argument, it's not attacker-controlled. Public or mutable fields are *not* constants. |
| **Symbolic propagation** (off by default; stops at branches) | Treat `a.b().c()` and the same chain split across temporaries as identical, and keep following across branches where Semgrep stops. |
| **Taint mode**: sources → propagators → sanitizers → sinks | Taint flows through assignments, operators and call return values by default. A sanitizer cleans everything inside its call. Only the specific sink *argument* matters (e.g. the SQL text of `execute(q, params)`, not `params`). |
| **Side effects** (`by-side-effect`) | Look for in-place sanitisers (`validate(x)` that throws, `x.clean()`), and for calls that taint containers (`buf.append(tainted)`, `strcpy(dst, src)`). |
| **Taint labels** (`label` / `requires`) | Track *kinds* of taint for multi-step bugs: user URL → fetched body → deserialised. An HTML escape doesn't clean the SQL label. |
| **Field sensitivity** (limited) | `req.body.name` tainted doesn't taint `req.body.id`. Then go further than the engine: check aliases (`o = req.body; o2 = o`), containers and object identity. |
| **No path sensitivity** | Every path counts, so guarded code still fires. Read the guards (allow-lists, early returns, type checks) yourself. That's where real false positives are dismissed and broken validators are found. |
| **One trace per finding** | A fix that removes the shown path may leave another. Check every path to the sink. |

## Phase 1 — Set up

1. Check for an installed engine: `semgrep --version` or `opengrep --version`. Install if allowed (`pip install semgrep`, or the Opengrep release binary). Pin and record the version in the report.
2. Run with `--metrics off` for client code (Semgrep); name rulesets explicitly, because `--config auto` needs metrics.
3. Check language maturity (see the table at the end). Raise manual effort where support is Beta or Experimental.

## Phase 2 — Choose rulesets

| Lane | Rulesets | Use |
|---|---|---|
| High-signal | `p/default` plus `p/<language>` for each language in the repo (e.g. `p/python`, `p/javascript`, `p/typescript`, `p/golang`, `p/java`, `p/kotlin`, `p/csharp`, `p/php`, `p/ruby`, `p/c`, `p/rust`, `p/swift`), plus `p/secrets` | First pass |
| Web apps | add `p/owasp-top-ten` | Coverage by OWASP category |
| Leads (noisy) | `p/security-audit` | Separate lane, for manual review only |
| Your own | `./review-rules/` (rules written during this review) | Variant sweeps (Phase 5) |

Ruleset names change; check them on the Semgrep registry. Without login you get only the non-Pro subset of each pack.

## Phase 3 — Run

```bash
# Semgrep CE
semgrep scan --metrics off --config p/default --config p/python --config p/secrets \
  --dataflow-traces --sarif -o semgrep.sarif --json-output=semgrep.json .
semgrep scan --metrics off --config p/security-audit --json -o audit.json .   # leads lane
semgrep scan --metrics off -e 'pickle.loads(...)' -l python .                 # one-off sweep
semgrep scan --metrics off --config rules/ --baseline-commit "$(git merge-base HEAD origin/main)" .  # PR diff only
semgrep scan --metrics off --config rules/ --timeout 10 --max-target-bytes 5MB -j 8 .                # performance
# Semgrep Pro (licensed): semgrep login && semgrep scan --pro (cross-file) or --pro-intrafile (cross-function)

# Opengrep
opengrep scan --config p/default --taint-intrafile --sarif -o og.sarif .
opengrep scan -f ./review-rules/ --taint-intrafile --json .
opengrep scan -f ./interfile-rules/ --enable-interfile --interfile-depth 3 .   # 2.1.0+; rules need interfile: true
```

If `--json-output` isn't supported by your version, run a second pass with `--json`.

## Phase 4 — Read errors, then triage

1. **Read `errors` in the JSON first.** List parse failures, timeouts and files over `--max-target-bytes` (default ~1 MB). Anything unscanned goes into the manual-review queue and the report's coverage section.
2. **Check suppressions in the target repo.** Grep for `nosemgrep`, `.semgrepignore` and excluded paths, and review what each one hides. Treat over-suppression as a lead.
3. **Set a prior from rule metadata.** `subcategory: audit` or `confidence: LOW` starts as a *lead*. `subcategory: vuln` with `confidence: HIGH` starts as *probable*. Neither is a verdict.
4. **Verify each result** with `SKILL.md` Phase 7: Is the source truly attacker-controlled? Is there a sanitizer or validator on *any* path? Is the value constant? Do framework protections apply (ORM binding, auto-escaping)? Is it reachable?
5. **Rate** from rule `impact` × `likelihood`, adjusted by the exploitability you confirmed. Record the rule ID and the dataflow trace in the finding.
6. **Keep a review memory.** Record confirmed safe idioms for this repo ("all SQL goes through `db.safe_query`, verified at db.py:40", "`@admin_only` enforces role checks, verified at auth.py:12"). Cite them when you dismiss later hits, and include them in the report so they can become rule sanitizers.

## Phase 5 — Variant analysis: turn each confirmed bug into a rule

For every confirmed finding (manual or tool), ask "where else does this happen?" and sweep the whole codebase.

1. **Generalise.** Reduce the bug to source, sink and the missing check. Try a one-liner first: `semgrep -e '$CUR.execute($Q % ...)' -l python .`
2. **Write the test file first** in `review-rules/<id>.<ext>`. Include the real vulnerable snippet as `ruleid:`, the fixed version as `ok:`, and a constant-input case as `ok:`.
3. **Write the rule** in `review-rules/<id>.yaml`:
   - Use **search mode** for single-site API misuse (weak hash, TLS off, `shell=True`).
   - Use **taint mode** when data must travel from a source to a sink.
   - Put `focus-metavariable` on the dangerous argument.
   - Add the project's own helpers as `pattern-sanitizers`, and safe wrappers as `pattern-not-inside`.
4. **Iterate until clean.** Use `semgrep --dump-ast -l <lang> file` when a pattern won't match. Then run `semgrep --validate --config review-rules/<id>.yaml` and `semgrep --test review-rules/` (or `opengrep test review-rules/`) until there are 0 false negatives and 0 false positives. `--validate` downloads lint rules from semgrep.dev; offline, check a rule by running `semgrep scan --metrics off --config <rule>.yaml <empty-dir> --json` and reading `errors`. Quote any pattern that contains `: ` (for example typed metavariables or object literals), or YAML will reject it.
5. **Sweep** the repo (and sibling repos) with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro). Triage every hit with Phase 4.
6. **Ship the rule with the report**, with metadata, so the team can add it to CI.

Test file example:

```python
from flask import request

def search(cur):
    # ruleid: py-sqli-taint
    cur.execute("SELECT * FROM users WHERE email = '%s'" % request.args.get("email"))

def search_fixed(cur):
    # ok: py-sqli-taint
    cur.execute("SELECT * FROM users WHERE email = %s", (request.args.get("email"),))

def constant(cur):
    # ok: py-sqli-taint
    cur.execute("SELECT * FROM users WHERE active = %s" % "1")
```

## Rule-writing cheat sheet

| Need | Syntax |
|---|---|
| AND / OR / NOT | `patterns:` / `pattern-either:` / `pattern-not:` |
| Context | `pattern-inside:` / `pattern-not-inside:` |
| Any arguments, statements | `...`; bind a sequence with `$...ARGS` |
| Same value twice | Reuse a metavariable name (`$X ... $X`) |
| Anywhere inside an expression | `<... $X ...>` |
| Type filter | Typed metavariables, e.g. Go `($R : *http.Request)`, Java `(java.util.logging.Logger $L)`; or `metavariable-type` |
| Constrain a metavariable | `metavariable-regex`, `metavariable-pattern` (can switch `language:`), `metavariable-comparison`, `metavariable-analysis` (`entropy`, `redos`) |
| Narrow the reported region | `focus-metavariable:` |
| Taint | `mode: taint`, `pattern-sources`, `pattern-sanitizers`, `pattern-sinks`, `pattern-propagators` (`from:`/`to:`; Pro in current docs) |
| Multi-step taint | `label:` on sources, `requires:` (Boolean formula) on sources and sinks |
| Noise control | `options: taint_assume_safe_numbers: true`, `taint_assume_safe_booleans: true` |
| Paths | `paths: include: / exclude:` |
| Autofix | `fix:` (template) or `fix-regex:`; tested with `<rule>.fixed.<ext>` |
| Suppression (in your own code) | `// nosemgrep: rule-id` with a reason |

- Use `severity: ERROR`, `WARNING` or `INFO`, which work on both engines. Newer Semgrep also accepts `CRITICAL`, `HIGH`, `MEDIUM` and `LOW`.
- Avoid experimental features in rules you hand over: the `match:` syntax and join mode (needs login). Extract mode was removed in Semgrep 1.65.0.
- Metadata for every security rule: `category: security`, `cwe`, `owasp`, `confidence`, `likelihood`, `impact`, `subcategory` (`vuln` / `audit`), `references`.

## Example rules (original; validate and test before use)

All nine rules below parse with Semgrep 1.189.0. `py-sqli-taint`, `go-ssrf-taint`, `go-insecure-skip-verify`, `express-cmdi-taint`, `py-remote-pickle-labels` and `py-redos-literal` also passed `semgrep --test` against small `ruleid:`/`ok:` test files. Test them again against real code from the project before relying on them.

**SQL injection, Python (taint)**

```yaml
rules:
- id: py-sqli-taint
  mode: taint
  languages: [python]
  severity: ERROR
  message: User-controlled data reaches the SQL text of $CUR.execute(); pass values as parameters.
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern-either:
        - pattern: flask.request.$ATTR
        - pattern: $REQ.GET
        - pattern: $REQ.POST
        - pattern: $REQ.body
  pattern-sanitizers:
    - pattern-either:
        - pattern: int(...)
        - pattern: uuid.UUID(...)
  pattern-sinks:
    - patterns:
        - pattern: $CUR.execute($Q, ...)
        - focus-metavariable: $Q
  metadata:
    category: security
    cwe: ["CWE-89"]
    owasp: ["A05:2025 - Injection"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: HIGH
    impact: HIGH
```

**Command injection, Node/Express (taint)**

```yaml
rules:
- id: express-cmdi-taint
  mode: taint
  languages: [javascript, typescript]
  severity: ERROR
  message: Request data flows into a shell command.
  pattern-sources:
    - pattern-either:
        - pattern: $REQ.query
        - pattern: $REQ.body
        - pattern: $REQ.params
        - pattern: $REQ.headers
  pattern-sinks:
    - patterns:
        - pattern-either:
            - pattern: $CP.exec($CMD, ...)
            - pattern: $CP.execSync($CMD, ...)
            - pattern: '$CP.spawn($CMD, ..., {..., shell: true, ...})'
        - focus-metavariable: $CMD
  metadata: {category: security, cwe: ["CWE-78"], subcategory: [vuln], confidence: MEDIUM, likelihood: HIGH, impact: HIGH}
```

**SSRF, Go (typed metavariables)**

```yaml
rules:
- id: go-ssrf-taint
  mode: taint
  languages: [go]
  severity: ERROR
  message: Request-controlled URL used for an outbound HTTP request.
  pattern-sources:
    - pattern-either:
        - pattern: '($R : *http.Request).URL.Query().Get(...)'
        - pattern: '($R : *http.Request).FormValue(...)'
  pattern-sinks:
    - patterns:
        - pattern-either:
            - pattern: http.Get($URL)
            - pattern: http.Post($URL, ...)
            - pattern: http.NewRequest($M, $URL, ...)
            - pattern: http.NewRequestWithContext($CTX, $M, $URL, ...)
        - focus-metavariable: $URL
  metadata: {category: security, cwe: ["CWE-918"], subcategory: [vuln], confidence: MEDIUM, likelihood: MEDIUM, impact: HIGH}
```

**Multi-step deserialisation with labels (user URL → fetched body → unpickle)**

```yaml
rules:
- id: py-remote-pickle-labels
  mode: taint
  languages: [python]
  severity: ERROR
  message: Attacker-chosen URL is fetched and its body is deserialised.
  pattern-sources:
    - label: USER
      pattern: flask.request.$ATTR
    - label: REMOTE
      requires: USER
      pattern-either:
        - pattern: requests.get(...).content
        - pattern: requests.get(...).text
        - pattern: urllib.request.urlopen(...).read()
  pattern-sinks:
    - requires: REMOTE or USER
      pattern-either:
        - pattern: pickle.loads(...)
        - pattern: yaml.load(...)
  metadata: {category: security, cwe: ["CWE-502"], subcategory: [vuln], confidence: MEDIUM, likelihood: MEDIUM, impact: HIGH}
```

**TLS verification disabled, Go (search)**

```yaml
rules:
- id: go-insecure-skip-verify
  languages: [go]
  severity: ERROR
  message: tls.Config disables certificate verification.
  pattern-either:
    - pattern: "tls.Config{..., InsecureSkipVerify: true, ...}"
    - pattern: $CFG.InsecureSkipVerify = true
  metadata: {category: security, cwe: ["CWE-295"], owasp: ["A04:2025 - Cryptographic Failures"], subcategory: [vuln], confidence: HIGH, likelihood: MEDIUM, impact: HIGH}
```

**Weak randomness in security-sensitive functions, Python**

```yaml
rules:
- id: py-insecure-random-for-secret
  languages: [python]
  severity: WARNING
  message: random.$F used inside $FN, which looks security-sensitive; use the secrets module.
  patterns:
    - pattern-inside: |
        def $FN(...):
            ...
    - metavariable-regex:
        metavariable: $FN
        regex: (?i).*(token|secret|password|otp|nonce|salt|key|reset).*
    - pattern: random.$F(...)
  metadata: {category: security, cwe: ["CWE-338"], subcategory: [audit], confidence: MEDIUM, likelihood: MEDIUM, impact: MEDIUM}
```

**High-entropy literal in a secret-named variable**

```yaml
rules:
- id: hardcoded-secret-entropy
  languages: [python, javascript, typescript, ruby]
  severity: ERROR
  message: High-entropy literal assigned to $NAME.
  patterns:
    - pattern: $NAME = "$VAL"
    - metavariable-regex:
        metavariable: $NAME
        regex: (?i).*(secret|token|passw|api_?key|private_?key|access_?key).*
    - metavariable-analysis:
        analyzer: entropy
        metavariable: $VAL
  metadata: {category: security, cwe: ["CWE-798"], subcategory: [vuln], confidence: MEDIUM, likelihood: HIGH, impact: HIGH}
```

**ReDoS candidates (built-in analyzer)**

```yaml
rules:
- id: py-redos-literal
  languages: [python]
  severity: WARNING
  message: Regex $RE may backtrack catastrophically on crafted input.
  patterns:
    - pattern-either:
        - pattern: re.compile("$RE", ...)
        - pattern: re.$F("$RE", ...)
    - metavariable-analysis:
        analyzer: redos
        metavariable: $RE
  metadata: {category: security, cwe: ["CWE-1333"], subcategory: [audit], confidence: LOW, likelihood: LOW, impact: MEDIUM}
```

**Prototype pollution leads, JS (taint, audit)**

```yaml
rules:
- id: js-prototype-pollution-computed-write
  mode: taint
  languages: [javascript, typescript]
  severity: WARNING
  message: Request-controlled key used in a computed property write; check for __proto__/constructor/prototype filtering.
  pattern-sources:
    - pattern-either:
        - pattern: $REQ.body
        - pattern: $REQ.query
  pattern-sinks:
    - patterns:
        - pattern: $OBJ[$KEY] = $V
        - focus-metavariable: $KEY
  metadata: {category: security, cwe: ["CWE-1321"], subcategory: [audit], confidence: LOW, likelihood: LOW, impact: HIGH}
```

Add the project's key filter (e.g. a `BLOCKED.has($KEY)` check) as a sanitizer, using `by-side-effect: true` when it guards the code that follows.

## Language maturity and manual effort (Semgrep Code, as of 2026; verify)

| Languages | Status | What to do |
|---|---|---|
| Go, JavaScript/TypeScript, Python, Java, Kotlin, C#, PHP, Ruby, C/C++, Rust, Swift, Scala, Elixir | GA (cross-file dataflow in Pro for a subset, including C#, Go, Java, C/C++, JS/TS) | Tool pass is a strong first pass. Focus manual work on cross-function and cross-file flows, framework sources and authorization. |
| Apex | Beta | Expect parse gaps; review manually. |
| Dart/Flutter | Experimental | Treat as syntactic grep. Check the parse error rate first. Manual taint tracing is primary; few or no registry rules. |
| XML (Android manifests), YAML, Dockerfile, Bash, HTML and other config formats | Experimental / generic | Use `pattern-regex` or `generic` sweeps, and verify everything by hand. |

## Blind spots you must cover by hand

- Cross-function and cross-file flows in the free engine. Trace through helpers, services, DI containers and middleware.
- Framework sources and sinks missing from rules: decorator-injected parameters, ORM raw-query escape hatches, template filters (`|safe`, `v-html`, `dangerouslySetInnerHTML`), GraphQL/RPC resolvers.
- Project-specific sanitizers. Unknown validators cause false positives, and incomplete ones (unanchored regexes, `startsWith` path checks) cause false "safe" verdicts. Read every sanitizer you rely on.
- Aliasing, containers, callbacks and object identity.
- Guards on the path (no path sensitivity), and other paths to the same sink (one trace per finding).
- Unparsed, generated, minified or vendored code; files over the size limit; timeouts.
- Shallow types: typed metavariables are reliable mainly for locals and arguments, so type-filtered rules can under-match.
- Embedded languages: SQL in strings, shell in YAML/Dockerfiles, JS in HTML. Use `metavariable-pattern` with `language:` or review by hand.

## What to put in the report

For each tool-assisted finding: engine and version, rule ID (registry or yours), the dataflow trace, your verification evidence, and the final verdict. In the coverage section: rulesets used, engine mode (CE per-function, intrafile, interfile), files that didn't parse or were skipped, suppressions reviewed, and any custom rules written (attach them with their test files).
