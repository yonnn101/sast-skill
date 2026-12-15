# Path traversal, zip-slip and file inclusion review for PHP (CWE-22, CWE-23, CWE-73, CWE-98)

OWASP Top 10:2025 — A01 Broken Access Control. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/path-traversal.md`.

User input (a filename, path segment, archive entry name or URL path) escapes the intended directory with `../`, an absolute path, a drive letter or a symlink, letting attackers read, overwrite or include arbitrary files.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on path traversal, zip-slip and file inclusion; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the PHP frameworks and libraries in use: read `composer.json`, `composer.lock` and the PHP version (`php -v`, `composer.json` `require.php`).
2. Note which class-relevant libraries are present: `file_get_contents`, `fopen`, `readfile`, `file_put_contents`, `unlink`, `include`, Laravel `Storage`/`response()->download`, `ZipArchive`, `PharData`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Laravel routes and controllers, Symfony controllers, WordPress hooks (`add_action`, `wp_ajax_*`, `wp_ajax_nopriv_*`, REST routes via `register_rest_route`), plain `.php` files reachable over HTTP, queue jobs, Artisan/console commands, cron scripts.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{php,phtml,inc,twig,blade.php}' -g '!vendor/**' -g '!tests/**' \
  -e '(file_get_contents|fopen|readfile|file|file_put_contents|unlink|copy|rename|opendir|scandir)\(\s*[^)]*\$' \
  -e '(include|require)(_once)?\s*\(?\s*[^;]*\$' \
  -e 'response\(\)->(download|file)\(|Storage::(get|download|path)\(' \
  -e 'ZipArchive|extractTo\(|PharData' \
  -e 'phar://'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `file_get_contents($dir . $_GET['f'])`, `readfile`, `fopen` | Arbitrary read (and URL wrappers) |
| `include($_GET['page'] . '.php')` | LFI/RFI |
| `unlink($dir . $name)`, `file_put_contents($dir . $name, ...)` | Arbitrary delete/write |
| `ZipArchive::extractTo` on untrusted archives (check PHP version) | Zip-slip on old versions |
| `phar://` paths passed to file functions | Deserialization on PHP < 8 |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/php --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/php --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: Psalm with taint analysis (`--taint-analysis`), PHPStan security rules, `composer audit`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER` (headers, `REQUEST_URI`, `PHP_SELF`), `php://input`, Laravel `$request->input()/query()/all()/file()/header()`, Symfony `$request->query/request/headers/cookies/files`, WordPress `$_GET`/`$_POST` and REST `$request->get_param()`.
2. Trace path parts and check for wrappers (`php://`, `phar://`, `data://`, `http://`).
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `basename($name)` plus a fixed directory; `realpath()` then a prefix check with a trailing `/`; Laravel `Storage` disks with sanitised names; include paths from an allow-list.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `realpath` returning `false` for missing files and the check comparing `false`.
- Null-byte truncation on very old PHP (< 5.3.4).
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Which part of the path is user-controlled, and can it be absolute or contain `..`?
2. Is the *resolved* path checked to be inside the base directory, with a trailing separator, before use?
3. Is the check done after all decoding and normalisation?
4. Can symlinks inside the base point outside it?
5. Is the operation a read, a write, a delete or an include?

Exploit illustration for the finding's scenario:

- Read: `?file=../../../../etc/passwd`, `?file=/etc/passwd`, `?file=..%2f..%2f.env`.
- Write: an upload named `../../app/static/x.js`; an archive entry `../../../../home/app/.ssh/authorized_keys`.

Severity guide:

| Severity | When |
|---|---|
| Critical | Arbitrary file write leading to code execution, or unauthenticated read of secrets. |
| High | Authenticated arbitrary file read, or file inclusion. |
| Medium | Traversal limited to non-sensitive directories. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l php .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-path-traversal-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l php <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-path-traversal-variant
  languages: [php]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request input, upload filename or archive entry name
  pattern-sanitizers:
    - pattern: SANITIZER       # the containment check helper
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the file-system call, with the path bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-22"]
    owasp: ["A01:2025 - Broken Access Control"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```php
$base = realpath('/srv/data') . DIRECTORY_SEPARATOR;
$full = realpath($base . $name);
if ($full === false || strncmp($full, $base, strlen($base)) !== 0) { http_response_code(400); exit; }
readfile($full);
// Includes: allow-list
$pages = ['home' => 'home.php', 'about' => 'about.php'];
include __DIR__ . '/pages/' . ($pages[$_GET['p'] ?? ''] ?? 'home.php');
```

Verify the fix:

1. Add a regression test (PHPUnit or Pest with Laravel/Symfony HTTP test helpers) that sends the exploit input and asserts it is rejected or treated as data:

```php
public function test_download_rejects_traversal(): void
{
    $this->get('/download?name=' . urlencode('../../etc/passwd'))->assertStatus(400);
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-22, CWE-23, CWE-73, CWE-98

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
