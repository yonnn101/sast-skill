# Disabled TLS verification and cleartext transport review for PHP (CWE-295, CWE-297, CWE-319)

OWASP Top 10:2025 — A04 Cryptographic Failures. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/tls-verification-disabled.md`.

Certificate chain or hostname validation is turned off or replaced with a permissive check, or sensitive data travels over plain HTTP, letting a network attacker read or change traffic.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on disabled TLS verification and cleartext transport; report other issues separately or open the matching reference.
- "Only for development" is a claim to verify: check build tags, profiles and environment flags, and whether they can be on in production.

## Phase 1 — Scope

1. Identify the PHP frameworks and libraries in use: read `composer.json`, `composer.lock` and the PHP version (`php -v`, `composer.json` `require.php`).
2. Note which class-relevant libraries are present: cURL, Guzzle (`verify`), Laravel `Http::withoutVerifying`, stream contexts, Symfony HttpClient, PDO MySQL SSL options.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Laravel routes and controllers, Symfony controllers, WordPress hooks (`add_action`, `wp_ajax_*`, `wp_ajax_nopriv_*`, REST routes via `register_rest_route`), plain `.php` files reachable over HTTP, queue jobs, Artisan/console commands, cron scripts.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{php,phtml,inc,twig,blade.php}' -g '!vendor/**' -g '!tests/**' \
  -e 'CURLOPT_SSL_VERIFYPEER\s*(=>|,)\s*(false|0)' \
  -e 'CURLOPT_SSL_VERIFYHOST\s*(=>|,)\s*(false|0|1)\b' \
  -e '["\x27]verify["\x27]\s*=>\s*false|withoutVerifying\(\)' \
  -e 'verify_peer(_name)?["\x27]\s*=>\s*false' \
  -e 'MYSQL_ATTR_SSL_VERIFY_SERVER_CERT\s*=>\s*false|["\x27]http://'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `CURLOPT_SSL_VERIFYPEER => false`, `CURLOPT_SSL_VERIFYHOST => 0` | No validation |
| Guzzle `'verify' => false`, Laravel `Http::withoutVerifying()` | No validation |
| Stream context `'verify_peer' => false` | No validation |
| PDO MySQL `MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => false` | DB MITM |
| `http://` API endpoints | Cleartext |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/php --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/php --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: Psalm with taint analysis (`--taint-analysis`), PHPStan security rules, `composer audit`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER` (headers, `REQUEST_URI`, `PHP_SELF`), `php://input`, Laravel `$request->input()/query()/all()/file()/header()`, Symfony `$request->query/request/headers/cookies/files`, WordPress `$_GET`/`$_POST` and REST `$request->get_param()`.
2. Check env gating (`APP_ENV`, `WP_DEBUG`) for each insecure setting.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `CURLOPT_CAINFO`/Guzzle `'verify' => '/path/ca.pem'` with verification on.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- WordPress `sslverify => false` in `wp_remote_*` args.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Can the insecure code path run in production builds or configurations?
2. What data travels over the affected connection (credentials, tokens, payments, PII)?
3. Does a custom check add to the default validation, or replace it?

Exploit illustration for the finding's scenario:

- A man-in-the-middle on public Wi-Fi presents a self-signed certificate; the client accepts it and leaks the bearer token.

Severity guide:

| Severity | When |
|---|---|
| High | Production paths carrying credentials, tokens, payments or PII with validation disabled; mobile apps accepting any certificate. |
| Medium | Internal traffic on semi-trusted networks; hostname-only bypass. |
| Low | Limited to dev tooling that cannot ship (hardening). |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l php .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-tls-verification-disabled-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l php <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-tls-verification-disabled-variant
  languages: [php]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # the setting that disables verification (flag, callback returning true)
    - pattern-not-inside: SAFE # test-only code via `paths: exclude`
  metadata:
    category: security
    cwe: ["CWE-295"]
    owasp: ["A04:2025 - Cryptographic Failures"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```php
$client = new GuzzleHttp\Client(['verify' => '/etc/ssl/internal-ca.pem', 'timeout' => 10]);
```

Verify the fix:

1. Add a regression test (PHPUnit or Pest with Laravel/Symfony HTTP test helpers) that sends the exploit input and asserts it is rejected or treated as data:

```php
public function test_client_rejects_bad_cert(): void
{
    $this->expectException(GuzzleHttp\Exception\ConnectException::class);
    api_client()->get('https://self-signed.badssl.com/');
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-295, CWE-297, CWE-319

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
