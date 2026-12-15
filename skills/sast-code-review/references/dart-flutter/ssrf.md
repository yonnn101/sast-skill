# Server-side request forgery review for Dart/Flutter (CWE-918)

OWASP Top 10:2025 — A01 Broken Access Control (SSRF merged into A01). Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/ssrf.md`.

The server makes a request to a destination the attacker controls or influences: internal services, cloud metadata (`169.254.169.254`, `fd00:ec2::254`), localhost admin ports, or non-HTTP schemes such as `file://` and `gopher://`.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on server-side request forgery; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Dart/Flutter frameworks and libraries in use: read `pubspec.yaml`, `pubspec.lock`, and the platform folders (`android/`, `ios/`, `web/`) for native configuration.
2. Note which class-relevant libraries are present: `http`, `dio`, `dart:io` `HttpClient` — mainly in server-side Dart, or apps that fetch user-supplied URLs (link previews, image loaders) inside corporate networks.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Flutter screens receiving route arguments, deep-link handlers (`go_router`/`auto_route` routes, `app_links`/`uni_links` streams), push notification handlers, WebView JavaScript channels, platform channels (`MethodChannel`), background isolates, and on the server: shelf/dart_frog/serverpod route handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.dart' -g '!test/**' -g '!*.g.dart' -g '!*.freezed.dart' -g '!build/**' \
  -e 'http\.(get|post|read)\(\s*Uri\.parse\(' \
  -e 'dio\.(get|post|request|download)\(' \
  -e 'HttpClient\(\)\.(getUrl|openUrl)\(' \
  -e 'Uri\.parse\(\s*[a-zA-Z_]' \
  -e 'followRedirects|maxRedirects'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| Server-side `http.get(Uri.parse(userUrl))` | Attacker destination |
| `dio.download(userUrl, path)` | Fetch + file write |
| Link preview features fetching arbitrary URLs from the device on internal Wi-Fi | Device-side internal network probing |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep support for this language is *Experimental*: treat it as a syntactic grep, check the parse error rate first, and make manual tracing the primary method. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `dart analyze` with lints (`package:lints`, `flutter_lints`), MobSF on built APK/IPA (scans native config and binaries, not Dart source), `dart pub outdated` / OSV for dependencies. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: deep-link URIs and query parameters, route arguments, push payloads, WebView JavaScript channel messages, platform channel arguments, clipboard, files picked by the user, QR codes, API responses from servers the app doesn't fully trust, and on the server: `request.url.queryParameters`, `request.readAsString()`, headers, multipart bodies.
2. For server code, trace URLs from requests; for apps, check whether a backend fetches URLs on the app's behalf (review that backend too).
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Host allow-lists on `Uri.parse`; https only; redirects disabled (`followRedirects: false`); IP checks after `InternetAddress.lookup` on the server.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Backend proxy endpoints that the app calls with a `url` parameter.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Which parts of the URL (scheme, host, port, path) are user-controlled?
2. Is validation done on the resolved IP at connect time, or only on the hostname string?
3. Are redirects followed, and are they re-validated?
4. Which schemes does the client accept?
5. What is reachable from this server (metadata service, internal APIs, databases)?

Exploit illustration for the finding's scenario:

- `url=http://169.254.169.254/latest/meta-data/iam/security-credentials/` (AWS IMDSv1).
- `url=http://127.1:6379/` against internal Redis.
- `url=https://allowed.com.attacker.net/` against a weak suffix or prefix check.

Severity guide:

| Severity | When |
|---|---|
| Critical | Reaches cloud metadata credentials or internal admin APIs without authentication. |
| High | Authenticated SSRF into the internal network, or blind SSRF hitting state-changing services. |
| Medium | Limited to external hosts or strongly mitigated by infrastructure. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l dart .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-ssrf-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l dart <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-ssrf-variant
  languages: [dart]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request input or stored webhook URL
  pattern-sanitizers:
    - pattern: SANITIZER       # the allow-list or IP-check helper
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the HTTP client or connect call, with the URL/host bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-918"]
    owasp: ["A01:2025 - Broken Access Control"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```dart
final u = Uri.parse(userUrl);
if (u.scheme != 'https' || !allowedHosts.contains(u.host)) throw ArgumentError('blocked');
final addrs = await InternetAddress.lookup(u.host);
if (addrs.any((a) => a.isLoopback || a.isLinkLocal || _isPrivate(a))) throw ArgumentError('blocked');
final res = await dio.getUri(u, options: Options(followRedirects: false));
```

Verify the fix:

1. Add a regression test (`flutter test` / `dart test` (widget tests, unit tests, `package:shelf` handler tests)) that sends the exploit input and asserts it is rejected or treated as data:

```dart
test('blocks internal URLs', () async {
  for (final u in ['http://127.0.0.1/', 'https://169.254.169.254/']) {
    expect(() => preview(u), throwsArgumentError);
  }
});
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-918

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
