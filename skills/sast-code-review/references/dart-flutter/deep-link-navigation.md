# Unsafe deep-link navigation and URL launching review for Dart/Flutter (CWE-601)

OWASP Top 10:2025 — A01 Broken Access Control. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/open-redirect.md`.

Deep links and server data decide where the app navigates or which URL it opens. Without checks, attackers can open sensitive screens with pre-filled data, launch `javascript:`/`file:`/custom schemes, open attacker pages in WebViews, or bounce OAuth flows to their own app.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on open redirect; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Dart/Flutter frameworks and libraries in use: read `pubspec.yaml`, `pubspec.lock`, and the platform folders (`android/`, `ios/`, `web/`) for native configuration.
2. Note which class-relevant libraries are present: `go_router`, `auto_route`, `Navigator`, `app_links`/`uni_links`, `url_launcher`, `flutter_custom_tabs`, OAuth packages (`flutter_appauth`).
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Flutter screens receiving route arguments, deep-link handlers (`go_router`/`auto_route` routes, `app_links`/`uni_links` streams), push notification handlers, WebView JavaScript channels, platform channels (`MethodChannel`), background isolates, and on the server: shelf/dart_frog/serverpod route handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.dart' -g '!test/**' -g '!*.g.dart' -g '!*.freezed.dart' -g '!build/**' \
  -e 'launchUrl\(|launchUrlString\(|launch\(' \
  -e 'context\.(go|push)\(\s*[a-zA-Z_]|GoRouter\(|redirect:' \
  -e 'uriLinkStream|getInitialLink|AppLinks\(\)' \
  -e 'Navigator\.(pushNamed|push)\(' \
  -e 'redirectUrl|callbackUrlScheme'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `launchUrl(Uri.parse(param))` | Opens any scheme (`javascript:`, `file:`, `intent:`, other apps) |
| `context.go(deepLink.queryParameters['next']!)` | Navigation to arbitrary routes |
| Deep-link routes that perform actions (transfer, delete, change email) on open | Actions without user confirmation |
| OAuth redirect via a custom scheme without PKCE | Code interception by another app |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep support for this language is *Experimental*: treat it as a syntactic grep, check the parse error rate first, and make manual tracing the primary method. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `dart analyze` with lints (`package:lints`, `flutter_lints`), MobSF on built APK/IPA (scans native config and binaries, not Dart source), `dart pub outdated` / OSV for dependencies. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: deep-link URIs and query parameters, route arguments, push payloads, WebView JavaScript channel messages, platform channel arguments, clipboard, files picked by the user, QR codes, API responses from servers the app doesn't fully trust, and on the server: `request.url.queryParameters`, `request.readAsString()`, headers, multipart bodies.
2. List every route reachable from a deep link and what it does on open.
3. Trace URL parameters into `launchUrl`, `go`/`push` and WebViews.
4. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
5. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
6. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
7. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
8. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
9. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
10. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Route allow-lists in `GoRouter.redirect`; scheme allow-lists (`https`, `mailto`) before `launchUrl`; confirmation screens and re-authentication for sensitive actions; App Links/Universal Links with verified domains; PKCE for OAuth.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Deep links bypassing the auth guard because `redirect` only runs for in-app navigation in some router setups.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Is the target taken from a parameter, header, deep link or stored value?
2. Is it parsed with the same parser the browser or client will use, then checked against an exact origin allow-list or a strict relative-path rule?
3. Do any tokens or codes travel with the redirect?
4. Can the target use `javascript:` or `data:` schemes?

Exploit illustration for the finding's scenario:

- `myapp://pay?to=attacker&amount=1000` opens a pre-filled payment screen with a single tap to confirm.
- `myapp://open?url=javascript:...` passed to `launchUrl`.

Severity guide:

| Severity | When |
|---|---|
| High | Chained with OAuth/SSO to steal codes or tokens, or leads to `javascript:` execution. |
| Medium | Unauthenticated open redirect on the main domain in login flows. |
| Low | Needs unusual interaction or a low-trust domain. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l dart .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-open-redirect-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l dart <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-open-redirect-variant
  languages: [dart]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request parameter, header or deep link
  pattern-sanitizers:
    - pattern: SANITIZER       # the safe-next / local-URL helper
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the redirect/navigation call, with the target bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-601"]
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
Future<void> safeLaunch(String raw) async {
  final u = Uri.tryParse(raw);
  if (u == null || !(u.scheme == 'https' || u.scheme == 'mailto')) return;
  await launchUrl(u, mode: LaunchMode.externalApplication);
}

final router = GoRouter(
  redirect: (context, state) {
    final loggedIn = auth.isLoggedIn;
    if (!loggedIn && state.matchedLocation != '/login') return '/login';
    if (!allowedDeepLinkRoutes.contains(state.matchedLocation)) return '/';
    return null;
  },
  routes: [...],
);
```

Verify the fix:

1. Add a regression test (`flutter test` / `dart test` (widget tests, unit tests, `package:shelf` handler tests)) that sends the exploit input and asserts it is rejected or treated as data:

```dart
test('safeLaunch ignores dangerous schemes', () async {
  for (final u in ['javascript:alert(1)', 'file:///etc/hosts', 'intent://x']) {
    await safeLaunch(u);
    verifyNever(() => launcher.launchUrl(any()));
  }
});
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-601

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
