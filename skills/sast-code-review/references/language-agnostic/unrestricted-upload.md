# Unrestricted file upload review — language-agnostic (CWE-434)

OWASP Top 10:2025 — nearest categories A06 Insecure Design and A01 Broken Access Control. Reference for the `sast-code-review` skill. If a language-specific reference exists (for example `references/go/unrestricted-upload.md`), prefer it.

Uploaded files are accepted, stored, processed or served without enough control over type, name, size, location and access, leading to code execution, stored XSS, file overwrite, parser exploits or denial of service.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on unrestricted file upload; report other issues separately or open the matching reference.
- Never assume an API is safe or unsafe from its name; read the language documentation or source for its actual behaviour.

## Phase 0 — Build the sink inventory for this language

Before searching, work out what the dangerous APIs are called in the target language and framework:

1. Identify the language, runtime version, web/app framework and key libraries from the build and dependency files.
2. For each API category below, find the concrete functions, methods or constructs in this language and its libraries. Use the standard library docs, the framework's security docs and the libraries actually installed.
3. For each one, record its *safe* alternative (the parameterised, escaped, allow-listed or validated form).
4. Write the inventory down (a short table: category, unsafe API, safe API); it drives Phase 2.

API categories to map:

- Multipart/upload handling APIs and their size limits.
- Content-type detection libraries (magic bytes).
- Storage APIs (local disk, object storage, pre-signed URLs).
- How stored files are served (static handlers, download endpoints).

How the same class looks in languages with dedicated references (use as analogies):

- Flask `secure_filename`; multer `limits`/`fileFilter`; Go `http.MaxBytesReader` + `http.DetectContentType`; Laravel `mimes:`/`max:`; Rails ActiveStorage validations.

## Phase 1 — Scope

1. Identify the frameworks, libraries and their versions in use.
2. List the entry points that receive external input: HTTP handlers and routes, RPC methods, message consumers, scheduled jobs, CLI arguments, file and archive parsers, webhooks, deep links and IPC.
3. Decide what counts as attacker-controlled in this application, including data that users wrote earlier and the app reads back.

## Phase 2 — Find candidate sinks

1. Search the codebase for every unsafe API in your Phase 0 inventory (use `rg -n` or the editor's search; exclude vendored, generated and build output).
2. Also search for these language-neutral keywords, which often sit near this class: `upload`, `multipart`, `file`, `filename`, `content-type`, `mime`, `presign`, `attachment`, `storage`.
3. Check whether Semgrep/Opengrep supports the language (supported-languages page; `semgrep --dump-ast -l <language> file` parses a sample). If it does, run `semgrep scan --metrics off --config p/default --config p/secrets --dataflow-traces --json -o semgrep.json .` (or `opengrep scan ... --taint-intrafile`), read the `errors` section first, and treat results as leads. If it doesn't, `generic` mode and `pattern-regex` rules still give syntactic sweeps. Other multi-language scanners (CodeQL, commercial SAST) can help too.
4. List project wrappers around the sinks and treat their callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Follow each upload from entry point to storage, processing and serving.
2. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
3. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
4. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
5. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
6. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
7. Follow values across functions and files; note parsing, casting, encoding, validation and storage at each hop.
8. Trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Server-side extension allow-list plus content sniffing, generated names, non-executable private storage, forced download headers or separate domain, size limits, per-user access checks.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

- Double extensions and server-config files (`.htaccess`).
- Polyglots.
- Pre-signed URLs without conditions.
- Image/document parsers on untrusted files.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

1. Is the type checked server-side by extension allow-list and content, ignoring the client's Content-Type?
2. Is the stored name generated by the server, and is the location outside the web root and non-executable?
3. How is the file served back (inline vs attachment, Content-Type, nosniff, origin)?
4. Are body, file, count and decompressed-size limits enforced?
5. Who can read or overwrite each stored file?

Exploit illustration:

- Upload `shell.php` (or `.jsp`, `.aspx`) into an executable directory.
- Upload `x.svg` or `x.html` containing script, served inline from the app origin.
- Upload named `../../app/config.yml`.

Severity guide:

| Severity | When |
|---|---|
| Critical | Uploaded file can execute on the server. |
| High | Stored XSS via served uploads, overwrite of application files, or cross-tenant access. |
| Medium | Denial of service through size or decompression; missing type checks without a shown execution path. |

Group findings by root cause, and record confirmed safe idioms in the repo's review memory.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l <language> .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-unrestricted-upload-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l <language> <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-unrestricted-upload-variant
  languages: [LANGUAGE]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # the upload save/store call that uses the client filename or content type
    - pattern-not-inside: SAFE # calls preceded by your project's validation helper
  metadata:
    category: security
    cwe: ["CWE-434"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit. Replace `LANGUAGE` with the Semgrep language ID, or use `generic` with `pattern-regex` when the language isn't supported.

## Phase 8 — Fix and verify

Fix pattern (pseudocode; translate into the target language using the safe APIs from your Phase 0 inventory):

```text
limit_request_size(10 MB)
kind = sniff_content_type(first_bytes(file))
if kind not in {"image/png", "image/jpeg", "application/pdf"}: reject(415)
store(private_bucket, key=random_uuid() + extension_for(kind), owner=current_user)
serve_with(headers={"Content-Disposition": "attachment", "X-Content-Type-Options": "nosniff"})
```

- Re-encode images; rasterise or sanitise SVG; scan files shared between users.

Verify the fix:

1. Add a regression test in the project's test framework that sends the exploit input and asserts it is rejected or treated as data.
2. Re-run the Phase 2 searches, any scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink.

## Finding template

```markdown
### [SEVERITY] Title — CWE-434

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
