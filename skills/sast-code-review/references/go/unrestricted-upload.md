# Unrestricted file upload review for Go (CWE-434)

OWASP Top 10:2025 — nearest categories A06 Insecure Design and A01 Broken Access Control. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/unrestricted-upload.md`.

Uploaded files are accepted, stored, processed or served without enough control over type, name, size, location and access, leading to code execution, stored XSS, file overwrite, parser exploits or denial of service.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on unrestricted file upload; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Go frameworks and libraries in use: read `go.mod` and `go.sum`.
2. Note which class-relevant libraries are present: `mime/multipart`, `r.FormFile`, Gin `c.FormFile`/`c.SaveUploadedFile`, Echo `c.FormFile`, object storage SDKs (S3 pre-signed URLs).
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `http.HandleFunc`/`mux.Handle` handlers, Gin/Echo/Fiber/chi routes, gRPC service methods, message consumers (Kafka, NATS, RabbitMQ), cron jobs, `os.Args`/`flag` CLI input.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.go' -g '!*_test.go' \
  -e 'FormFile\(|MultipartForm|ParseMultipartForm\(' \
  -e 'SaveUploadedFile\(' \
  -e '\.Filename' \
  -e 'PresignPutObject|PresignedPutObject|presign'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `os.Create(filepath.Join(dir, hdr.Filename))` / `c.SaveUploadedFile(f, dir+f.Filename)` | Client-chosen name and path |
| `r.ParseMultipartForm(maxMemory)` | Limits memory only; extra data spills to disk, so total size is unbounded |
| `hdr.Header.Get("Content-Type")` used for validation | Client-controlled |
| Pre-signed PUT URLs without content-type/length conditions | Client uploads any type or size |
| `http.ServeFile` of uploads from the app origin | Inline HTML/SVG becomes stored XSS |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/golang --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/golang --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `gosec ./...`, CodeQL for Go, `govulncheck ./...` for vulnerable dependencies. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `r.URL.Query()`, `r.FormValue`, `r.PostForm`, `r.Header`, `r.Cookie`, `r.Body` decoded with `json.NewDecoder`, `mux.Vars`/`chi.URLParam`, Gin `c.Query`/`c.Param`/`c.PostForm`/`c.ShouldBind*`/`c.GetHeader`, Echo `c.QueryParam`/`c.Param`/`c.Bind`, Fiber `c.Query`/`c.Params`/`c.BodyParser`, gRPC request messages, message payloads, `os.Getenv` where attackers can influence it.
2. Follow each upload from the handler to storage, any processing (image decode, unzip), and the endpoint that serves it.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `http.MaxBytesReader` on the body; `http.DetectContentType` on the first 512 bytes against an allow-list; server-generated names; storage outside served paths; serving with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Image decoding of huge dimensions (`image.DecodeConfig` first to cap width x height).
- Zip uploads extracted without size, count and path checks.
- Per-tenant access checks missing on the download endpoint.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Is the type checked server-side by extension allow-list and content, ignoring the client's Content-Type?
2. Is the stored name generated by the server, and is the location outside the web root and non-executable?
3. How is the file served back (inline vs attachment, Content-Type, nosniff, origin)?
4. Are body, file, count and decompressed-size limits enforced?
5. Who can read or overwrite each stored file?

Exploit illustration for the finding's scenario:

- Upload `shell.php` (or `.jsp`, `.aspx`) into an executable directory.
- Upload `x.svg` or `x.html` containing script, served inline from the app origin.
- Upload named `../../app/config.yml`.

Severity guide:

| Severity | When |
|---|---|
| Critical | Uploaded file can execute on the server. |
| High | Stored XSS via served uploads, overwrite of application files, or cross-tenant access. |
| Medium | Denial of service through size or decompression; missing type checks without a shown execution path. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l go .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-unrestricted-upload-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l go <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-unrestricted-upload-variant
  languages: [go]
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

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```go
r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
file, _, err := r.FormFile("file")
if err != nil { http.Error(w, "too large or missing", 400); return }
defer file.Close()
head := make([]byte, 512)
n, _ := io.ReadFull(file, head)
ext, ok := map[string]string{"image/png": ".png", "image/jpeg": ".jpg", "application/pdf": ".pdf"}[http.DetectContentType(head[:n])]
if !ok { http.Error(w, "unsupported type", 415); return }
name := uuid.NewString() + ext
// write head[:n] + rest of file to storage under name; record owner ID
```

Verify the fix:

1. Add a regression test (`go test` with `net/http/httptest`) that sends the exploit input and asserts it is rejected or treated as data:

```go
func TestUploadRejectsHTML(t *testing.T) {
    body, ct := multipartBody(t, "file", "x.png", []byte("<html><script>alert(1)</script>"))
    rec := httptest.NewRecorder()
    router.ServeHTTP(rec, withCT(httptest.NewRequest("POST", "/upload", body), ct))
    if rec.Code != http.StatusUnsupportedMediaType { t.Fatalf("got %d", rec.Code) }
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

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
