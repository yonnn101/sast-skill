# Unsafe deserialization review for C#/.NET (CWE-502)

OWASP Top 10:2025 — A08 Software or Data Integrity Failures. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/unsafe-deserialization.md`.

Untrusted bytes are decoded by a deserializer that can instantiate arbitrary types or run code, often leading to remote code execution through gadget chains, or to denial of service.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on unsafe deserialization; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the C#/.NET frameworks and libraries in use: read `*.csproj`, `Directory.Packages.props`, `packages.lock.json` and `global.json`.
2. Note which class-relevant libraries are present: `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, Json.NET, `JavaScriptSerializer`, `DataContractSerializer`, `XmlSerializer`, MessagePack-CSharp.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: MVC/API controllers and actions, minimal API `MapGet/MapPost` handlers, Razor Pages handlers, Blazor components, SignalR hubs, gRPC services, Azure Functions, hosted/background services consuming queues, WCF services.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{cs,cshtml,razor,config,json}' -g '!*Tests*/**' -g '!bin/**' -g '!obj/**' \
  -e 'BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter' \
  -e 'TypeNameHandling\.(All|Auto|Objects|Arrays)' \
  -e 'JavaScriptSerializer\(\s*new SimpleTypeResolver' \
  -e 'new XmlSerializer\(\s*Type\.GetType|new DataContractSerializer\(\s*Type\.GetType' \
  -e 'MessagePackSerializer.*Typeless|EnableViewStateMac\s*=\s*"?false'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `BinaryFormatter.Deserialize` (removed from .NET 9; still in .NET Framework apps) | RCE gadgets |
| Json.NET `TypeNameHandling` other than `None` | Input chooses the type (`$type`) |
| `JavaScriptSerializer(new SimpleTypeResolver())` | Type from input |
| `XmlSerializer`/`DataContractSerializer` with a type taken from input | Arbitrary types |
| MessagePack `Typeless`; ViewState without MAC | Gadgets |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/csharp --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/csharp --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: CodeQL for C#, Roslyn security analyzers (`Microsoft.CodeAnalysis.NetAnalyzers` CA2100/CA3075/CA5350 etc., Security Code Scan), `dotnet list package --vulnerable`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `[FromQuery]`, `[FromRoute]`, `[FromBody]`, `[FromForm]`, `[FromHeader]`, `HttpContext.Request.Query/Form/Headers/Cookies/Body`, model-bound parameters, `IFormFile`, SignalR hub method arguments, queue messages.
2. Trace serialized data sources: cookies, ViewState, queues, caches.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `System.Text.Json` into concrete types; Json.NET `TypeNameHandling.None` or a strict `ISerializationBinder`; polymorphism through `[JsonDerivedType]` discriminators.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Leaked `machineKey` values enabling ViewState attacks.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Where do the bytes really come from (cookies, hidden fields, queues, caches, uploads, model files)?
2. Can the input choose which type is instantiated?
3. Is there a type allow-list, a safe loader, or integrity protection with a secret key that is not exposed?
4. Are known gadget libraries present on the classpath or in dependencies?

Exploit illustration for the finding's scenario:

- A crafted serialized object whose deserialization triggers a gadget chain that runs a command.
- A JSON payload with a type discriminator (`$type`, `@class`) naming a dangerous class.

Severity guide:

| Severity | When |
|---|---|
| Critical | Untrusted input reaches a native deserializer with gadgets available, giving RCE. |
| High | Reachable after authentication, or gadget availability unconfirmed. |
| Medium | Denial of service only, or integrity-protected data with an unexposed key. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l csharp .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-unsafe-deserialization-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l csharp <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-unsafe-deserialization-variant
  languages: [csharp]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # cookie, request body, queue message or fetched bytes
  pattern-sanitizers:
    - pattern: SANITIZER       # schema validation into a concrete type
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the deserializer call, with the bytes bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-502"]
    owasp: ["A08:2025 - Software or Data Integrity Failures"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```csharp
var order = JsonSerializer.Deserialize<OrderRequest>(body, new JsonSerializerOptions { MaxDepth = 32 });
// Json.NET
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
// Polymorphism with an allow-list
[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(Created), "created")]
public abstract record Event;
```

Verify the fix:

1. Add a regression test (xUnit or NUnit with `WebApplicationFactory<Program>`) that sends the exploit input and asserts it is rejected or treated as data:

```csharp
[Fact]
public void Decode_RejectsTypePayload()
{
    var json = "{\"$type\":\"System.Windows.Data.ObjectDataProvider, PresentationFramework\"}";
    Assert.ThrowsAny<Exception>(() => _codec.Decode(json));
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-502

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
