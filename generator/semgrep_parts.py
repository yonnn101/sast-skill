"""Semgrep/Opengrep-derived sections shared by the generated skills."""

TAINT = {"sqli", "cmdi", "codei", "xss", "path", "ssrf", "deser", "redirect", "logs",
         "protopoll", "formatstring", "deeplink"}

# Per-class hints for the rule skeleton: (source hint, sink hint, sanitizer hint) for taint,
# or (pattern hint, exclusion hint) for search mode.
HINTS = {
    "sqli": ("request input you traced in Phase 3", "the query call, with the SQL text bound to $ARG", "integer/UUID parsing, the project's own query builder"),
    "cmdi": ("request, file or message input", "the process/shell call, with the command or argument bound to $ARG", "the project's allow-list check"),
    "codei": ("request or stored template input", "the eval/compile/render-from-string call, with the code or template bound to $ARG", "an allow-list lookup"),
    "xss": ("request or stored user content", "the raw-HTML sink (escape hatch or raw response write), with the value bound to $ARG", "the HTML sanitizer or encoder"),
    "path": ("request input, upload filename or archive entry name", "the file-system call, with the path bound to $ARG", "the containment check helper"),
    "ssrf": ("request input or stored webhook URL", "the HTTP client or connect call, with the URL/host bound to $ARG", "the allow-list or IP-check helper"),
    "deser": ("cookie, request body, queue message or fetched bytes", "the deserializer call, with the bytes bound to $ARG", "schema validation into a concrete type"),
    "redirect": ("request parameter, header or deep link", "the redirect/navigation call, with the target bound to $ARG", "the safe-next / local-URL helper"),
    "logs": ("secret-bearing values (passwords, tokens, card numbers, Authorization headers)", "the logger or print call, with the logged value bound to $ARG", "the redaction helper"),
    "protopoll": ("request body or query object", "the computed property write or merge call, with the key/object bound to $ARG", "the key filter, as `by-side-effect: true` when it guards later code"),
    "formatstring": ("argv, network or file input", "the printf-family call, with the format argument bound to $ARG", "none: a literal format is the only fix"),
    "deeplink": ("deep-link URI or intent data", "navigation, URL launching or WebView loading, with the target bound to $ARG", "the route/scheme allow-list"),
    "upload": ("the upload save/store call that uses the client filename or content type", "calls preceded by your project's validation helper"),
    "xxe": ("the XML parser construction or parse call", "parsers configured with the hardening flags"),
    "crypto": ("the weak RNG, hash, cipher mode or JWT verify call", "uses in clearly non-security code (cache keys, ETags), via `pattern-not-inside`"),
    "tls": ("the setting that disables verification (flag, callback returning true)", "test-only code via `paths: exclude`"),
    "secrets": ("an assignment of a literal to a secret-named variable, with `metavariable-analysis: analyzer: entropy` on the value", "placeholder values via `metavariable-regex`"),
    "dos": ("a regex built from input, an unbounded read, or an uncapped limit (use `metavariable-analysis: analyzer: redos` for literal patterns)", "calls preceded by a length/size cap"),
    "bufoverflow": ("the unbounded copy (`strcpy($D, $S)`, `memcpy($D, $S, $N)`)", "calls preceded by a bounds check on `$N`, via `pattern-not-inside`"),
    "oobread": ("the read at an offset/length from input", "reads preceded by a bounds check"),
    "uaf": ("`free($P); ... <... $P ...>;` (use after free in the same function)", "`free($P); ... $P = NULL;`"),
    "intoverflow": ("allocation or index arithmetic on input-derived values (`malloc($A * $B)`)", "code using overflow-checked helpers"),
    "unsafe": ("`unsafe { ... }` blocks containing unchecked access (`get_unchecked`, `from_raw_parts`)", "blocks preceded by a bounds check or carrying a verified SAFETY comment"),
    "storage": ("the insecure store call (preferences/defaults/plain files) with a sensitive key name", "secure-storage APIs"),
    "ipc": ("the exported component or implicit intent (use `generic` or `xml` for manifests)", "components protected by a signature permission"),
    "webview": ("the dangerous WebView setting or bridge registration", "WebViews loading only constant trusted URLs"),
    "keystore": ("the biometric prompt without a crypto object, or a hard-coded key spec", "prompts bound to a key"),
}

MATURITY_NOTE = {
    "GA": "Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization.",
    "Experimental": "Semgrep support for this language is *Experimental*: treat it as a syntactic grep, check the parse error rate first, and make manual tracing the primary method.",
    "Mixed": "Support is mixed: GA for the code languages, Experimental for XML/plist configuration. Verify configuration findings by hand.",
}


def rule_skeleton(key, meta, lang_ids):
    langs = ", ".join(lang_ids)
    cwe = meta["cwe"].split(",")[0].strip()
    import re
    m = re.search(r"OWASP Top 10:2025 — (A\d\d) ([^(;]+?)(?: \(|$)", meta["owasp"])
    owasp_line = f'    owasp: ["{m.group(1)}:2025 - {m.group(2).strip()}"]\n' if m else ""
    h = HINTS[key]
    if key in TAINT:
        body = f"""  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # {h[0]}
  pattern-sanitizers:
    - pattern: SANITIZER       # {h[2]}
  pattern-sinks:
    - patterns:
        - pattern: SINK        # {h[1]}
        - focus-metavariable: $ARG
"""
        sub, conf = "vuln", "MEDIUM"
    else:
        body = f"""  patterns:
    - pattern: PATTERN         # {h[0]}
    - pattern-not-inside: SAFE # {h[1]}
"""
        sub, conf = "audit", "MEDIUM"
    return f"""rules:
- id: review-{meta['slug']}-variant
  languages: [{langs}]
  severity: ERROR
  message: Describe what flows where and how to fix it.
{body}  metadata:
    category: security
    cwe: ["{cwe}"]
{owasp_line}    subcategory: [{sub}]
    confidence: {conf}
    likelihood: MEDIUM
    impact: HIGH
"""


TRACE_EXTRA = [
    "Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.",
    "Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.",
    "Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).",
    "For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.",
    "Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.",
]

SAFE_EXTRA = [
    "Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).",
    "A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.",
    "An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.",
]

SAFE_FOOTER = ("Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). "
               "If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.")

MISSES_EXTRA = [
    "Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.",
    "Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.",
    "Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.",
]


def other_tools(lang):
    keep = [t for t in lang["tools"].split(", ") if "semgrep" not in t.lower() and "opengrep" not in t.lower()]
    return ", ".join(keep)


def tool_step(lang):
    rs = " ".join(f"--config {r}" for r in lang["rulesets"])
    flag = "--taint-intrafile"
    return ("3. If a shell is available, run Semgrep or Opengrep (see `sast-semgrep-opengrep`), then read the `errors` section before the findings:\n\n"
            "```bash\n"
            f"semgrep scan --metrics off {rs} --dataflow-traces --json -o semgrep.json .\n"
            f"opengrep scan {rs} {flag} --json -o opengrep.json .\n"
            "```\n\n"
            f"   {MATURITY_NOTE[lang['maturity']]} Ruleset names change, so check them on the Semgrep registry. "
            f"Other useful tools: {other_tools(lang)}. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.\n")


def variant_phase(key, meta, lang_ids, phase_no, test_hint):
    l = lang_ids[0] if lang_ids[0] != "LANGUAGE" else "<language>"
    return (f"## Phase {phase_no} — Variant analysis\n\n"
            "For each confirmed finding, sweep the codebase for the same bug:\n\n"
            + "\n".join(f"{i}. {s}" for i, s in enumerate([
                f"Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l {l} .`).",
                f"Write a test file first: the real vulnerable snippet under a `ruleid: review-{meta['slug']}-variant` comment, and the fixed version and a constant-input case under `ok:` comments.",
                f"Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l {l} <file>` if a pattern won't match.",
                "Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).",
                "Verify every new hit with Phases 3–6 and group it under the original root cause.",
                "Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).",
            ], 1))
            + "\n\nRule skeleton (replace the capitalised placeholders):\n\n```yaml\n"
            + rule_skeleton(key, meta, lang_ids) + "```\n\n"
            + (f"Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit. {test_hint}").strip() + "\n")
