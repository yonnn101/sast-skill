"""Generate per-language SAST class skills from data modules.

Usage: python3 gen.py ../skills/sast-code-review/references
"""
import importlib
import pathlib
import sys

from classes import CLASSES
import semgrep_parts as SP

LANG_MODULES = [
    "lang_go", "lang_js", "lang_python", "lang_java", "lang_csharp", "lang_php",
    "lang_ruby", "lang_c", "lang_rust", "lang_dart", "lang_mobile",
]


def bullets(items, indent=""):
    return "\n".join(f"{indent}- {i}" for i in items)


def numbered(items, start=1):
    return "\n".join(f"{n}. {i}" for n, i in enumerate(items, start))


def lc(title):
    """Lower-case the first letter unless the title starts with an acronym (SQL, OS, XML...)."""
    return title if title[:2].isupper() else title[0].lower() + title[1:]


def ground_rules(meta, extra=None):
    rules = [
        "Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.",
        "Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.",
        "Read the installed library version in the lockfile before relying on a default; defaults change between versions.",
        "Open callers, middleware and configuration before ruling; don't judge a file in isolation.",
        "State confidence (High / Medium / Low) and what would change it.",
        "Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.",
        f"Keep this review on {lc(meta['title'])}; report other issues separately or hand them to the matching skill.",
    ]
    rules += meta.get("extra_rules", [])
    rules += extra or []
    return "## Ground rules\n\n" + bullets(rules)


def sink_table(rows):
    out = ["| Sink / pattern | Why it matters |", "|---|---|"]
    for sink, why in rows:
        sink, why = sink.replace("|", "\\|"), why.replace("|", "\\|")
        out.append(f"| {sink} | {why} |")
    return "\n".join(out)


def severity_table(rows):
    out = ["| Severity | When |", "|---|---|"]
    for sev, when in rows:
        out.append(f"| {sev} | {when} |")
    return "\n".join(out)


def rg_block(patterns, glob):
    lines = [f"rg -n -g '!vendor' -g '!node_modules' {glob} \\"]
    for i, p in enumerate(patterns):
        p = p.replace('\\"', '"').replace("'", r"\x27")
        end = " \\" if i < len(patterns) - 1 else ""
        lines.append(f"  -e '{p}'{end}")
    return "```bash\n" + "\n".join(lines) + "\n```"


FINDING_TEMPLATE = """## Finding template

```markdown
### [SEVERITY] Title — {cwe}

- **Location:** path/to/file:LINE (function)
- **Source → Sink:** `source` (file:line) → hop (file:line) → `sink` (file:line), with quoted snippets
- **Preconditions / exposure:** authentication needed? internet-facing? role?
- **Exploit scenario:** concrete input and outcome
- **Impact:** what an attacker gains; optional CVSS-B v4.0 vector
- **Confidence:** High / Medium / Low, and why
- **Fix:** minimal secure diff
- **Verification:** regression test and re-scan
- **References:** CWE entry, OWASP Cheat Sheet, OWASP ASVS 5.0 requirement
```"""


def lang_skill(lang, key, item):
    meta = CLASSES[key]
    title = item.get("title", meta["title"])
    name = f"sast-{lang['slug']}-{item.get('slug', meta['slug'])}"
    desc = (f"Step-by-step static review for {lc(title)} ({meta['cwe']}) in {lang['name']} code, "
            f"covering {lang['scope']}. Use when reviewing {lang['name']} code for {meta['short']}, "
            f"or when a scanner flags this class.")
    fence = lang["fence"]

    parts = [f"---\nname: {name}\ndescription: {desc}\n---\n",
             f"# {title} review for {lang['name']} ({meta['cwe']})\n",
             f"{meta['owasp']}. Part of the `sast-code-review` family. The language-agnostic version is `sast-agnostic-{meta['slug']}`.\n",
             item.get("what", meta["what"]) + "\n",
             ground_rules(meta, item.get("extra_rules")) + "\n"]

    # Phase 1
    p1 = [f"Identify the {lang['name']} frameworks and libraries in use: read {lang['manifests']}.",
          f"Note which class-relevant libraries are present: {item['libs']}.",
          "Record their exact versions from the lockfile; several behaviours below depend on the version.",
          f"List the entry points that receive external input: {lang['entry_points']}."]
    p1 += item.get("scope", [])
    parts.append("## Phase 1 — Scope\n\n" + numbered(p1) + "\n")

    # Phase 2
    p2 = ("## Phase 2 — Find candidate sinks\n\n"
          "1. Search for sinks (adjust paths; exclude vendored, generated and build output):\n\n"
          + rg_block(item["grep"], lang["glob"]) + "\n\n"
          "2. Review each hit against this table:\n\n" + sink_table(item["sinks"]) + "\n\n"
          + SP.tool_step(lang)
          + (f"   For this class also run: {item['tools']}.\n" if item.get('tools') else "")
          + "4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.\n")
    parts.append(p2)

    # Phase 3
    p3 = [f"Start from the sources this codebase exposes: {lang['sources']}."]
    p3 += item["trace"]
    p3 += SP.TRACE_EXTRA
    p3 += ["Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.",
           "Also trace backwards from each sink to its callers until you reach a source or a constant."]
    parts.append("## Phase 3 — Trace sources to sinks\n\n" + numbered(p3) + "\n")

    # Phase 4
    parts.append("## Phase 4 — Rule out false positives\n\n"
                 "Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:\n\n"
                 + bullets(item["safe"] + SP.SAFE_EXTRA) + "\n\n" + SP.SAFE_FOOTER + "\n")

    # Phase 5
    parts.append("## Phase 5 — Check for common misses\n\n"
                 "Before closing the review, look specifically for these:\n\n" + bullets(item["misses"] + SP.MISSES_EXTRA) + "\n")

    # Phase 6
    p6 = ("## Phase 6 — Confirm and rate\n\n"
          "Answer each question for every remaining candidate and record the evidence:\n\n"
          + numbered(meta["confirm"]) + "\n\n"
          "Exploit illustration for the finding's scenario:\n\n" + bullets(item.get("exploit", meta["exploit"])) + "\n\n"
          "Severity guide:\n\n" + severity_table(meta["severity"]) + "\n\n"
          "Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. "
          "Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.\n\n"
          "Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.\n")
    parts.append(p6)
    parts.append(SP.variant_phase(key, meta, lang["semgrep_langs"], 7, ""))

    # Phase 7
    p7 = "## Phase 8 — Fix and verify\n\nRecommended fix:\n\n```" + fence + "\n" + item["fix"].strip() + "\n```\n"
    if item.get("fix_notes"):
        p7 += "\n" + bullets(item["fix_notes"]) + "\n"
    p7 += ("\nVerify the fix:\n\n"
           f"1. Add a regression test ({lang['test']}) that sends the exploit input and asserts it is rejected or treated as data:\n\n"
           "```" + fence + "\n" + item["test"].strip() + "\n```\n\n"
           "2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.\n"
           "3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.\n")
    parts.append(p7)

    parts.append(FINDING_TEMPLATE.format(cwe=meta["cwe"]) + "\n")
    return name, fix_ticks("\n".join(parts))


TICK_RE = __import__("re").compile(r"`((?:[^`\\\n]|\\`)*\\`(?:[^`\\\n]|\\`)*)`")


def fix_ticks(text):
    """Turn `a\\`b\\`` spans (escaped backticks) into double-backtick spans."""
    return TICK_RE.sub(lambda m: "`` " + m.group(1).replace("\\`", "`") + " ``", text)


def agnostic_skill(key, item):
    meta = CLASSES[key]
    name = f"sast-agnostic-{meta['slug']}"
    desc = (f"Step-by-step static review for {lc(meta['title'])} ({meta['cwe']}) in any language, "
            f"including languages without a dedicated skill. Use when reviewing code for {meta['short']} "
            f"in a language or framework not covered elsewhere.")
    parts = [f"---\nname: {name}\ndescription: {desc}\n---\n",
             f"# {meta['title']} review — language-agnostic ({meta['cwe']})\n",
             f"{meta['owasp']}. Part of the `sast-code-review` family. If a language-specific skill exists (for example `sast-go-{meta['slug']}`), prefer it.\n",
             meta["what"] + "\n",
             ground_rules(meta, ["Never assume an API is safe or unsafe from its name; read the language documentation or source for its actual behaviour."]) + "\n"]

    p0 = ("## Phase 0 — Build the sink inventory for this language\n\n"
          "Before searching, work out what the dangerous APIs are called in the target language and framework:\n\n"
          + numbered([
              "Identify the language, runtime version, web/app framework and key libraries from the build and dependency files.",
              "For each API category below, find the concrete functions, methods or constructs in this language and its libraries. Use the standard library docs, the framework's security docs and the libraries actually installed.",
              "For each one, record its *safe* alternative (the parameterised, escaped, allow-listed or validated form).",
              "Write the inventory down (a short table: category, unsafe API, safe API); it drives Phase 2.",
          ]) + "\n\nAPI categories to map:\n\n" + bullets(item["inventory"]) + "\n\n"
          "How the same class looks in languages with dedicated skills (use as analogies):\n\n" + bullets(item["examples"]) + "\n")
    parts.append(p0)

    p1 = ["Identify the frameworks, libraries and their versions in use.",
          "List the entry points that receive external input: HTTP handlers and routes, RPC methods, message consumers, scheduled jobs, CLI arguments, file and archive parsers, webhooks, deep links and IPC.",
          "Decide what counts as attacker-controlled in this application, including data that users wrote earlier and the app reads back."]
    p1 += item.get("scope", [])
    parts.append("## Phase 1 — Scope\n\n" + numbered(p1) + "\n")

    parts.append("## Phase 2 — Find candidate sinks\n\n"
                 + numbered([
                     "Search the codebase for every unsafe API in your Phase 0 inventory (use `rg -n` or the editor's search; exclude vendored, generated and build output).",
                     "Also search for these language-neutral keywords, which often sit near this class: " + item["keywords"] + ".",
                     "Check whether Semgrep/Opengrep supports the language (supported-languages page; `semgrep --dump-ast -l <language> file` parses a sample). If it does, run `semgrep scan --metrics off --config p/default --config p/secrets --dataflow-traces --json -o semgrep.json .` (or `opengrep scan ... --taint-intrafile`), read the `errors` section first, and treat results as leads. If it doesn't, `generic` mode and `pattern-regex` rules still give syntactic sweeps. Other multi-language scanners (CodeQL, commercial SAST) can help too.",
                     "List project wrappers around the sinks and treat their callers as sinks too.",
                 ]) + "\n")

    p3 = item["trace"] + SP.TRACE_EXTRA + ["Follow values across functions and files; note parsing, casting, encoding, validation and storage at each hop.",
                          "Trace backwards from each sink to its callers until you reach a source or a constant."]
    parts.append("## Phase 3 — Trace sources to sinks\n\n" + numbered(p3) + "\n")
    parts.append("## Phase 4 — Rule out false positives\n\nMark a hit as not vulnerable only when one of these holds, and cite the line that proves it:\n\n" + bullets(item["safe"] + SP.SAFE_EXTRA) + "\n\n" + SP.SAFE_FOOTER + "\n")
    parts.append("## Phase 5 — Check for common misses\n\n" + bullets(item["misses"] + SP.MISSES_EXTRA) + "\n")
    parts.append("## Phase 6 — Confirm and rate\n\n" + numbered(meta["confirm"]) + "\n\nExploit illustration:\n\n"
                 + bullets(meta["exploit"]) + "\n\nSeverity guide:\n\n" + severity_table(meta["severity"]) + "\n\n"
                 "Group findings by root cause, and record confirmed safe idioms in the repo's review memory.\n")
    parts.append(SP.variant_phase(key, meta, ["LANGUAGE"], 7, "Replace `LANGUAGE` with the Semgrep language ID, or use `generic` with `pattern-regex` when the language isn't supported."))
    parts.append("## Phase 8 — Fix and verify\n\nFix pattern (pseudocode; translate into the target language using the safe APIs from your Phase 0 inventory):\n\n```text\n"
                 + item["fix"].strip() + "\n```\n\n" + bullets(item["fix_notes"]) + "\n\nVerify the fix:\n\n"
                 + numbered(["Add a regression test in the project's test framework that sends the exploit input and asserts it is rejected or treated as data.",
                             "Re-run the Phase 2 searches, any scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.",
                             "Check the fix didn't just move the sink."]) + "\n")
    parts.append(FINDING_TEMPLATE.format(cwe=meta["cwe"]) + "\n")
    return name, fix_ticks("\n".join(parts))


REF_REPLACEMENTS = [
    ("Part of the `sast-code-review` family. The language-agnostic version is `sast-agnostic-", "Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/"),
    ("Part of the `sast-code-review` family. If a language-specific skill exists (for example `sast-go-", "Reference for the `sast-code-review` skill. If a language-specific reference exists (for example `references/go/"),
    ("(see `sast-semgrep-opengrep`)", "(see `references/semgrep-opengrep.md`)"),
    ("as described in `sast-semgrep-opengrep`", "as described in `references/semgrep-opengrep.md`"),
    ("hand them to the matching skill", "open the matching reference"),
    ("that language's upload skill", "that language's `unrestricted-upload.md` reference"),
    ("that language's skill", "that language's references"),
    ("see that skill", "see `javascript-typescript/prototype-pollution.md`"),
    ("memory-safety skills", "memory-safety references"),
    ("deep links skills", "deep links references"),
    ("languages with dedicated skills", "languages with dedicated references"),
]


def to_reference(text):
    """Strip skill frontmatter and point cross-references at files inside the skill."""
    import re
    body = re.sub(r"\A---\n.*?\n---\n\n?", "", text, flags=re.S)
    for a, b in REF_REPLACEMENTS:
        body = body.replace(a, b)
    # `sast-agnostic-xss`) -> `.../xss.md`)  and  `sast-go-xss`), prefer it -> `references/go/xss.md`)
    body = re.sub(r"references/language-agnostic/([a-z0-9-]+)`", r"references/language-agnostic/\1.md`", body)
    body = re.sub(r"references/go/([a-z0-9-]+)`", r"references/go/\1.md`", body)
    body = re.sub(r"\bthe ([A-Za-z/+ -]+?) skill\b", r"the \1 reference", body)
    return body


def main():
    out = pathlib.Path(sys.argv[1])          # .../skills/sast-code-review/references
    out.mkdir(parents=True, exist_ok=True)
    index = ["# Reference index", "",
             "Open only the files you need. Path pattern: `references/<language-folder>/<class>.md`. "
             "If a class has no file for the language, use `references/language-agnostic/<class>.md`.", "",
             "Tooling: `references/semgrep-opengrep.md` (running Semgrep/Opengrep, triage, writing rules).", ""]
    total = 0

    def emit(folder, title, scope, rows, skipped):
        index.extend([f"## {title} — `{folder}/`", "", scope + "\n" if scope else "",
                      "| File | Class | CWE |", "|---|---|---|"])
        index.extend(f"| `{folder}/{f}` | {t} | {c} |" for f, t, c in rows)
        if skipped:
            index.extend(["", "Not included for this language:", ""])
            index.extend(f"- **{CLASSES[k]['title']}:** {to_reference(why)}" for k, why in skipped.items())
        index.append("")

    for modname in LANG_MODULES:
        mod = importlib.import_module(modname)
        lang, items = mod.LANG, mod.ITEMS
        rows = []
        for key, item in items.items():
            name, text = lang_skill(lang, key, item)
            slug = item.get("slug", CLASSES[key]["slug"])
            p = out / lang["folder"] / f"{slug}.md"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(to_reference(text))
            rows.append((f"{slug}.md", item.get("title", CLASSES[key]["title"]), CLASSES[key]["cwe"]))
            total += 1
        emit(lang["folder"], lang["name"], f"Covers {lang['scope']}.", rows, lang.get("skipped"))

    mod = importlib.import_module("agnostic")
    rows = []
    for key, item in mod.ITEMS.items():
        name, text = agnostic_skill(key, item)
        slug = CLASSES[key]["slug"]
        p = out / "language-agnostic" / f"{slug}.md"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(to_reference(text))
        rows.append((f"{slug}.md", CLASSES[key]["title"], CLASSES[key]["cwe"]))
        total += 1
    emit("language-agnostic", "Language-agnostic (any other language)",
         "Each file starts with Phase 0, which builds the sink inventory for the target language.", rows, None)
    (out / "INDEX.md").write_text("\n".join(index).replace("\n\n\n", "\n\n") + "\n")
    print(total)


if __name__ == "__main__":
    sys.path.insert(0, str(pathlib.Path(__file__).parent))
    main()
