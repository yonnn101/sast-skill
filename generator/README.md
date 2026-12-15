# Generator

Builds the per-language class guides in `skills/sast-code-review/references/` from the data files in this folder.

```bash
python3 gen.py ../skills/sast-code-review/references
```

It writes one Markdown file per language and class (`<language-folder>/<class>.md`) and `INDEX.md`, and prints the number of files written.

## Add or change content

- **Fix a detail for one language and class:** edit the matching entry in `lang_<language>.py` (keys such as `sinks`, `safe`, `misses`, `fix`, `test`).
- **Change wording shared by every guide** (ground rules, phase structure, finding template): edit `gen.py` or `semgrep_parts.py`.
- **Change class metadata** (CWE, OWASP mapping, severity guide, exploit examples): edit `classes.py`.
- **Add a language:** copy an existing `lang_<language>.py`, fill in `LANG` and `ITEMS`, add the module name to `LANG_MODULES` in `gen.py`, and add a row to the routing table in `SKILL.md`.
- **Add a class:** add its metadata to `classes.py`, its Semgrep hints to `semgrep_parts.py` (`HINTS`, and `TAINT` if it is a taint class), and an entry in each relevant `lang_<language>.py` and in `agnostic.py`.

Search patterns in `grep` lists are ripgrep regexes. Look-around (`(?!...)`) isn't supported without `-P`, so avoid it.

After regenerating, check that every search pattern compiles:

```bash
grep -rhoP "^  -e '\K.*(?=')" ../skills/sast-code-review/references | while read -r p; do
  rg -e "$p" /dev/null >/dev/null 2>&1; [ $? -eq 2 ] && echo "bad pattern: $p"
done
```
