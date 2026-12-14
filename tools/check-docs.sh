#!/usr/bin/env bash
# Documentation checks:
#  1. every hand-written Markdown file has a Traditional Chinese sibling (<name>.zh-TW.md),
#  2. both start with the language switcher linking to each other,
#  3. relative links (files and #anchors in Markdown targets) resolve.
# Generated reports (benchmark/**/results/**) and testdata READMEs are out of scope.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 - <<'PY'
import os, re, subprocess, sys, unicodedata
files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"], capture_output=True, text=True, check=True).stdout.split()
skip = re.compile(r"(^|/)node_modules/|/results/|(^|/)testdata/|^\.github/")
docs = sorted(f for f in files if not skip.search(f) and os.path.exists(f))
english = [f for f in docs if not f.endswith(".zh-TW.md")]
errors = []

def slug(h):
    h = re.sub(r"`|\*\*|\[|\]\([^)]*\)", "", h.strip().lower())
    out = "".join(c for c in h if c.isalnum() or c in " -_" or unicodedata.category(c).startswith(("L", "N")))
    return out.replace(" ", "-")

anchors = {}
def anchors_of(path):
    if path not in anchors:
        seen, out, fence = {}, set(), False
        for line in open(path, encoding="utf-8"):
            if line.startswith("```"): fence = not fence
            m = None if fence else re.match(r"#{1,6}\s+(.*?)\s*#*\s*$", line)
            if m:
                s = slug(m.group(1)); n = seen.get(s, 0); seen[s] = n + 1
                out.add(s if n == 0 else f"{s}-{n}")
            for a in re.findall(r'<a\s+(?:name|id)="([^"]+)"', line): out.add(a)
        anchors[path] = out
    return anchors[path]

for en in english:
    zh = en[:-3] + ".zh-TW.md"
    if not os.path.exists(zh):
        errors.append(f"{en}: missing {zh}"); continue
    for f, other, label in ((en, zh, "繁體中文"), (zh, en, "English")):
        first = open(f, encoding="utf-8").readline()
        if f"]({os.path.basename(other)})" not in first or label not in first:
            errors.append(f"{f}: first line must be the language switcher linking {os.path.basename(other)}")

link = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
for f in docs:
    fence = False
    for n, line in enumerate(open(f, encoding="utf-8"), 1):
        if line.startswith("```"): fence = not fence; continue
        if fence: continue
        for target in link.findall(re.sub(r"`[^`]*`", "", line)):
            if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("//"): continue
            path, _, frag = target.partition("#")
            dest = os.path.normpath(os.path.join(os.path.dirname(f), path)) if path else f
            if not os.path.exists(dest):
                errors.append(f"{f}:{n}: broken link {target}"); continue
            if frag and dest.endswith(".md") and frag not in anchors_of(dest):
                errors.append(f"{f}:{n}: missing anchor {target}")

for e in errors: print(e)
print(f"{len(english)} documents, {len(docs) - len(english)} translations, {len(errors)} problems")
sys.exit(1 if errors else 0)
PY
