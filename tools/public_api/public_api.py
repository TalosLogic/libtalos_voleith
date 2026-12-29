#!/usr/bin/env python3
# Copyright (c) 2026 Jason Crawford
# SPDX-License-Identifier: AGPL-3.0-only
"""
public_api.py - generate and check docs/PUBLIC_API.md

The public API of the library is what the umbrella headers in include/
declare, directly or through the headers they include.  This tool derives
that set from the sources and writes it down:

    python3 tools/public_api/public_api.py           print the document
    python3 tools/public_api/public_api.py --write   rewrite docs/PUBLIC_API.md
    python3 tools/public_api/public_api.py --check   fail if it is out of date

--check also enforces the rules the document states:

  1. every name a public header declares starts with voleith_ or VOLEITH_;
  2. every function or object the library defines with external linkage
     starts with voleith_ or VOLEITH_ (public or not);
  3. no two library headers share a file name;
  4. the examples, and the tests listed in PUBLIC_ONLY_TESTS, include
     library headers through the umbrella headers only.

Python 3 standard library only.  The header scanner is not a C parser; it
understands the declaration forms this code base uses.
"""

import difflib
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "..", ".."))
DOC = "docs/PUBLIC_API.md"
UMBRELLAS = ["include/voleith.h", "include/voleith_gf8.h",
             "include/voleith_gf16.h", "include/voleith_parsers.h"]
LIB_DIRS = ["include", "core", "vole", "crt", "erasure", "proof", "circuits",
            "parsers"]
# Tests that must build from the umbrella headers alone.
PUBLIC_ONLY_TESTS = ["tests/test_aes_sha3_one_proof.c"]
# Headers that live next to the examples and are not library headers.
EXAMPLE_LOCAL = {"bench_util.h"}
# Examples still on internal headers.  Each entry is a defect to remove, not
# a permission, and --check fails on an entry that is no longer needed.
#
# The examples of the 1.x S-box circuits and node hashes left this list when
# that code was deleted (TRIM-6).  The one entry left is a work-in-progress
# example that is not in the repository yet: it reaches the Fiat-Shamir layer
# and the native Grostl compression through internal headers.
EXAMPLE_EXCEPTIONS = {
    "examples/example_grostl_attr_gf8.c": [
        "fiat_shamir.h",
        "grostl.h",
    ],
}

KEYWORDS = set("""auto break case char const continue default do double else
enum extern float for goto if inline int long register restrict return short
signed sizeof static struct switch typedef union unsigned void volatile while
_Bool _Complex _Noreturn _Static_assert _Alignas _Alignof""".split())


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def lib_files(ext):
    out = []
    for d in LIB_DIRS:
        full = os.path.join(ROOT, d)
        for name in sorted(os.listdir(full)):
            if name.endswith(ext):
                out.append(d + "/" + name)
    return out


# ---------------------------------------------------------------- scanning

_LEX = re.compile(r"""
      (?P<comment>/\*.*?\*/|//[^\n]*)
    | (?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
    | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<other>.)
    """, re.S | re.X)


def strip_comments(text):
    def keep(m):
        if m.group("comment") is not None:
            return " " + "\n" * m.group(0).count("\n")
        return m.group(0)
    return _LEX.sub(keep, text)


def split_preprocessor(text):
    """Return (macros, rest).  macros: names #define'd, minus the include
    guard.  rest: the text with every preprocessor line removed."""
    text = text.replace("\\\n", " ")
    macros, rest, guard = [], [], None
    for line in text.split("\n"):
        s = line.strip()
        if not s.startswith("#"):
            rest.append(line)
            continue
        m = re.match(r"#\s*ifndef\s+(\w+)", s)
        if m and guard is None and not macros:
            guard = m.group(1)
        m = re.match(r"#\s*define\s+(\w+)", s)
        if m and m.group(1) != guard:
            macros.append(m.group(1))
    return macros, "\n".join(rest)


def tokens(text):
    text = re.sub(r'extern\s*"C"\s*\{', " ", text)
    out = []
    for m in _LEX.finditer(text):
        if m.group("ident") is not None:
            out.append(m.group("ident"))
        elif m.group("string") is not None:
            out.append('""')
        elif not m.group(0).isspace():
            out.append(m.group(0))
    return out


def statements(toks):
    """Split a token list into top-level statements.  A statement ends at a
    ';' outside all brackets, or at the '}' that closes a function body."""
    cur, depth, out = [], 0, []
    for t in toks:
        if t == "}" and depth == 0:
            continue                      # closes an extern "C" block
        cur.append(t)
        if t in "({[":
            depth += 1
        elif t in ")}]":
            depth -= 1
            if t == "}" and depth == 0 and is_function(cur):
                out.append(cur)
                cur = []
        elif t == ";" and depth == 0:
            out.append(cur)
            cur = []
    return out


def top_level(st):
    """Tokens of `st` outside every bracket; an opening bracket is kept."""
    out, depth = [], 0
    for t in st:
        if t in ")}]":
            depth -= 1
        if depth == 0:
            out.append(t)
        if t in "({[":
            depth += 1
    return out


def is_ident(t):
    return re.match(r"[A-Za-z_]\w*$", t) is not None and t not in KEYWORDS


def is_function(st):
    top = top_level(st)
    if not top or top[0] == "typedef" or "=" in top:
        return False
    if "(" not in top:
        return False
    return "{" in top[top.index("(") :]


def drop_attributes(st):
    out, i = [], 0
    while i < len(st):
        if st[i] in ("__attribute__", "__declspec") and i + 1 < len(st) \
                and st[i + 1] == "(":
            depth, i = 0, i + 1
            while True:
                depth += st[i] == "("
                depth -= st[i] == ")"
                i += 1
                if depth == 0:
                    break
            continue
        out.append(st[i])
        i += 1
    return out


def enumerators(st):
    """Enumerator names of every enum body in `st`."""
    out = []
    for i, t in enumerate(st):
        if t != "enum":
            continue
        j = i + 1
        while j < len(st) and st[j] != "{" and st[j] != ";" and j < i + 3:
            j += 1
        if j >= len(st) or st[j] != "{":
            continue
        depth, want = 0, True
        for u in st[j:]:
            if u in "({[":
                depth += 1
            elif u in ")}]":
                depth -= 1
                if depth == 0:
                    break
            elif depth == 1 and u == ",":
                want = True
            elif depth == 1 and want and is_ident(u):
                out.append(u)
                want = False
    return out


def tags(st):
    """Tags of struct / union / enum definitions (those with a body)."""
    out = []
    for i, t in enumerate(st[:-2]):
        if t in ("struct", "union", "enum") and is_ident(st[i + 1]) \
                and st[i + 2] == "{":
            out.append(t + " " + st[i + 1])
    return out


def declared_name(top):
    """Name declared by a top-level token list with no parameter list."""
    if "=" in top:
        top = top[: top.index("=")]
    names = [t for t in top if is_ident(t)]
    return names[-1] if names else None


def scan(text, want_static):
    """Return {kind: [names]} for one file.  Kinds: macro, type, constant,
    function, inline, object.  `want_static` is True for headers (a static
    inline function or table in a header is visible to the includer) and
    False for sources (only external linkage counts)."""
    macros, rest = split_preprocessor(strip_comments(text))
    found = {"macro": list(macros), "type": [], "constant": [],
             "function": [], "inline": [], "object": []}
    for st in statements(tokens(rest)):
        st = drop_attributes(st)
        top = top_level(st)
        if not top:
            continue
        found["constant"] += enumerators(st)
        found["type"] += tags(st)
        static = "static" in top
        if top[0] == "typedef":
            m = None
            if "{" in top:            # typedef struct { ... } name;
                top = top[len(top) - top[::-1].index("{"):]
            else:
                for i in range(len(st) - 3):
                    if st[i] == "(" and st[i + 1] == "*" \
                            and is_ident(st[i + 2]) and st[i + 3] == ")":
                        m = st[i + 2]     # typedef T (*name)(...)
                        break
            name = m or declared_name(top)
            if name:
                found["type"].append(name)
            continue
        if "(" in top and "=" not in top[: top.index("(")]:
            i = top.index("(")
            if i > 0 and is_ident(top[i - 1]):
                if is_function(st):
                    if static and want_static:
                        found["inline"].append(top[i - 1])
                    elif not static:
                        found["function"].append(top[i - 1])
                elif want_static and not static:
                    found["function"].append(top[i - 1])   # prototype
                continue
        if top[0] in ("struct", "union", "enum") and "{" in top \
                and declared_name(top[top.index("{"):]) is None:
            continue                  # a bare type definition
        if top[0] in ("struct", "union", "enum") and len(top) <= 3:
            continue                  # forward declaration
        if static and not want_static:
            continue
        if "extern" in top and not want_static:
            continue                  # a declaration inside a source file
        name = declared_name(top)
        if name:
            found["object"].append(name)
    for k in found:
        found[k] = sorted(set(found[k]))
    return found


# ------------------------------------------------------------ the header set

_INCLUDE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.M)


def header_index(errors):
    by = {}
    for h in lib_files(".h"):
        base = os.path.basename(h)
        if base in by:
            errors.append("two library headers are named %s: %s and %s"
                          % (base, by[base], h))
        by[base] = h
    return by


def quoted_includes(path):
    return [os.path.basename(m) for m in _INCLUDE.findall(read(path))]


def reachable(roots, by):
    seen, order, stack = set(), [], list(reversed(roots))
    while stack:
        h = stack.pop()
        if h in seen:
            continue
        seen.add(h)
        order.append(h)
        for base in reversed(quoted_includes(h)):
            if base in by:
                stack.append(by[base])
    return order


# ----------------------------------------------------------------- checking

def prefixed(name):
    name = name.split(" ")[-1]
    return name.startswith("voleith_") or name.startswith("VOLEITH_")


def check_names(public, errors):
    for h, found in public.items():
        for kind, names in found.items():
            for n in names:
                if not prefixed(n):
                    errors.append("%s: public %s %s has no voleith_ / VOLEITH_"
                                  " prefix" % (h, kind, n))


def check_linkage(errors):
    for src in lib_files(".c"):
        found = scan(read(src), False)
        for n in found["function"] + found["object"]:
            if not prefixed(n):
                errors.append("%s: %s has external linkage and no voleith_ /"
                              " VOLEITH_ prefix" % (src, n))


def example_sources():
    return sorted("examples/" + f for f in os.listdir(
        os.path.join(ROOT, "examples")) if f.endswith(".c"))


def check_users(by, public_set, errors):
    umbrellas = {os.path.basename(u) for u in UMBRELLAS}
    files = example_sources()
    for f in files + PUBLIC_ONLY_TESTS:
        allowed = set(EXAMPLE_EXCEPTIONS.get(f, ()))
        for base in sorted(allowed - set(quoted_includes(f))):
            errors.append("%s no longer includes %s; remove it from"
                          " EXAMPLE_EXCEPTIONS" % (f, base))
        for base in quoted_includes(f):
            if base in umbrellas or base in EXAMPLE_LOCAL or base in allowed:
                continue
            if base in by:
                kind = "public" if by[base] in public_set else "internal"
                errors.append("%s includes the %s header %s directly; include"
                              " an umbrella header" % (f, kind, base))


# --------------------------------------------------------------- the document

TITLES = [("function", "Functions"), ("inline", "Inline functions"),
          ("object", "Objects"), ("type", "Types"),
          ("constant", "Enumeration constants"), ("macro", "Macros")]


def document(by):
    lines = [
        "# Public API", "",
        "Generated by `tools/public_api/public_api.py --write`. Do not edit;"
        " the pipeline",
        "checks this file against the sources (`--check`).", "",
        "The public API is what the umbrella headers declare, directly or"
        " through the",
        "headers they include. Include the umbrella headers, not the headers"
        " listed",
        "under them. A library header that is not listed here is internal and"
        " may",
        "change in any release. Compatibility rules: README, \"Compatibility\"."
        "", ""]
    public, owner = {}, {}
    lines += ["## Umbrella headers", "",
              "| Umbrella | Public headers it adds |", "|---|---|"]
    for u in UMBRELLAS:
        mine = []
        for h in reachable([u], by):
            if h not in owner:
                owner[h] = u
                mine.append(h)
        lines.append("| `%s` | %s |" % (u, ", ".join(
            "`%s`" % h for h in mine if h != u)))
    lines.append("")
    total = dict((k, 0) for k, _ in TITLES)
    body = []
    for u in UMBRELLAS:
        for h in [x for x in owner if owner[x] == u]:
            found = scan(read(h), True)
            public[h] = found
            if not any(found.values()):
                continue
            body += ["### `%s`" % h, ""]
            for kind, title in TITLES:
                if found[kind]:
                    total[kind] += len(found[kind])
                    body += ["%s: %s" % (title, ", ".join(
                        "`%s`" % n for n in found[kind])), ""]
    lines += ["## Counts", "", "| Kind | Names |", "|---|---|",
              "| Public headers | %d |" % len(owner)]
    lines += ["| %s | %d |" % (t, total[k]) for k, t in TITLES]
    lines += ["", "## Names by header", ""] + body
    return "\n".join(lines).rstrip("\n") + "\n", public


def main(argv):
    mode = argv[1] if len(argv) > 1 else ""
    if mode not in ("", "--write", "--check"):
        sys.exit(__doc__)
    errors = []
    by = header_index(errors)
    text, public = document(by)
    if mode == "":
        sys.stdout.write(text)
        return 0
    if mode == "--write":
        with open(os.path.join(ROOT, DOC), "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote", DOC)
        return 0
    check_names(public, errors)
    check_linkage(errors)
    check_users(by, set(public), errors)
    try:
        old = read(DOC)
    except OSError:
        old = ""
    if old != text:
        sys.stdout.writelines(difflib.unified_diff(
            old.splitlines(True), text.splitlines(True), DOC, "generated"))
        errors.append("%s is out of date; run tools/public_api/public_api.py"
                      " --write and commit the result" % DOC)
    for e in errors:
        print("ERROR:", e)
    if errors:
        print("%d error(s)" % len(errors))
        return 1
    print("public API document and rules: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
