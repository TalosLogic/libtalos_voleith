#!/usr/bin/env python3
# Copyright (c) 2026 Jason Crawford
# SPDX-License-Identifier: AGPL-3.0-only
"""
rename_2_0.py - move a caller's sources to the 2.0.0 names

In 2.0.0 every function, type, enumeration constant and macro of the public
API has the prefix voleith_ or VOLEITH_ (CHANGELOG 2.0.0).  renames.txt, next
to this script, lists each old name and its new name.

    python3 tools/migrate_2_0/rename_2_0.py [--dry-run] [--strings] FILE...

Each FILE is rewritten in place.  In C sources and headers, identifiers and
comments are renamed and string literals are left alone unless --strings is
given.  Any other file is treated as text.  A name directly followed by .c or .h is a file name and is
left alone.  Running the script twice changes nothing the second time.
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

_LEX = re.compile(r"""
      (?P<comment>/\*.*?\*/|//[^\n]*)
    | (?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
    | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<other>.)
    """, re.S | re.X)
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?!\.[ch]\b)")


def load_map():
    table = {}
    with open(os.path.join(HERE, "renames.txt"), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                old, new = line.split()
                table[old] = new
    return table


def rename_text(text, table):
    return _WORD.sub(lambda m: table.get(m.group(0), m.group(0)), text)


def rename_c(text, table, strings):
    def one(m):
        if m.group("ident") is not None:
            return table.get(m.group(0), m.group(0))
        if m.group("comment") is not None or \
                (strings and m.group("string") is not None):
            return rename_text(m.group(0), table)
        return m.group(0)
    return _LEX.sub(one, text)


def main(argv):
    args = argv[1:]
    dry = "--dry-run" in args
    strings = "--strings" in args
    files = [a for a in args if a not in ("--dry-run", "--strings")]
    if not files:
        sys.exit(__doc__)
    table = load_map()
    changed = 0
    for path in files:
        with open(path, encoding="utf-8") as f:
            old = f.read()
        if path.endswith((".c", ".h")):
            new = rename_c(old, table, strings)
        else:
            new = rename_text(old, table)
        if new != old:
            changed += 1
            if dry:
                print("would change", path)
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(new)
    print("%d of %d file(s) %s" % (changed, len(files),
                                   "would change" if dry else "changed"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
