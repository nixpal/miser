#!/usr/bin/env python3
"""
minify_tool.py - re-encode Ghidra decompiled C for LLM token efficiency, LOSSLESSLY.

Ghidra was built for humans before LLMs, so it emits verbose, token-heavy identifiers:
  FUN_140011b38, thunk_FUN_140014b20, LAB_1400028b8, DAT_140025050, param_1, local_798,
  acStack_6d3, undefined8 ...
The model doesn't care about the exact spelling of a name - only that it's a consistent handle.
So we rename every STRUCTURAL identifier to a short, kind-preserving alias and keep a reverse map:
  FUN_140011b38 -> F_1   thunk_... -> T_1   LAB_... -> L_1   DAT_... -> G_1
  param_1 -> p_1         local_/stack/SSA vars -> v_N         undefined8 -> u8
We NEVER touch semantic content: hex/decimal constants, string literals, and comments are left
byte-for-byte. Because the rename is a bijection, unminify(minify(x)) == x exactly (the harness
proves it), so no meaning can be lost - unlike deleting passes. Translate the model's answer back
through the reverse map so you see real names again.
"""
import argparse
import json
import re
import sys

# fixed, high-frequency type shortenings
TYPE_MAP = {"undefined8": "u8", "undefined7": "u7", "undefined6": "u6", "undefined5": "u5",
            "undefined4": "u4", "undefined3": "u3", "undefined2": "u2", "undefined1": "u1",
            "undefined": "ud"}

# (pattern, kind-prefix) for identifiers worth aliasing; kind prefix keeps the semantic category
FAMILIES = [
    (re.compile(r'^(?:FUN|sub)_[0-9a-fA-F]+$'), 'F'),                      # functions
    (re.compile(r'^thunk_\w+$'), 'T'),                                    # thunks
    (re.compile(r'^(?:LAB|switchD|caseD)_[0-9a-fA-F]+$'), 'L'),           # labels
    (re.compile(r'^_{0,2}(?:DAT|UNK|PTR)_[0-9a-fA-F]+$'), 'G'),           # data / globals
    (re.compile(r'^param_\d+$'), 'p'),                                    # parameters (inputs)
    (re.compile(r'^(?:local_[0-9a-fA-F]+|[a-z]{1,4}Stack_[0-9a-fA-F]+|'
                r'[a-z]{1,5}Var\d+|in_\w+|extraout_\w+|unaff_\w+)$'), 'v'),  # locals / stack / SSA temps
]

# strings, char-literals and comments are opaque: masked out so renaming never touches them
_MASK = re.compile(r'(/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')', re.S)
_IDENT = re.compile(r'[A-Za-z_]\w*')


def _mask(text):
    store = []

    def repl(m):
        store.append(m.group(0))
        return "\x01%d\x01" % (len(store) - 1)
    return _MASK.sub(repl, text), store


def _unmask(text, store):
    return re.sub(r'\x01(\d+)\x01', lambda m: store[int(m.group(1))], text)


def _family(tok):
    for rx, pre in FAMILIES:
        if rx.match(tok):
            return pre
    return None


def minify(code):
    """Return (minified_code, reverse_map). reverse_map maps alias -> original Ghidra name."""
    masked, store = _mask(code)
    fwd, counters = {}, {}

    def cb(m):
        tok = m.group(0)
        if tok in TYPE_MAP:
            return TYPE_MAP[tok]
        pre = _family(tok)
        if pre is None:
            return tok                                   # real keyword/type/kept name - untouched
        if tok not in fwd:
            counters[pre] = counters.get(pre, 0) + 1
            fwd[tok] = "%s_%d" % (pre, counters[pre])
        return fwd[tok]

    out = _unmask(_IDENT.sub(cb, masked), store)
    rev = {alias: orig for orig, alias in fwd.items()}
    rev.update({alias: orig for orig, alias in TYPE_MAP.items()})
    return out, rev


def unminify(text, rev):
    """Translate aliases back to real names (for the model's answer, or to prove round-trip)."""
    masked, store = _mask(text)
    out = _IDENT.sub(lambda m: rev.get(m.group(0), m.group(0)), masked)
    return _unmask(out, store)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--map", help="write the reverse map (JSON) here")
    ap.add_argument("--reverse", metavar="MAPFILE", help="treat `file` as an answer and expand aliases using MAPFILE")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    text = open(a.file).read()
    if a.reverse:
        rev = json.load(open(a.reverse))
        sys.stdout.write(unminify(text, rev))
        return

    mini, rev = minify(text)
    if a.map:
        json.dump(rev, open(a.map, "w"), indent=0)
    if not a.quiet:
        bc, ac = len(text), len(mini)
        sys.stderr.write("chars %d -> %d  (~%d -> %d tok, -%d%%)  | aliases: %d\n"
                         % (bc, ac, bc // 4, ac // 4, (100 * (bc - ac) // bc) if bc else 0, len(rev)))
        # round-trip self-check
        ok = unminify(mini, rev) == text
        sys.stderr.write("round-trip lossless: %s\n" % ("YES" if ok else "NO - BUG"))
        sys.stderr.write("-" * 60 + "\n")
    sys.stdout.write(mini)


if __name__ == "__main__":
    main()
