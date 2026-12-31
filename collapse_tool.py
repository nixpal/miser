#!/usr/bin/env python3
"""
collapse_tool.py - standalone denoiser for decompiled functions (Ghidra / Binary Ninja text).

Purpose: shrink what you feed a (small) LLM without losing meaning. Three independent passes:

  collapse  (default on)  fold consecutive near-identical blocks -> one copy + "repeats N times"
                          (e.g. Ghidra's 9 back-to-back hex-decode loops, runs of zero-inits).
                          Matched on a NORMALIZED shape, so blocks that differ only in variable
                          names / offsets still fold. Lossless in meaning.
  --drop-simd             remove decompiler vectorization scaffolding (auVar byte-slice
                          assignments, SUB16../CONCAT../ZEXT.. temps, (undefined1[N])0x0 inits).
                          A line is KEPT regardless if it carries real signal (call, branch,
                          comparison, string) so a compare hidden in SIMD isn't lost.
  --dedent                compress the deep nesting staircase to 1 space per level.

Usage:
    python3 collapse_tool.py FUNCTION.txt                  # collapse only
    python3 collapse_tool.py FUNCTION.txt --drop-simd --dedent
    cat FUNCTION.txt | python3 collapse_tool.py            # from stdin
    python3 collapse_tool.py FUNCTION.txt --quiet > out.txt  # no stats header, just the result
"""
import argparse
import re
import sys

# ---- normalization: collapse a line to a structural "shape" ----------------
_NORM_SUBS = [
    (re.compile(r'\b(?:var_|local_|uStack_|acStack_|auStack_|iStack_|lStack_|puVar|uVar|iVar|'
                r'lVar|cVar|bVar|pcVar|piVar|plVar|pbVar|auVar|pvVar|DAT_|UNK_|LAB_|FUN_|sub_|'
                r'data_)[0-9a-fA-Fx_]+'), 'V'),
    (re.compile(r'\b[re][a-z0-9]{1,3}_\d+\b'), 'R'),     # rax_3, r8_21, zmm0_1 SSA temps
    (re.compile(r'0x[0-9a-fA-F]+'), 'N'),                # hex and decimal both -> N so 8 and 0x10 match
    (re.compile(r'\b\d+\b'), 'N'),
]


def norm_shape(line):
    s = line.strip()
    for rx, rep in _NORM_SUBS:
        s = rx.sub(rep, s)
    return s


# ---- pass 1: collapse consecutive near-identical blocks --------------------
def collapse_repeats(code, min_window=2, min_repeats=3):
    lines = code.split("\n")
    shapes = [norm_shape(l) for l in lines]
    n = len(lines)
    out, i = [], 0
    while i < n:
        best = None
        maxw = min((n - i) // 2, 60)
        for w in range(1, maxw + 1):
            if any(not shapes[i + k].strip() for k in range(w)):
                continue
            reps = 1
            while shapes[i + reps * w: i + (reps + 1) * w] == shapes[i:i + w]:
                reps += 1
            if reps >= min_repeats and (w >= min_window or reps >= 4):
                if best is None or w * reps > best[0] * best[1]:
                    best = (w, reps)
        if best:
            w, reps = best
            out.extend(lines[i:i + w])
            indent = lines[i][:len(lines[i]) - len(lines[i].lstrip())]
            out.append("%s/* ^ the preceding %d-line block repeats %d times "
                       "(near-identical; shown once) */" % (indent, w, reps))
            i += w * reps
        else:
            out.append(lines[i]); i += 1
    return "\n".join(out)


# ---- pass 2: drop decompiler vectorization scaffolding ---------------------
_SIMD_NOISE = re.compile(
    r'^\s*[\w.]+\._\d+_\d+_\s*=' +                       # auVar22._4_4_ = ...
    r'|SUB\d+\(|CONCAT\d+\(|ZEXT\d+\(|SEXT\d+\(' +       # slice/extend intrinsics
    r'|pshuf|movmsk|packss|punpck' +                     # shuffle/pack intrinsics
    r'|=\s*\(undefined\d*\s*\[\d+\]\)0x0\s*;?\s*$' +     # zero-inits (Ghidra: "undefined1  [16]")
    r'|=\s*0x0\s*;?\s*$')
_KEEP = re.compile(
    r'\b(?:FUN_|sub_|thunk_)\w+|\(\*\w+\)\(' +           # calls
    r'|\b(?:if|else|while|for|do|goto|return|switch|case|break)\b|LAB_\w+' +  # control flow
    r'|[=!<>]=' +                                        # comparisons (== != <= >=); NOT bare < > (shifts)
    r'|"')                                               # string literal


def drop_simd(code):
    out = []
    for l in code.split("\n"):
        if _SIMD_NOISE.search(l) and not _KEEP.search(l):
            continue
        out.append(l)
    return "\n".join(out)


# ---- pass 3: compress the nesting staircase --------------------------------
def dedent(code):
    lines = code.split("\n")
    indents = sorted({len(l) - len(l.lstrip()) for l in lines if l.strip()})
    if len(indents) < 2:
        return code
    rank = {v: i for i, v in enumerate(indents)}       # map each distinct indent -> a level
    out = []
    for l in lines:
        if not l.strip():
            out.append(""); continue
        lead = len(l) - len(l.lstrip())
        out.append("  " * rank.get(lead, 0) + l.lstrip())
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Denoise a decompiled function for LLM input.")
    ap.add_argument("file", nargs="?", help="decompiled function dump (default: stdin)")
    ap.add_argument("--no-collapse", action="store_true", help="skip the repeat-collapse pass")
    ap.add_argument("--drop-simd", action="store_true", help="drop SIMD/vectorization scaffolding")
    ap.add_argument("--dedent", action="store_true", help="compress the nesting staircase")
    ap.add_argument("--min-repeats", type=int, default=3, help="min consecutive repeats to fold")
    ap.add_argument("--quiet", action="store_true", help="print only the result, no stats header")
    a = ap.parse_args()

    code = open(a.file).read() if a.file else sys.stdin.read()
    b_lines = code.count("\n") + 1
    b_chars = len(code)

    if a.drop_simd:
        code = drop_simd(code)
    if not a.no_collapse:
        code = collapse_repeats(code, min_repeats=a.min_repeats)
    if a.dedent:
        code = dedent(code)

    a_lines = code.count("\n") + 1
    a_chars = len(code)
    if not a.quiet:
        passes = [p for p, on in (("drop-simd", a.drop_simd),
                                  ("collapse", not a.no_collapse),
                                  ("dedent", a.dedent)) if on]
        pct = (100 * (b_chars - a_chars) // b_chars) if b_chars else 0
        sys.stderr.write("passes: %s\n" % (", ".join(passes) or "none"))
        sys.stderr.write("lines  %d -> %d   chars %d -> %d   (-%d%%)\n"
                         % (b_lines, a_lines, b_chars, a_chars, pct))
        sys.stderr.write("-" * 60 + "\n")
    sys.stdout.write(code + ("\n" if not code.endswith("\n") else ""))


if __name__ == "__main__":
    main()
