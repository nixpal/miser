#!/usr/bin/env python3
"""
carve_tool.py - auto-narrow a decompiled function to the region that matters, WITHOUT knowing the answer.

The whole point: you cannot grep for the specific key/constant you're hunting - that's cheating, it
assumes the answer. carve narrows on ANSWER-AGNOSTIC signals that cluster where validators live:

  1. SIGNAL DENSITY  - slide a window over the function, score each window against the WHOLE signature
                       table (every API, string, and *long* crypto constant in signatures.json - not one
                       hand-picked value). The densest window is the hot region. Same scorer re_tool uses
                       at the function level, pushed down to intra-function granularity.
  2. DECISION/RETURN - structural bonus for comparison operators (==,!=) and the pass/fail `return` tail,
                       since a validator is whatever decides the return. Pure structure, never the answer.
  3. RETURN SLICE    - backward dataflow from returns / if-conditions: the lines that feed the decision.

carve emits the top region +/- context. It finds the SplitMix64 block because those constants are IN the
table we built - not because anyone pointed at them. Honest limit: it can only narrow on signals it can
recognize; a novel constant in no table with no compare structure falls back to the return slice or, failing
that, the whole function. No free lunch, but it covers the large majority of real validators.
"""
import argparse
import json
import re
import sys

# ---- signal table -----------------------------------------------------------------------------------

def _is_long_const(c):
    """Keep only constants distinctive enough to match at line granularity (drop 0x4, 0x40, 0x1000...)."""
    c = c.strip()
    if c.lower().startswith("0x"):
        return len(c) - 2 >= 6            # >= 6 hex digits
    if c.isdigit():
        return len(c) >= 7                # >= 7 decimal digits
    return False


def load_signals(path="signatures.json"):
    cats = json.load(open(path))["categories"]
    apis, strings, consts = set(), set(), set()
    for d in cats.values():
        for a in d.get("apis", []):
            apis.add(a.lower())
        for s in d.get("strings", []):
            if len(s) >= 4:
                strings.add(s.lower())
        for c in d.get("constants", []):
            if _is_long_const(c):
                consts.add(c.lower())
    # compare/validation APIs get an extra structural nudge (a validator calls these)
    cmp_apis = {a for a in apis if any(k in a for k in
                ("memcmp", "strcmp", "strncmp", "wcscmp", "comparestring", "rtlcompare", "strcoll"))}
    return {"apis": apis, "strings": strings, "consts": consts, "cmp": cmp_apis}


# ---- per-line scoring (answer-agnostic) -------------------------------------------------------------

_HEXNUM = re.compile(r'-?0x[0-9a-fA-F]+')
_MODKEY = re.compile(r'%\s*[A-Za-z_]')             # modulo by a variable == key-length cycling
W_API, W_CONST, W_STRING, W_CMP, W_RELOP, W_XFORM = 3, 5, 1, 4, 2, 3


def score_line(line, sig):
    low = line.lower()
    s = 0
    hits = []
    for c in sig["consts"]:                        # long constants are the strongest validator signal
        if c in low:
            s += W_CONST; hits.append(c)
    for a in sig["apis"]:
        if a in low:
            s += W_CMP if a in sig["cmp"] else W_API
            hits.append(a)
    for t in sig["strings"]:
        if t in low:
            s += W_STRING; hits.append(t)
    if "==" in line or "!=" in line:               # a decision point
        s += W_RELOP; hits.append("cmp")
    # structural: a byte transform writing/reading a buffer (dst = src ^ key) is a decrypt/encode
    # tell with NO constant - custom XOR/RC4/stream ciphers. Pure structure, answer-agnostic.
    if "^" in line and "=" in line and ("*(" in line or "[" in line):
        s += W_XFORM; hits.append("xform")
    if _MODKEY.search(line):                        # key cycling (key[i % keylen])
        s += 1
    return s, hits


# ---- return / decision backward slice ---------------------------------------------------------------

_ID = re.compile(r'[A-Za-z_]\w*')
_ASSIGN = re.compile(r'^\s*\**\(?([A-Za-z_]\w*)')   # lhs identifier of an assignment-ish line


def return_slice(lines):
    """Line indices feeding any return/if decision, via a bottom-up variable trace."""
    want = set()
    for ln in lines:
        if re.search(r'\breturn\b', ln) or re.search(r'\bif\b', ln) or "==" in ln or "!=" in ln:
            want |= set(_ID.findall(ln))
    slice_idx = set()
    for i in range(len(lines) - 1, -1, -1):
        ln = lines[i]
        if "=" in ln and "==" not in ln and "!=" not in ln and ">=" not in ln and "<=" not in ln:
            lhs = _ASSIGN.match(ln)
            ids = set(_ID.findall(ln))
            if lhs and lhs.group(1) in want:
                slice_idx.add(i)
                want |= ids                         # pull in the RHS feeders
    return slice_idx


# ---- carve ------------------------------------------------------------------------------------------

_XFORM_INTENTS = {"crypto", "api_hashing", "validation"}   # questions where transform loops matter


def carve(text, sig, window=40, step=4, ctx=12, regions=2, intents=None, must_keep=True, must_cap=3):
    """Narrow to up to `regions` top-scoring non-overlapping windows, PLUS:
      - question-aware boost: if `intents` (routed categories) point at crypto/hashing/validation,
        transform-loop lines are lifted so the decrypt window ranks without raising `regions`.
      - must-keep: windows holding a transform loop (dst = src ^ key) or a compare are kept even
        when low-scoring, so a custom XOR decryptor is never starved by louder network signals."""
    lines = text.splitlines()
    n = len(lines)
    ls = [score_line(l, sig) for l in lines]
    scores = [s for s, _ in ls]

    if intents and (set(intents) & _XFORM_INTENTS):   # lift transform lines for decrypt/hash questions
        for idx, (_, h) in enumerate(ls):
            if "xform" in h:
                scores[idx] += W_XFORM * 2

    if n <= window:                                 # already small enough
        return {"lines": lines, "score": sum(scores), "why": _why(ls, 0, n),
                "full": True, "regions": 1, "kept": n, "total": n}

    cands = []                                      # (score, i, j) for every window
    i = 0
    while i < n:
        j = min(i + window, n)
        cands.append((sum(scores[i:j]), i, j))
        if j == n:
            break
        i += step
    cands.sort(reverse=True)
    top = cands[0][0]

    chosen = []                                     # list of (a, b, win_i, win_j)
    for sc, wi, wj in cands:
        if len(chosen) >= max(1, regions):
            break
        if sc <= 0:
            break
        if chosen and sc < max(1, top * 0.15):      # drop weak extra regions (keep only real clusters)
            break
        a, b = max(0, wi - ctx), min(n, wj + ctx)
        if any(not (b <= x or a >= y) for x, y, _, _ in chosen):   # overlaps an already-chosen region
            continue
        chosen.append((a, b, wi, wj))

    # must-keep: force in windows holding a transform loop or compare, even if low-scoring, so a
    # custom XOR decryptor is never starved by louder network/API clusters (capped to avoid bloat).
    if must_keep:
        added = 0
        for i, (_, h) in enumerate(ls):
            if added >= must_cap:
                break
            if "xform" not in h and "cmp" not in h:
                continue
            if any(a <= i < b for a, b, _, _ in chosen):
                continue
            chosen.append((max(0, i - ctx), min(n, i + 1 + ctx), i, i + 1)); added += 1

    sl = return_slice(lines)
    # fallback ONLY when nothing scored: no signal to lock onto -> use the decision/return slice.
    if top < W_CONST and sl:
        chosen = [(max(0, min(sl) - ctx), min(n, max(sl) + 1 + ctx), min(sl), max(sl) + 1)]

    chosen.sort()                                   # source order; merge touching/overlapping regions
    merged = []
    whyspans = []
    for a, b, wi, wj in chosen:
        if merged and a <= merged[-1][1] + 2:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
        whyspans.append((wi, min(wj, n)))

    out, kept, prev = [], 0, 0                       # stitch regions with explicit gap markers
    for a, b in merged:
        if a > prev:
            out.append("    // ... %d lines omitted ..." % (a - prev))
        out.extend(lines[a:b]); kept += b - a; prev = b
    if prev < n:
        out.append("    // ... %d lines omitted ..." % (n - prev))

    why = {}
    for wi, wj in whyspans:
        for k, c in _why(ls, wi, wj):
            why[k] = why.get(k, 0) + c
    why = sorted(why.items(), key=lambda kv: -kv[1])[:8]

    return {"lines": out, "score": top, "why": why, "full": False,
            "regions": len(merged), "kept": kept, "total": n}


def _why(ls, a, b):
    hits = {}
    for _, h in ls[a:b]:
        for x in h:
            hits[x] = hits.get(x, 0) + 1
    return sorted(hits.items(), key=lambda kv: -kv[1])[:8]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--sig", default="signatures.json")
    ap.add_argument("--window", type=int, default=40)
    ap.add_argument("--ctx", type=int, default=12)
    ap.add_argument("--regions", type=int, default=2)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    sig = load_signals(a.sig)
    text = open(a.file).read()
    r = carve(text, sig, window=a.window, ctx=a.ctx, regions=a.regions)
    if not a.quiet:
        tot = r.get("total", len(r["lines"]))
        sys.stderr.write("carved %d region(s), %d of %d lines kept (%d%% of function)  top-score=%d\n"
                         % (r.get("regions", 1), r.get("kept", len(r["lines"])), tot,
                            100 * r.get("kept", len(r["lines"])) // max(tot, 1), r["score"]))
        sys.stderr.write("why: %s\n" % ", ".join("%s x%d" % (k, v) for k, v in r["why"]))
        sys.stderr.write("-" * 60 + "\n")
    sys.stdout.write("\n".join(r["lines"]) + "\n")


if __name__ == "__main__":
    main()
