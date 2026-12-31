#!/usr/bin/env python3
"""
miser.py - interactive model-free RE triage over a running pyghidra-lite SSE server.

Start it, then drive it from the MISER> prompt:

    $ python3 miser.py
    MISER> extract ~/re_files/sbs.exe "Your choice:"     # build the author-function list
    MISER> scan   ~/re_files/sbs.exe                      # score capabilities (auto-saves)
    MISER> ask    what password decrypts the shellcode    # answer from the scores

State (scores + author list) is cached in ~/.miser/ and reused automatically, so
once a binary is scanned you can just `ask`. `model on` to get LLM answers.

Needs:  pip install mcp
Optional (compaction): pip install tree_sitter tree_sitter_c ; brew install clang-format
"""

import asyncio
import bisect
import collections
import hashlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

try:
    from mcp.client.session import ClientSession
    from mcp.client.sse import sse_client
except ImportError:
    sys.exit("pip install mcp")

try:
    from compact_ghidra import compact_ghidra
except Exception as e:
    compact_ghidra = None
    _COMPACT_ERR = e

# token-reduction passes (all optional; degrade gracefully if a module is missing)
try:
    import carve_tool as _carve  # narrow each function to its highest-signal region
except Exception:
    _carve = None
try:
    import minify_tool as _minify  # lossless, reversible identifier shortening
except Exception:
    _minify = None
try:
    from collapse_tool import (
        drop_simd as _drop_simd,
    )  # lossy, opt-in SIMD-noise removal
except Exception:
    _drop_simd = None

URL = os.environ.get("PYGHIDRA_URL", "http://127.0.0.1:8001/sse")
CACHE = os.path.expanduser("~/.miser")
WEIGHT = {"api": 3, "constant": 2, "string": 1}
_COMPARE_APIS = (
    "memcmp",
    "strcmp",
    "strncmp",
    "strcasecmp",
    "strncasecmp",
    "stricmp",
    "_stricmp",
    "lstrcmp",
    "wcscmp",
    "wcsncmp",
    "strcoll",
    "rtlcomparememory",
    "comparestring",
)
SIGFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "signatures.json")


# --------------------------------------------------------------------------- UI
_TTY = sys.stderr.isatty()
_OUT = sys.stdout.isatty()

# palette
BOLD, DIM, CY, GR, YE, MA, RD, BL = "1", "2", "36", "32", "33", "35", "31", "34"
_CAT_COLOR = {
    "network": BL,
    "download": BL,
    "crypto": MA,
    "injection": RD,
    "process": YE,
    "persistence": GR,
    "keylog_spy": RD,
    "anti_analysis": YE,
    "discovery": CY,
    "filesystem": GR,
    "registry": GR,
    "dynamic_api": MA,
    "privilege": RD,
    "execution": YE,
    "search-hit": DIM,
}


def _c(s, code):
    return "\033[%sm%s\033[0m" % (code, s) if _TTY else s


def co(s, code):
    return "\033[%sm%s\033[0m" % (code, s) if _OUT else s


ORANGE = "38;2;255;120;0"


# semantic colorizers (colored on any tty, so they work for stdout prints and stderr logs alike)
def c_fn(s):
    return "\033[%sm%s\033[0m" % (YE, s) if (_OUT or _TTY) else s  # function names


def c_path(s):
    return "\033[%sm%s\033[0m" % (CY, s) if (_OUT or _TTY) else s  # file paths


def c_hex(s):
    return "\033[%sm%s\033[0m" % (MA, s) if (_OUT or _TTY) else s  # hex / addresses


def c_val(s):
    return "\033[%sm%s\033[0m" % (GR, s) if (_OUT or _TTY) else s  # good / on values


def c_key(s):
    return "\033[%sm%s\033[0m" % (DIM, s) if (_OUT or _TTY) else s  # labels / keys


TAGLINES = [
    "the model is the expensive part — spend it last, and least.",
    "the model is the scarce resource — hoard it.",
    "locate · narrow · verify — then spend the model.",
    "deterministic first. model last. nothing leaves the box.",
    "signatures do the work; the model just signs off.",
    "spend the model like it's your last dollar.",
]


def _next_tagline():
    f = os.path.join(CACHE, ".tagline")
    try:
        i = int(open(f).read().strip())
    except Exception:
        i = -1
    i = (i + 1) % len(TAGLINES)
    try:
        open(f, "w").write(str(i))
    except Exception:
        pass
    return TAGLINES[i]


def banner(ver="0.1"):
    art = r"""
    ███╗   ███╗██╗███████╗███████╗██████╗ 
    ████╗ ████║██║██╔════╝██╔════╝██╔══██╗
    ██╔████╔██║██║███████╗█████╗  ██████╔╝
    ██║╚██╔╝██║██║╚════██║██╔══╝  ██╔══██╗
    ██║ ╚═╝ ██║██║███████║███████╗██║  ██║
    ╚═╝     ╚═╝╚═╝╚══════╝╚══════╝╚═╝  ╚═╝
                                               
"""
    print()
    print(co(art.strip("\n"), "38;5;214"))
    O = lambda s: co(s, ORANGE)
    print(
        "  "
        + O("M")
        + co("inimal-", DIM)
        + O("I")
        + co("nference ", DIM)
        + O("S")
        + co("ignature ", DIM)
        + O("E")
        + co("ngine for ", DIM)
        + O("R")
        + co("E", DIM)
        + co("   v%s" % ver, DIM)
    )
    print("  " + co(_next_tagline(), DIM))
    print("  " + co("\u2500" * 58, DIM))


def catc(cat):
    return co(cat, _CAT_COLOR.get(cat, CY))


def rule(label="", color=CY):
    w = 60
    if label:
        bar = "── %s " % label + "─" * max(0, w - len(label) - 4)
    else:
        bar = "─" * w
    return co(bar, color)


def pretty_json(obj, indent=0):
    """Compact, colorized JSON for terminal reading."""
    pad = "  " * indent
    if isinstance(obj, dict):
        if not obj:
            return "{}"
        lines = ["{"]
        items = list(obj.items())
        for i, (k, v) in enumerate(items):
            comma = "," if i < len(items) - 1 else ""
            lines.append(
                "%s  %s: %s%s"
                % (pad, co('"%s"' % k, CY), pretty_json(v, indent + 1), comma)
            )
        lines.append(pad + "}")
        return "\n".join(lines)
    if isinstance(obj, list):
        if not obj or all(not isinstance(x, (dict, list)) for x in obj):
            return "[" + ", ".join(pretty_json(x) for x in obj) + "]"
        return (
            "[\n"
            + ",\n".join("%s  %s" % (pad, pretty_json(x, indent + 1)) for x in obj)
            + "\n"
            + pad
            + "]"
        )
    if isinstance(obj, str):
        return co('"%s"' % obj, GR)
    if isinstance(obj, bool):
        return co(str(obj).lower(), YE)
    return co(str(obj), MA)


_NORM_SUBS = [
    (
        re.compile(
            r"\b(?:var_|local_|uStack_|acStack_|auStack_|iStack_|lStack_|puVar|uVar|iVar|lVar|cVar|bVar|pcVar|piVar|plVar|pbVar|auVar|pvVar|DAT_|UNK_|LAB_|FUN_|sub_|data_)[0-9a-fA-Fx_]+"
        ),
        "V",
    ),
    (
        re.compile(r"\b[re][a-z0-9]{1,3}_\d+\b"),
        "R",
    ),  # rax_3, r8_21, zmm0_1-style SSA names
    (
        re.compile(r"0x[0-9a-fA-F]+"),
        "N",
    ),  # hex and decimal both -> N (so 8 and 0x10 match)
    (re.compile(r"\b\d+\b"), "N"),
]


def _norm_shape(line):
    """Collapse a line to a structural 'shape' - identifiers, SSA temps, hex and decimal
    literals become placeholders - so two loop bodies that differ only in var names / offsets
    compare equal."""
    s = line.strip()
    for rx, rep in _NORM_SUBS:
        s = rx.sub(rep, s)
    return s


_SIG_CALL = re.compile(r"\b(?:FUN_[0-9a-fA-F]+|sub_[0-9a-fA-F]+|thunk_\w+|j_\w+)\b")
_SIG_STR = re.compile(r'"[^"]*"')
_SIG_HEX = re.compile(r"0x[0-9a-fA-F]{6,}")


def _signal_tokens(text):
    """Calls, strings, magic constants - must never be dropped by collapse."""
    s = set(_SIG_CALL.findall(text))
    s |= set(_SIG_STR.findall(text))
    s |= set(h.lower() for h in _SIG_HEX.findall(text))
    return s


def collapse_repeats(code, min_window=2, min_repeats=3):
    """Collapse consecutive near-identical blocks (e.g. Ghidra's N back-to-back hex-decode loops,
    or runs of zero-inits) to ONE copy plus a '/* repeats M times */' note. Lossless in meaning:
    the reader/model sees the block once and is told it recurs. Works on the normalized shape, so
    blocks that differ only in variable names / offsets still fold. Backend-agnostic."""
    lines = code.split("\n")
    shapes = [_norm_shape(l) for l in lines]
    n = len(lines)
    out, i = [], 0
    while i < n:
        best = None  # (window, repeats)
        maxw = min((n - i) // 2, 60)
        for w in range(1, maxw + 1):
            if any(
                not shapes[i + k].strip() for k in range(w)
            ):  # skip windows that are mostly blank
                continue
            reps = 1
            while shapes[i + reps * w : i + (reps + 1) * w] == shapes[i : i + w]:
                reps += 1
            if reps >= min_repeats and (w >= min_window or reps >= 4):
                if best is None or w * reps > best[0] * best[1]:
                    best = (w, reps)
        if best:
            w, reps = best
            # signal guard: only fold blocks with identical calls/strings/magic-constants, so a
            # FUN_A loop and a FUN_B loop never collapse into one (which would drop FUN_B).
            sig0 = _signal_tokens("\n".join(lines[i : i + w]))
            reps_sig = 1
            while (
                reps_sig < reps
                and _signal_tokens(
                    "\n".join(lines[i + reps_sig * w : i + (reps_sig + 1) * w])
                )
                == sig0
            ):
                reps_sig += 1
            if reps_sig >= min_repeats:
                out.extend(lines[i : i + w])
                indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
                out.append(
                    "%s/* ^ the preceding %d-line block repeats %d times (near-identical; "
                    "shown once) */" % (indent, w, reps_sig)
                )
                i += w * reps_sig
                continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def colorize_code(text):
    """Light syntax highlighting for decompiled C / asm."""
    if not _OUT:
        return text
    out = []
    for line in text.splitlines():
        if "reconstructed stack strings" in line:
            out.append(co(line, "1;" + MA))
            continue
        # peel a trailing /* ... */ comment and color it separately
        comment = ""
        m = re.search(r"(/\*.*?\*/)\s*$", line)
        if m:
            comment = " " + co(m.group(1), GR)
            line = line[: m.start()].rstrip()
        if line.strip().startswith("//"):
            out.append(co(line, DIM) + comment)
            continue
        line = re.sub(r"\b(FUN_[0-9a-fA-F]+)\b", lambda x: co(x.group(1), YE), line)
        line = re.sub(r'("(?:[^"\\]|\\.)*")', lambda x: co(x.group(1), GR), line)
        line = re.sub(r"\b(0x[0-9a-fA-F]+)\b", lambda x: co(x.group(1), CY), line)
        out.append(line + comment)
    return "\n".join(out)


HELP_ROWS = [
    (
        "analyze <binary> [fast|default|deep] [fresh]",
        "open/analyze a binary (sets the current binary)",
    ),
    (
        'set anchor "string"',
        "narrow to the author-function list via a known string (current binary)",
    ),
    (
        "scan",
        "score the current binary (load cache if present, else fresh, auto-saves)",
    ),
    ("rescan", "force a fresh scan of the current binary (ignore the cache)"),
    ("ask <question>", "answer from the current binary's scores (scan first)"),
    ("show <function>", "print the compacted decompilation of one function"),
    ("disasm <function>", "print raw disassembly (lossless)"),
    ("use <binary>", "switch to an already-scanned binary (loads its cache)"),
    ("funcs", "diagnostic: show the handle + how many functions list_functions sees"),
    ("named", "list functions with a real (non-FUN_) name — usable xref seeds"),
    (
        'strings [substring] [N]',
        "list candidate anchor strings from the file (local); pick one for `set anchor`",
    ),
    (
        "walk [seed] [N]",
        "BFS the call graph from a seed (default `entry`) to N funcs, then rescan",
    ),
    (
        "objwalk [seed] [N]",
        "build the call graph locally with objdump (beats CFG), BFS, then rescan",
    ),
    ("xref <name>", "diagnostic: who calls / is called by a function"),
    (
        "obf <func>",
        "classify a function/region as clean vs obfuscated (anti-disasm detector)",
    ),
    (
        "triage [N] [suspect]",
        "one objdump pass: classify all funcs, keep clean set as targets, then rescan",
    ),
    ("model on | off", "toggle LLM answers (off = show the bundle)"),
    ("models", "list models the server offers (then: set model_name <id>)"),
    (
        "set dig_mode static|guided",
        "v1 static xref dig vs v2 model-guided next-hop (A/B)",
    ),
    (
        "set collapse on|off",
        "fold consecutive near-identical blocks to one copy (default on)",
    ),
    (
        "set carve on|off",
        "narrow each function to its highest-signal region before sending (default on)",
    ),
    (
        "set minify on|off",
        "losslessly shorten Ghidra identifiers; answer mapped back (default on)",
    ),
    (
        "set drop_simd on|off",
        "remove SIMD byte-slice noise — lossy, opt-in (default off)",
    ),
    (
        "set <opt> <value>",
        "model_name, backend, model_url, profile, max_rounds, max_tokens, k, max_funcs, scan_max, req_budget, carve_window, carve_ctx, raw, think",
    ),
    ("status", "show current binary / model settings"),
    ("help", "this"),
    ("quit", "exit"),
]


def render_help():
    print(rule("commands", CY))
    for cmd, desc in HELP_ROWS:
        print("  %s  %s" % (co("%-46s" % cmd, "1;" + YE), co(desc, DIM)))
    print(rule("", CY))


def log(m):
    sys.stderr.write(m + "\n")
    sys.stderr.flush()


class Bar:
    def __init__(self, total, label="", width=30):
        self.total = max(1, total)
        self.n = 0
        self.label = label
        self.width = width
        self.t0 = time.time()

    def update(self, n=1, note=""):
        self.n += n
        frac = min(1.0, self.n / self.total)
        bar = "█" * int(self.width * frac) + "░" * (self.width - int(self.width * frac))
        sys.stderr.write(
            "\r%s %s %3d%% (%d/%d) %4.0fs %-26s"
            % (
                self.label,
                _c(bar, "36"),
                int(frac * 100),
                self.n,
                self.total,
                time.time() - self.t0,
                note[:26],
            )
        )
        sys.stderr.flush()

    def done(self, note="done"):
        self.update(0, note)
        sys.stderr.write("\n")
        sys.stderr.flush()


class Spinner:
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label=""):
        self.label = label
        self._stop = threading.Event()
        self._t = None
        self.t0 = time.time()

    def set(self, label):
        self.label = label  # the spinner thread reads self.label live each frame
        if not _TTY:
            log(label + "...")

    def __enter__(self):
        if not _TTY:
            log(self.label + "...")
            return self

        def run():
            for ch in itertools.cycle(self.FRAMES):
                if self._stop.is_set():
                    break
                sys.stderr.write(
                    "\r%s %s %4.0fs   "
                    % (_c(ch, "36"), self.label, time.time() - self.t0)
                )
                sys.stderr.flush()
                time.sleep(0.1)

        self._t = threading.Thread(target=run, daemon=True)
        self._t.start()
        return self

    def __exit__(self, *a):
        self._stop.set()
        if self._t:
            self._t.join(timeout=0.3)
        if _TTY:
            sys.stderr.write(
                "\r%s %s %4.0fs\n" % (_c("✓", "32"), self.label, time.time() - self.t0)
            )
            sys.stderr.flush()


# ------------------------------------------------------------------------- MCP
def text_of(r):
    return "\n".join(
        c.text for c in (getattr(r, "content", []) or []) if getattr(c, "text", None)
    )


class BudgetExceeded(Exception):
    """Raised when a scan would exceed its server-request budget (pyghidra-lite
    terminates its own process after 10000 requests, so we stop well short)."""


# session-wide server-request accounting. `limit` is only armed during a scan.
REQ = {"n": 0, "limit": 0}


async def call_try(session, name, variants):
    if REQ["limit"] and REQ["n"] >= REQ["limit"]:
        raise BudgetExceeded("request budget reached (%d calls)" % REQ["n"])
    last = None
    for kw in variants:
        try:
            r = text_of(await session.call_tool(name, kw))
            REQ["n"] += 1
            return r
        except BudgetExceeded:
            raise
        except Exception as e:
            last = e
    raise last


async def list_binaries(session, jobs=True):
    for args in [{"jobs": jobs}, {}] if jobs else [{}]:
        try:
            j = json.loads(await call_try(session, "binaries", [args]))
            lst = (
                j
                if isinstance(j, list)
                else (j.get("binaries") or j.get("items") or [])
            )
            if isinstance(lst, list):
                return [b for b in lst if isinstance(b, dict)]
        except Exception:
            continue
    return []


def _entry_matches(b, base):
    return base in json.dumps(b).lower()


# status vocabulary seen across pyghidra-lite builds. A background analysis job
# reports an ACTIVE status (and/or an eta/progress) while it runs; a finished one
# reports a DONE status (or simply stops appearing in the jobs listing).
_ACTIVE_STATUS = {
    "queued",
    "running",
    "analyzing",
    "importing",
    "pending",
    "in_progress",
    "in-progress",
    "processing",
    "working",
    "started",
    "loading",
}
_DONE_STATUS = {
    "ready",
    "complete",
    "completed",
    "done",
    "finished",
    "ok",
    "success",
    "analyzed",
}


def _status_of(b):
    for k in ("status", "state", "stage", "phase"):
        v = b.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip().lower()
    return None


def _is_active(b):
    """True=still working, False=done, None=can't tell from status alone."""
    s = _status_of(b)
    if s in _ACTIVE_STATUS:
        return True
    if s in _DONE_STATUS:
        return False
    for k in (
        "eta_sec",
        "eta",
        "eta_seconds",
        "remaining_sec",
    ):  # a positive eta => still running
        try:
            if float(b.get(k)) > 0:
                return True
        except (TypeError, ValueError):
            pass
    p = b.get("progress", b.get("percent"))  # progress < 100 => still running
    try:
        if p is not None and float(p) < 100:
            return True
    except (TypeError, ValueError):
        pass
    return None


async def analysis_ready(session, name):
    """True only when analysis `name` is genuinely finished - NOT merely present as a
    queued/running background job. A handle existing is not the same as it being ready."""
    if not name:
        return False
    jobs = await list_binaries(session, True)
    active = set()
    for b in jobs:
        nm = b.get("name")
        if nm == name:
            if _status_of(b) in _DONE_STATUS:
                return True
            if _is_active(b) is True:
                return False
        if nm and _is_active(b) is True:
            active.add(nm)
    if name in active:
        return False
    # not flagged active anywhere: confirm it shows up in the ready-only listing
    ready_only = await list_binaries(session, False)
    return any(b.get("name") == name for b in ready_only)


_PROFILE_RANK = {
    "deep": 0,
    "default": 1,
    "fast": 2,
}  # deeper analysis = better xrefs/decompilation


async def best_handle(session, path, want="deep"):
    """Canonical name of a READY analysis for this file. Prefers `want`, then the deepest
    profile available. Never returns a handle whose analysis job is still running."""
    base = os.path.basename(path).lower()
    matches = [b for b in await list_binaries(session, True) if _entry_matches(b, base)]
    if not matches:
        return None
    done = [b for b in matches if _status_of(b) in _DONE_STATUS]
    if not done:  # no explicit done-status: accept only handles confirmed ready, never active ones
        done = [
            b
            for b in matches
            if _is_active(b) is not True
            and await analysis_ready(session, b.get("name"))
        ]
    if not done:
        return None
    done.sort(
        key=lambda b: (
            0 if b.get("profile") == want else 1,
            _PROFILE_RANK.get(b.get("profile"), 3),
        )
    )
    return done[0].get("name")


async def wait_ready(session, path, profile, name=None, eta=None):
    """Poll until the analysis is genuinely finished. If `name` (the handle from load)
    is known, wait for THAT handle to complete; otherwise wait for any done analysis
    at this profile. Returns the ready handle name, or None on timeout."""
    base = os.path.basename(path).lower()
    deadline = time.monotonic() + min(max((eta or 120) * 3, 180), 1800)
    while time.monotonic() < deadline:
        if name:
            if await analysis_ready(session, name):
                return name
        else:
            done = [
                b
                for b in await list_binaries(session, True)
                if _status_of(b) in _DONE_STATUS and _entry_matches(b, base)
            ]
            done.sort(key=lambda b: 0 if b.get("profile") == profile else 1)
            if done:
                return done[0].get("name")
        await asyncio.sleep(3)
    return None


async def resolve_handle(session, path, want="deep"):
    # prefer a ready analysis already in the project (deepest profile)
    name = await best_handle(session, path, want)
    if name:
        return name
    base = os.path.basename(path)
    cands = []

    def grab(txt):
        try:
            j = json.loads(txt)
        except Exception:
            return
        objs = (
            j if isinstance(j, list) else (j.get("binaries") or j.get("items") or [j])
        )
        for it in objs:
            if isinstance(it, dict):
                for k in ("name", "unit_id", "analysis_id", "binary_name", "id"):
                    if it.get(k):
                        cands.append(str(it[k]))

    try:
        grab(
            await call_try(
                session,
                "load",
                [
                    {"path": path, "analyze": True, "profile": want},
                    {"path": path},
                    {"binary": path},
                ],
            )
        )
    except Exception:
        pass
    try:
        grab(await call_try(session, "binaries", [{}]))
    except Exception:
        pass
    cands.append(base)
    seen = []
    for c in cands:
        if c and c not in seen:
            seen.append(c)
    for c in seen:
        try:
            if (
                "not found"
                not in (
                    await call_try(session, "search", [{"binary": c, "query": "a"}])
                ).lower()
            ):
                return c
        except Exception:
            continue
    return seen[0] if seen else base


async def search(session, h, term):
    return await call_try(
        session,
        "search",
        [
            {"binary": h, "query": term},
            {"binary": h, "query": term, "kind": "all"},
            {"binary": h, "pattern": term},
        ],
    )


async def xrefs(session, h, fn):
    return await call_try(
        session,
        "xrefs",
        [
            {"binary": h, "target": fn},
            {"binary": h, "function": fn},
            {"binary": h, "name": fn},
        ],
    )


async def code_json(session, h, fn):
    raw = await call_try(
        session,
        "code",
        [
            {"binary": h, "target": fn, "what": "decompile"},
            {"binary": h, "function": fn, "what": "decompile"},
            {"binary": h, "target": fn},
        ],
    )
    try:
        j = json.loads(raw)
        return (j if isinstance(j, dict) else {"code": raw}), raw
    except Exception:
        return {"code": raw}, raw


def _code_cache_dir(h):
    d = os.path.join(CACHE, "code", re.sub(r"[^A-Za-z0-9._-]", "_", str(h)))
    os.makedirs(d, exist_ok=True)
    return d


async def cached_code_json(session, h, fn):
    """Decompile `fn`, reusing a disk copy when present. The decompilation of a given
    (handle, function) never changes - the handle encodes the profile - so caching it
    makes `rescan` nearly free and keeps us far under the server's request cap."""
    fpath = os.path.join(
        _code_cache_dir(h), re.sub(r"[^A-Za-z0-9._-]", "_", str(fn))[:180] + ".json"
    )
    if os.path.exists(fpath):
        try:
            return json.load(open(fpath)), None
        except Exception:
            pass
    j, _ = await code_json(session, h, fn)
    try:
        json.dump(j, open(fpath, "w"))
    except Exception:
        pass
    return j, None


def parse_search(txt):
    try:
        data = json.loads(txt)
    except Exception:
        return []
    out = []
    if isinstance(data, dict):
        for k, v in data.items():
            if k == "query" or not isinstance(v, list):
                continue
            for it in v:
                if not isinstance(it, dict):
                    continue
                refs = it.get("refs") or it.get("callers") or []
                if refs:
                    for r in refs:
                        out.append((str(r), ""))
                else:
                    nm, ad = (
                        it.get("name") or it.get("value") or "",
                        it.get("address") or it.get("addr") or "",
                    )
                    if nm or ad:
                        out.append((str(nm), str(ad)))
    return out


def parse_callers(txt):
    try:
        j = json.loads(txt)
    except Exception:
        return []
    refs = j.get("references") or j.get("refs") or [] if isinstance(j, dict) else []
    out = []
    for r in refs:
        if isinstance(r, dict) and r.get("from_func"):
            out.append(str(r["from_func"]))
    return out


# --------------------------------------------------------------------- authors
def norm_hex(key):
    m = re.search(r"(?:FUN_|0x)?([0-9a-fA-F]{5,})$", key or "")
    return m.group(1).lower() if m else None


def load_authors(path):
    hexes, names = set(), set()
    if path and os.path.exists(path):
        for line in open(path, errors="ignore"):
            for h in re.findall(r"(?:FUN_|0x)?([0-9a-fA-F]{5,})", line):
                hexes.add(h.lower())
            for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_:$<>@?]{3,})\b", line):
                if not re.fullmatch(r"(?:FUN_)?[0-9a-fA-F]+", tok):
                    names.add(tok)
    return hexes, names


def is_author(key, hexes, names):
    nh = norm_hex(key)
    return (nh in hexes) if nh else (key in names)


_LIBC = {
    "printf",
    "sprintf",
    "snprintf",
    "fprintf",
    "vsnprintf",
    "vprintf",
    "puts",
    "putchar",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "bcopy",
    "strlen",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "strcmp",
    "strncmp",
    "strstr",
    "strchr",
    "strrchr",
    "strdup",
    "strtok",
    "atoi",
    "atol",
    "strtol",
    "fopen",
    "fread",
    "fwrite",
    "fclose",
    "fgets",
    "fputs",
    "fseek",
    "ftell",
    "read",
    "write",
    "close",
    "open",
    "lseek",
    "stat",
    "socket",
    "connect",
    "send",
    "recv",
    "sendto",
    "recvfrom",
    "bind",
    "listen",
    "accept",
    "getaddrinfo",
    "freeaddrinfo",
    "gethostname",
    "gethostbyname",
    "getenv",
    "setenv",
    "popen",
    "pclose",
    "system",
    "fork",
    "execve",
    "exit",
    "_exit",
    "abort",
    "htons",
    "ntohs",
    "inet_addr",
    "inet_ntop",
    "inet_pton",
    "usleep",
    "sleep",
    "nanosleep",
    "time",
    "rand",
    "srand",
    "perror",
    "strerror",
    "cccrypt",
    "cccryptorcreate",
    "ccrandomgeneratebytes",
    "qsort",
    "bsearch",
    "pthread_create",
    "pthread_join",
    "dlopen",
    "dlsym",
    "dlclose",
    "getpwuid",
    "getuid",
}


def funcish(name):
    """A plausible author/local function name, not an import/thunk/C++ runtime symbol or libc."""
    if not name or "EXTERNAL" in name or name.startswith("thunk_"):
        return False
    n = name[1:] if name.startswith("_") else name  # strip Mach-O leading underscore
    if n.startswith("FUN_"):
        return True
    if n.lower() in _LIBC:
        return False
    return not (
        n.startswith("??") or n.startswith("__") or "::" in n or n[:3].isupper()
    )


def _parse_addrs(txt):
    """Pull address-looking values out of any search result (for byte-search hits)."""
    out = []
    try:
        data = json.loads(txt)
    except Exception:
        return re.findall(r"\b0x[0-9a-fA-F]{5,}\b|\b1[0-9a-fA-F]{7,}\b", txt)

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("address", "addr", "location", "offset") and isinstance(
                    v, (str, int)
                ):
                    out.append(str(v))
                else:
                    walk(v)
        elif isinstance(o, list):
            for x in o:
                walk(x)

    walk(data)
    return out


_PRINTABLE = re.compile(rb"[\x20-\x7e]{%d,}")


def _file_strings(binf, min_len=4, substr=None, limit=60):
    """Printable ASCII (and UTF-16LE) strings read straight from the file - server-independent, so
    what it lists is guaranteed anchorable. Deduped, in file order, optionally filtered by substring."""
    try:
        data = open(binf, "rb").read()
    except Exception:
        return []
    rx = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    seen, out = set(), []
    for m in rx.findall(data):
        t = m.decode("ascii", "ignore")
        if t not in seen:
            seen.add(t); out.append(t)
    # UTF-16LE: ascii byte followed by 0x00, repeated
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        t = m.group(0).decode("utf-16-le", "ignore")
        if t not in seen:
            seen.add(t); out.append(t)
    if substr:
        sl = substr.lower()
        out = [t for t in out if sl in t.lower()]
    return out[:limit]


def _objdump_string_vas(binf, anchor, objbin="objdump"):
    """VAs where `anchor` bytes appear, found by reassembling `objdump -s` section dumps.
    Server-independent: works even when Ghidra's string index / byte search miss the string."""
    want = anchor.encode("utf-8", "ignore")
    try:
        out = subprocess.run([objbin, "-s", binf], capture_output=True, text=True, timeout=300).stdout
    except Exception:
        return []
    vas, buf, start = [], bytearray(), None
    line_re = re.compile(r"^\s*([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{2,8}\s+){1,4})")

    def flush():
        nonlocal buf, start
        if start is not None and buf:
            i = 0
            while True:
                j = buf.find(want, i)
                if j < 0:
                    break
                vas.append(start + j); i = j + 1
        buf, start = bytearray(), None

    for line in out.splitlines():
        m = line_re.match(line)
        if not m:
            flush(); continue
        addr = int(m.group(1), 16)
        try:
            raw = bytes.fromhex("".join(m.group(2).split()))
        except ValueError:
            flush(); continue
        if start is None:
            start, buf = addr, bytearray(raw)
        elif addr == start + len(buf):
            buf += raw
        else:
            flush(); start, buf = addr, bytearray(raw)
    flush()
    return sorted(set(vas))


async def find_anchor_funcs(session, h, anchor, binf=None):
    """Functions referencing `anchor`. Tries Ghidra's string index first; if that misses
    (e.g. a __const byte array not typed as a string), falls back to byte/all search (reading
    `refs` directly), then to byte-hit address -> xrefs. Returns (funcs, how, debug_raw)."""
    hexb = anchor.encode("utf-8", "ignore").hex()
    debug = []

    async def try_search(kw):
        try:
            return await call_try(session, "search", [kw])
        except Exception as e:
            return "ERR:%s" % e

    # 1) string index
    raw = await try_search({"binary": h, "query": anchor})
    debug.append(("default", raw))
    funcs = [fn for fn, _ in parse_search(raw) if fn]
    if funcs:
        return list(dict.fromkeys(funcs)), "string index", debug

    # 2) byte search (hex pattern only — type=bytes wants hex; ascii errors) and all-search
    for typ, q in (("bytes", hexb), ("all", anchor)):
        raw = await try_search({"binary": h, "query": q, "type": typ})
        debug.append(("%s" % typ, raw))
        funcs = [fn for fn, _ in parse_search(raw) if fn]
        if funcs:
            return list(dict.fromkeys(funcs)), "%s search" % typ, debug
        # 3) map hits to referencing functions: match objects may carry a 'function', else an address
        addrs, direct = [], []
        try:
            j = json.loads(raw)
            for m in j.get("matches") or j.get("results") or []:
                if isinstance(m, dict):
                    if m.get("function"):
                        direct.append(str(m["function"]))
                    elif m.get("address") or m.get("addr"):
                        addrs.append(str(m.get("address") or m.get("addr")))
        except Exception:
            pass
        if direct:
            return list(dict.fromkeys(direct)), "%s match" % typ, debug
        if not addrs:
            addrs = _parse_addrs(raw)
        got = []
        for ad in addrs[:20]:
            a2 = ad if ad.startswith("0x") else "0x" + ad
            for tgt in (ad, a2):
                for xkw in (
                    {"binary": h, "target": tgt, "direction": "to"},
                    {"binary": h, "target": tgt},
                ):
                    try:
                        xr = await call_try(session, "xrefs", [xkw])
                        debug.append(("xref %s" % tgt, xr[:300]))
                        got += parse_callers(xr)
                    except Exception as e:
                        debug.append(("xref %s ERR" % tgt, str(e)[:200]))
        got = [f for f in got if f]
        if got:
            return list(dict.fromkeys(got)), "%s->xref" % typ, debug

    # 4) SERVER-INDEPENDENT: locate the string in the file with objdump, then xref its VA via the
    # server (address xrefs work even when the string index / byte search don't). Ghidra may rebase
    # a PIE at 0x100000, so try the raw VA and the common rebased VA.
    if binf and os.path.exists(binf):
        vas = _objdump_string_vas(binf, anchor)
        debug.append(("local objdump VAs", ", ".join(hex(v) for v in vas[:8]) or "(none)"))
        got = []
        for v in vas[:20]:
            for cand in (v, v + 0x100000):
                for tgt in ("0x%x" % cand, "%x" % cand):
                    for xkw in ({"binary": h, "target": tgt, "direction": "to"},
                                {"binary": h, "target": tgt}):
                        try:
                            got += parse_callers(await call_try(session, "xrefs", [xkw]))
                        except Exception:
                            pass
        got = [f for f in got if f]
        if got:
            return list(dict.fromkeys(got)), "objdump->xref", debug

    return [], "none", debug


# ============================================================== EXTRACT (author list)
async def do_extract(session, h, anchor, base_path, binf=None):
    """Port of the Ghidra StringExtract script: anchor string -> climb to roots ->
    walk callees down -> keep FUN_ in the anchor's 64KB base. Writes module_<bin>.txt."""
    with Spinner("finding anchor '%s'" % anchor[:30]):
        anchors, how, debug = await find_anchor_funcs(session, h, anchor, binf)
    if not anchors:
        log("anchor not found via string index, byte search, or byte->xref.")
        log(co("raw search responses (paste these if it should have matched):", DIM))
        for tag, raw in debug:
            log(co("  [%s] %s" % (tag, (raw or "")[:300].replace("\n", " ")), DIM))
        log("Try a different anchor (a string you know is used in author code).")
        return None
    log(
        "%s (%s): %s"
        % (c_key("anchor functions"), how, ", ".join(c_fn(a) for a in anchors[:6]))
    )

    # 64KB base window from the first anchor function's address (stripped FUN_ binaries only).
    # Named binaries have no hex in the name -> no window; rely on funcish instead.
    base = None
    for a in anchors:
        nh = norm_hex(a)
        if nh:
            base = int(nh, 16) & ~0xFFFF
            break
    if base is None:
        log(
            co(
                "named binary (no address window) — using name-based author filter only",
                DIM,
            )
        )
    else:
        log("%s %s" % (c_key("base window:"), c_hex("0x%x" % base)))

    def in_base(name):
        if base is None:  # no window -> don't filter by address
            return True
        nh = norm_hex(name)
        return nh is not None and (int(nh, 16) & ~0xFFFF) == base

    # climb UP to roots
    with Spinner("climbing to root"):
        cur, visited, roots, hops = set(anchors), set(), set(), 0
        while cur and hops < 40:
            nxt = set()
            for fn in cur:
                callers = [
                    c
                    for c in parse_callers(await xrefs(session, h, fn))
                    if funcish(c) and (in_base(c) or not norm_hex(c))
                ]
                if not callers:
                    roots.add(fn)
                else:
                    nxt |= set(callers)
            visited |= cur
            cur = nxt - visited
            hops += 1
    roots |= {a for a in anchors}  # always keep anchors reachable
    log(
        c_key("roots: ")
        + ", ".join(c_fn(r) for r in sorted(roots)[:6])
        + (" …" if len(roots) > 6 else "")
    )

    # walk DOWN collecting callees in-base
    with Spinner("walking call tree"):
        authors, queue, seen = set(), list(roots), set()
        while queue:
            fn = queue.pop()
            if fn in seen:
                continue
            seen.add(fn)
            if funcish(fn) and (in_base(fn) or not norm_hex(fn)):
                authors.add(fn)
            else:
                continue
            j, _ = await code_json(session, h, fn)
            for c in j.get("callees") or []:
                nm = (
                    (c.get("name") or c.get("target") or "")
                    if isinstance(c, dict)
                    else str(c)
                )
                if nm and nm not in seen and funcish(nm) and in_base(nm):
                    queue.append(nm)

    authors = sorted(authors)
    with open(base_path, "w") as f:
        f.write("\n".join(authors) + "\n")
    log(
        "extracted %s author functions -> %s"
        % (c_val(str(len(authors))), c_path(base_path))
    )
    return base_path


# ============================================================================= SCAN
def iter_terms(sigs):
    cats = sigs.get("categories", sigs) if isinstance(sigs, dict) else {}
    for cat, d in cats.items():
        if not isinstance(d, dict):
            continue
        for a in d.get("apis", []):
            yield cat, "api", a
        for s in d.get("strings", []):
            yield cat, "string", s
        for c in d.get("constants", []):
            yield cat, "constant", str(c)


def _author_func_list(authors_path):
    if not authors_path or not os.path.exists(authors_path):
        return []
    return [ln.strip() for ln in open(authors_path, errors="ignore") if ln.strip()]


async def list_functions(session, h, limit=100000):
    try:
        txt = await call_try(
            session, "functions", [{"binary": h, "limit": limit}, {"binary": h}]
        )
        j = json.loads(txt)
        items = (
            j if isinstance(j, list) else (j.get("functions") or j.get("items") or [])
        )
        out = []
        for it in items:
            if isinstance(it, dict):
                out.append(it.get("name") or it.get("addr") or it.get("address"))
            elif isinstance(it, str):
                out.append(it)
        # drop section-like names (.data/.text/...) and empties — they're not functions
        return [x for x in out if x and not str(x).startswith(".")]
    except Exception:
        return []


# decompile-all local scan is constant-aware (catches magic values the string index misses),
# but costs one decompile per function - only feasible up to this many (settable: `set scan_max N`).
SCAN_LOCAL_MAX = 400


async def do_scan(
    session, h, authors_path, save_path, scan_max=SCAN_LOCAL_MAX, req_budget=3000
):
    sigs = json.load(open(SIGFILE))
    terms = list(iter_terms(sigs))
    tl = [(cat, kind, term.lower()) for cat, kind, term in terms]
    scores = collections.defaultdict(lambda: collections.defaultdict(int))
    matched = collections.defaultdict(set)
    stopped = None  # set to a reason string if the budget is hit

    # choose targets: author list > decompile-all (small binary) > global search (large, no authors)
    allf = None
    targets = _author_func_list(authors_path)
    mode = "authors" if targets else None
    if not targets:
        allf = await list_functions(session, h)
        if allf and len(allf) <= scan_max:
            targets, mode = allf, "local-all"

    # arm the per-scan request budget so we stop well short of the server's hard 10000 cap
    REQ["limit"] = (REQ["n"] + req_budget) if req_budget else 0
    try:
        if mode in ("authors", "local-all"):
            # LOCAL path: decompile each target ONCE (cached on disk), match signatures
            # (incl. CONSTANTS) locally. Cost = one server call per uncached function.
            label = "author functions" if mode == "authors" else "functions"
            bar = Bar(len(targets), "scanning")
            done_n = 0
            for fn in targets:
                try:
                    j, _ = await cached_code_json(session, h, fn)
                except BudgetExceeded:
                    stopped = "local"
                    break
                except Exception:
                    j = {}
                parts = [j.get("code", "") or ""]
                for s in j.get("strings") or []:
                    parts.append(
                        (s.get("value") or s.get("string") or "")
                        if isinstance(s, dict)
                        else str(s)
                    )
                for c in j.get("callees") or []:
                    parts.append(
                        (c.get("name") or c.get("target") or "")
                        if isinstance(c, dict)
                        else str(c)
                    )
                low = "\n".join(parts).lower()
                for cat, kind, term in tl:
                    if (
                        term and len(term) >= 2 and term in low
                    ):  # len>=2 guards junk 1-char terms
                        scores[fn][cat] += WEIGHT[kind]
                        matched[fn].add("%s:%s" % (cat, term))
                # a function that CALLS a comparison primitive AND holds an embedded string/const to
                # compare against is the classic serial/key check - boost it above constant-only helpers.
                body = parts[0]
                has_cmp = any(c in low for c in _COMPARE_APIS)
                has_embedded = bool(
                    re.search(r'"[^"]{4,}"', body) or (j.get("strings"))
                )
                if has_cmp and has_embedded:
                    scores[fn]["validation"] += 4
                    matched[fn].add("validation:compare+embedded-data")
                done_n += 1
                bar.update(1, fn[:24])
            bar.done("%d/%d %s" % (done_n, len(targets), label))
            scanned = targets[:done_n]
            rows = []
            for fn in scanned:  # keep zero-score functions too (for expansion/metadata)
                c = scores.get(fn)
                rows.append(
                    (sum(c.values()), fn, max(c, key=c.get), dict(c))
                    if c
                    else (0, fn, "none", {})
                )
            rows.sort(reverse=True)
        else:
            # GLOBAL SEARCH path: large binary, no author list. Dedupe terms so we issue at most
            # one search per UNIQUE string (many signatures share terms), applying every
            # (category,kind) that owns that term to each hit.
            # NOTE: the string index does NOT see code constants, so magic-value signatures won't fire.
            log(
                co(
                    "large binary, no author list — string search (misses code constants; "
                    "run `extract` or raise `scan_max` for a constant-aware scan)",
                    DIM,
                )
            )
            byterm = collections.defaultdict(list)
            for cat, kind, term in terms:
                if term:
                    byterm[term].append((cat, kind))
            uniq = list(byterm.items())
            bar = Bar(len(uniq), "scanning")
            done_n = 0
            for term, owners in uniq:
                try:
                    hits = parse_search(await search(session, h, term))
                except BudgetExceeded:
                    stopped = "global"
                    break
                except Exception:
                    hits = []
                for fn, ad in hits:
                    key = fn or ad
                    if key and not str(key).startswith(
                        "."
                    ):  # skip section names (.data/.text/...)
                        for cat, kind in owners:
                            scores[key][cat] += WEIGHT[kind]
                            matched[key].add("%s:%s" % (cat, term))
                done_n += 1
                bar.update(1, term[:24])
            bar.done("%d/%d unique terms" % (done_n, len(uniq)))
            rows = [
                (sum(c.values()), k, max(c, key=c.get), dict(c))
                for k, c in scores.items()
            ]
            rows.sort(reverse=True)
    finally:
        REQ["limit"] = 0  # disarm: budget only applies during a scan

    if stopped:
        log(
            co(
                "⚠ stopped early at the request budget (%d calls) to protect the server."
                % req_budget,
                "1;33",
            )
        )
        log(
            co(
                "   decompilations so far are cached, so re-running resumes cheaply. To finish:",
                DIM,
            )
        )
        if stopped == "global":
            log(
                co(
                    "   narrow with `extract`, or `set scan_max %d` then `rescan` for a local scan."
                    % (len(allf) + 1 if "allf" in dir() else 2000),
                    DIM,
                )
            )
        else:
            log(
                co(
                    "   `set req_budget <higher>` and `rescan` — cached work won't be repeated.",
                    DIM,
                )
            )
    data = {
        "binary": h,
        "functions": {
            k: {"total": t, "top": top, "categories": c, "terms": sorted(matched[k])}
            for t, k, top, c in rows
        },
    }
    json.dump(data, open(save_path, "w"), indent=2)
    log("saved %d functions -> %s" % (len(data["functions"]), save_path))
    print(rule("capabilities (%d functions)" % len(rows)))
    print(
        "  %s  %s  %s  %s"
        % (
            co("%-5s" % "score", BOLD),
            co("%-24s" % "function", BOLD),
            co("%-12s" % "top", BOLD),
            co("categories", BOLD),
        )
    )
    for t, k, top, c in rows[:15]:
        cats_str = "  ".join(
            "%s:%s" % (catc(cat), co(str(v), DIM))
            for cat, v in sorted(c.items(), key=lambda kv: -kv[1])
        )
        print(
            "  %s  %s  %s  %s"
            % (
                co("%-5d" % t, "1;" + CY),
                co("%-24s" % k[:24], YE),
                catc("%-12s" % top),
                cats_str,
            )
        )
    print(rule())
    return data


# ============================================================================= ASK
HINTS = {
    "validation": [
        "serial",
        "key",
        "password",
        "passcode",
        "license",
        "licence",
        "registration",
        "register",
        "activation",
        "activate",
        "unlock",
        "validate",
        "valid",
        "check",
        "verify",
        "correct",
        "flag",
        "credential",
        "pin",
        "auth",
    ],
    "network": [
        "network",
        "http",
        "https",
        "url",
        "internet",
        "connect",
        "socket",
        "c2",
        "beacon",
        "exfil",
        "post",
        "web",
        "send data",
        "download",
    ],
    "download": [
        "download",
        "fetch",
        "retrieve",
        "pull",
        "stage",
        "payload",
        "shellcode",
        "dropper",
    ],
    "crypto": [
        "crypt",
        "encrypt",
        "decrypt",
        "aes",
        "rc4",
        "xor",
        "cipher",
        "key",
        "obfuscat",
        "decode",
        "encode",
        "decryption",
        "unpack",
        "password",
    ],
    "injection": [
        "inject",
        "shellcode",
        "remote thread",
        "hollow",
        "apc",
        "createremote",
        "writeprocessmemory",
    ],
    "process": [
        "process",
        "spawn",
        "terminate",
        "kill",
        "token",
        "handle",
        "open process",
    ],
    "persistence": [
        "persist",
        "startup",
        "autorun",
        "run key",
        "scheduled task",
        "service",
    ],
    "keylog_spy": [
        "keylog",
        "keystroke",
        "screenshot",
        "capture",
        "spy",
        "clipboard",
        "record",
    ],
    "anti_analysis": [
        "anti",
        "debug",
        "sandbox",
        "evasion",
        "detect vm",
        "analysis",
        "obfuscation",
    ],
    "discovery": [
        "discover",
        "enumerate",
        "recon",
        "sysinfo",
        "hostname",
        "username",
        "list process",
    ],
    "filesystem": [
        "file",
        "drop file",
        "write file",
        "read file",
        "delete file",
        "temp",
    ],
    "registry": ["registry", "regkey", "hive", "reg value"],
    "dynamic_api": [
        "getprocaddress",
        "resolve api",
        "loadlibrary",
        "dynamic",
        "hash api",
        "import by hash",
    ],
    "privilege": ["privilege", "elevate", "admin", "impersonat", "token"],
    "execution": [
        "execute",
        "run command",
        "shell",
        "cmd",
        "powershell",
        "createprocess",
        "lolbin",
    ],
    # --- extended capability categories ---
    "credential_access": [
        "credential",
        "password",
        "lsass",
        "mimikatz",
        "dump",
        "dpapi",
        "browser password",
        "cookies",
        "login data",
        "sam",
        "ntds",
        "steal password",
        "harvest",
    ],
    "defense_evasion": [
        "amsi",
        "etw",
        "unhook",
        "disable defender",
        "bypass",
        "evade",
        "defender",
        "firewall",
        "disable security",
    ],
    "exfiltration": [
        "exfil",
        "upload",
        "send data",
        "telegram",
        "discord",
        "leak",
        "steal data",
        "beacon out",
    ],
    "lateral_movement": [
        "lateral",
        "spread",
        "smb",
        "psexec",
        "wmi",
        "remote exec",
        "named pipe",
        "admin share",
        "propagate",
        "winrm",
        "rdp",
    ],
    "ransomware": [
        "ransom",
        "encrypt files",
        "shadow",
        "vssadmin",
        "extension",
        "ransom note",
        "lock files",
        "decryptor",
        "delete backup",
    ],
    "wiper_destruction": ["wipe", "destroy", "mbr", "overwrite disk", "brick", "wiper"],
    "rootkit_driver": [
        "driver",
        "rootkit",
        "kernel",
        "ioctl",
        "ssdt",
        "byovd",
        "load driver",
    ],
    "anti_forensics": [
        "clear log",
        "event log",
        "timestomp",
        "anti-forensic",
        "wevtutil",
        "cover tracks",
    ],
    "direct_syscall": [
        "syscall",
        "direct syscall",
        "hell's gate",
        "halo",
        "ssn",
        "sysenter",
        "indirect syscall",
    ],
    "api_hashing": [
        "api hash",
        "hashed import",
        "resolve by hash",
        "ror13",
        "obfuscated import",
        "djb2",
    ],
    "uac_bypass": ["uac", "bypass uac", "fodhelper", "eventvwr", "auto elevate"],
    "av_enum": [
        "antivirus",
        "edr",
        "security product",
        "detect av",
        "av process",
        "defender process",
    ],
    "cryptominer": [
        "miner",
        "mining",
        "stratum",
        "xmrig",
        "monero mining",
        "coin miner",
    ],
    "clipper": [
        "clipper",
        "clipboard hijack",
        "wallet swap",
        "crypto address",
        "replace clipboard",
    ],
    "mutex": ["mutex", "single instance", "already running", "infection marker"],
    "com_abuse": ["com object", "cocreateinstance", "clsid", "dcom", "com hijack"],
    "bits_jobs": ["bits", "bitsadmin", "background transfer"],
    "shellcode_exec": [
        "callback",
        "execute shellcode",
        "run shellcode",
        "trampoline",
        "callback execution",
    ],
    "process_hollowing": [
        "hollow",
        "process hollowing",
        "suspended process",
        "process doppel",
    ],
}

# language/compiler fingerprint categories (routed by the `language` meta-question)
LANG_CATS = [
    "lang_go",
    "lang_rust",
    "lang_swift",
    "lang_dotnet",
    "lang_nim",
    "lang_delphi",
    "lang_python",
    "lang_cpp",
    "lang_autoit",
    "lang_vb",
]
LANG_NAMES = {
    "lang_go": ["golang", "go binary", " go "],
    "lang_rust": ["rust"],
    "lang_swift": ["swift"],
    "lang_dotnet": [".net", "dotnet", "c#", "csharp"],
    "lang_nim": ["nim"],
    "lang_delphi": ["delphi", "pascal"],
    "lang_python": ["python", "pyinstaller", "py2exe"],
    "lang_cpp": ["c++", "cpp"],
    "lang_autoit": ["autoit"],
    "lang_vb": ["visual basic", "vb6"],
}
_STOP = set(
    "how does do did the a an is are of to from in on at for with what where which who that "
    "this it its and or binary code function sample malware find get show tell me explain "
    "analyze used use uses".split()
)
SYSTEM = (
    "You are a malware reverse engineer. Using ONLY the decompiled functions provided, answer the "
    "question directly and concisely in at most 4 sentences. Do NOT show chain-of-thought or "
    "deliberation — state the conclusion immediately. Name the specific function(s) and exact values "
    "(strings, keys, IPs, ports). A /* \"...\" */ comment or a 'reconstructed stack strings' header is "
    "the already-decoded value — trust it verbatim. A key or string is often SPLIT across several "
    "decoded /* \"...\" */ fragments or a 'decoded fragments' header; concatenate those fragments in "
    'the order shown to form the full value (e.g. "N1xP@lKe" + "y_2026!!" = "N1xP@lKey_2026!!"). '
    "NEVER invent or guess values. Only report an IP, port, host, key, or string if it literally "
    "appears in the provided code, its /* ... */ annotations, or a reconstructed-strings header. "
    "If the real value is produced by decryption/deobfuscation at runtime and is not present as a "
    "literal, say so explicitly and name the algorithm and key instead of making up a value. "
    "After your answer, output one final line, exactly 'STATUS: FOUND' if the provided functions "
    "actually contain the answer, or 'STATUS: INSUFFICIENT' if they do not contain enough to answer. "
    "If a value is referenced but defined in a function NOT included here, that is INSUFFICIENT."
)


def route(q):
    q = q.lower()
    # "what language / compiler / written in" -> all language fingerprints
    if any(
        w in q
        for w in (
            "what language",
            "which language",
            "what lang",
            "compiler",
            "compiled in",
            "compiled with",
            "written in",
            "what is it written",
        )
    ):
        return LANG_CATS
    cats = [
        c
        for n, c in sorted(
            ((sum(1 for w in ws if w in q), c) for c, ws in HINTS.items()), reverse=True
        )
        if n
    ]
    # a named language in the question also pulls in that fingerprint
    for lc, names in LANG_NAMES.items():
        if any(nm in q for nm in names) and lc not in cats:
            cats.append(lc)
    return cats


def free_terms(q):
    return [
        t
        for t in dict.fromkeys(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", q.lower()))
        if t not in _STOP
    ]


def pick_functions(scores, cats, k):
    funcs = scores.get("functions", {})
    chosen = []
    for cat in cats:
        for _, name, d in sorted(
            (
                (d["categories"].get(cat, 0), n, d)
                for n, d in funcs.items()
                if cat in d.get("categories", {})
            ),
            reverse=True,
        ):
            if name not in [c[0] for c in chosen]:
                chosen.append((name, cat, d))
            if len(chosen) >= k:
                return chosen
    if not chosen:
        chosen = [
            (n, d["top"], d)
            for _, n, d in sorted(
                ((d["total"], n, d) for n, d in funcs.items()), reverse=True
            )[:k]
        ]
    return chosen


_CALL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_$:@]{2,})\s*\(")


def _keep(tokens, hexes, names, self_name):
    """Filter candidate function tokens: author-gated when an author list exists,
    otherwise funcish (any real non-library function). Mach-O underscores handled."""
    have_authors = bool(hexes or names)
    out = []
    for tok in tokens:
        if tok == self_name or tok in out:
            continue
        ok = is_author(tok, hexes, names) if have_authors else funcish(tok)
        if ok:
            out.append(tok)
    return out


def callers_of(xrefs_raw, hexes, names, self_name):
    """Caller function names from an xrefs result (references-to)."""
    return _keep(parse_callers(xrefs_raw), hexes, names, self_name)


def callees_of(body, hexes, names, self_name):
    """Callee function names = call targets (identifier immediately followed by '(') in the body."""
    return _keep(_CALL_RE.findall(body), hexes, names, self_name)


async def xref_callees(session, h, fn):
    """Callee function names of `fn` via xrefs(direction=from) - no decompilation."""
    try:
        raw = await call_try(
            session,
            "xrefs",
            [
                {"binary": h, "target": fn, "direction": "from"},
                {"binary": h, "target": fn},
            ],
        )
        j = json.loads(raw)
    except BudgetExceeded:
        raise
    except Exception:
        return []
    out = []
    for c in j.get("callees") or j.get("calls") or []:
        if isinstance(c, dict):
            out.append(
                c.get("name")
                or c.get("target")
                or c.get("to_func")
                or c.get("to_addr")
                or c.get("addr")
            )
        elif isinstance(c, str):
            out.append(c)
    return [str(x) for x in out if x]


async def xref_callers(session, h, fn):
    """Caller function names of `fn` via xrefs(direction=to) - no decompilation."""
    try:
        raw = await call_try(
            session,
            "xrefs",
            [
                {"binary": h, "target": fn, "direction": "to"},
                {"binary": h, "target": fn},
            ],
        )
        return parse_callers(raw)
    except BudgetExceeded:
        raise
    except Exception:
        return []


_FUNCALL_RE = re.compile(r"\b(FUN_[0-9a-fA-F]{4,})\b")


async def decomp_callees(session, h, fn):
    """Callee FUN_ names recovered from `fn`'s DECOMPILATION. Works where xrefs can't -
    Control Flow Guard hides direct call targets from the static xref graph, but the
    decompiler still renders them (incl. targets passed through the guard dispatch thunk).
    Cached on disk, so the later scan reuses the decompilation for free."""
    j, _ = await cached_code_json(session, h, fn)
    out = []
    for c in j.get("callees") or []:
        nm = (c.get("name") or c.get("target") or "") if isinstance(c, dict) else str(c)
        if nm:
            out.append(str(nm))
    out += _FUNCALL_RE.findall(j.get("code", "") or "")
    seen, res = set(), []
    for x in out:  # dedupe, preserve order, drop self-recursion
        if x and x != fn and x not in seen:
            seen.add(x)
            res.append(x)
    return res


_ASM_FUN_RE = re.compile(r"\b(FUN_[0-9a-fA-F]{4,})\b")
_ASM_CALL_RE = re.compile(
    r"(?im)\b(?:call|jmp)\w*\b[^\n;/]*?\b(?:0x)?([0-9a-fA-F]{6,})h?\b"
)


async def disasm_callees(session, h, fn):
    """Callee FUN_ names from raw DISASSEMBLY. Last-resort navigation: works even on
    functions the decompiler refuses (overlapping-instruction / SEH startup stubs), since
    `call`/`jmp` targets are still present in the listing."""
    try:
        raw = await call_try(
            session,
            "code",
            [
                {"binary": h, "target": fn, "what": "asm"},
                {"binary": h, "function": fn, "what": "asm"},
                {"binary": h, "target": fn, "what": "disassemble"},
            ],
        )
    except BudgetExceeded:
        raise
    except Exception:
        return []
    out = list(_ASM_FUN_RE.findall(raw))  # Ghidra annotates targets as FUN_
    out += ["FUN_" + ad.lower() for ad in _ASM_CALL_RE.findall(raw)]  # call/jmp <addr>
    seen, res = set(), []
    for x in out:
        if x and x != fn and x not in seen:
            seen.add(x)
            res.append(x)
    return res


async def gather_callees(session, h, fn, via):
    """Callees of fn by the chosen source. 'auto' tries the cheap graph first, then the
    decompiler (sees through CFG), then disassembly (sees through decompile failures)."""
    res = []
    if via in ("xref", "auto"):
        res = await xref_callees(session, h, fn)
    if not res and via in ("decomp", "auto"):
        res = await decomp_callees(session, h, fn)
    if not res and via in ("disasm", "auto"):
        res = await disasm_callees(session, h, fn)
    return res


async def walk_callgraph(session, h, seed, max_n=250, max_depth=12, via="auto"):
    """Breadth-first walk of the call graph from `seed` (default the PE `entry`).
    via='xref' uses xrefs callees (cheap, no decompile); via='decomp' recovers callees from
    decompilation (needed when CFG/indirection defeats xrefs); via='auto' tries xrefs per
    node and falls back to decompilation when it returns nothing. Returns reachable function
    names in BFS order, capped at max_n. BFS means the startup chain -> main -> the author's
    helpers arrive before the deep CRT fan-out, so a modest cap catches the interesting code."""
    seen = {seed}
    order = [seed]
    frontier = collections.deque([(seed, 0)])
    bar = Bar(max_n, "walking call graph (%s)" % via)
    bar.update(1, seed)
    while frontier and len(order) < max_n:
        fn, d = frontier.popleft()
        if d >= max_depth:
            continue
        try:
            nxt = await gather_callees(session, h, fn, via)
        except BudgetExceeded:
            bar.done("stopped at request budget (%d funcs)" % len(order))
            return order
        for c in nxt:
            if c and c not in seen:
                seen.add(c)
                order.append(c)
                frontier.append((c, d + 1))
                bar.update(1, c[:24])
                if len(order) >= max_n:
                    break
    bar.done("%d functions reachable from %s" % (len(order), seed))
    return order


# --------------------------------------------------------------- objdump graph
# LLVM/GNU objdump line:  "140001015: 72 02   jb 0x140001019 <.text+0x19>"
_OBJ_LINE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*([a-zA-Z][\w.]*)\b(.*)$"
)
_OBJ_TGT = re.compile(r"0x([0-9a-fA-F]+)")


def _branch_target(ops):
    """Resolve a call/jmp target address from an operand string, across objdump flavors:
    LLVM 'jmp 0x140ccf9d0', GNU 'call 10f0 <memcmp@plt>' (bare hex, no 0x), and GNU
    RIP-relative 'call *0x..(%rip)  # 3fd8 <sym>' (target in the comment). Indirect calls
    through a register/memory with no resolved comment return None."""
    ops = ops.strip()
    m = re.search(r"#\s*0*([0-9a-fA-F]{2,})\b", ops)  # GNU resolved-target comment
    if m:
        return int(m.group(1), 16)
    if ops.startswith("*"):  # indirect, unresolved
        return None
    m = re.match(
        r"(?:0x)?([0-9a-fA-F]{3,})\b", ops
    )  # direct: LLVM 0x.. or GNU bare hex
    if m:
        return int(m.group(1), 16)
    return None


def _objdump_entry(binary, objbin="objdump"):
    """PE entry-point VMA via `objdump -f`. GNU prints 'start address 0x..', LLVM
    'start address: 0x..' - accept either (optional colon)."""
    try:
        out = subprocess.run(
            [objbin, "-f", binary], capture_output=True, text=True, timeout=120
        ).stdout
    except Exception:
        return None
    m = re.search(r"(?i)start\s*address[:\s]+0x([0-9a-fA-F]+)", out)
    return int(m.group(1), 16) if m else None


async def func_address(session, h, name):
    """Address of a function by name, read from the server's asm metadata
    ({"function":..,"address":"1403b0540",..}). Used to locate the `entry` seed."""
    try:
        raw = await call_try(
            session,
            "code",
            [
                {"binary": h, "target": name, "what": "asm"},
                {"binary": h, "function": name, "what": "asm"},
            ],
        )
        j = json.loads(raw)
        ad = j.get("address") or j.get("addr") or j.get("entry")
        return int(str(ad).replace("0x", ""), 16) if ad else None
    except Exception:
        return None


def build_objdump_graph(binary, starts, objbin="objdump"):
    """Parse `objdump -d` ONCE into {func_start -> set(callee_start)}. A call/jmp whose target
    lands in a different function (mapped via the sorted `starts` from Ghidra) is an edge;
    intra-function branches (loops, conditionals) are dropped. All local, no server calls."""
    sstarts = sorted(starts)

    def containing(addr):
        i = bisect.bisect_right(sstarts, addr) - 1
        return sstarts[i] if i >= 0 else None

    proc = subprocess.run(
        [objbin, "-d", binary], capture_output=True, text=True, timeout=1800
    )
    graph = collections.defaultdict(set)
    n = 0
    for line in proc.stdout.splitlines():
        m = _OBJ_LINE.match(line)
        if not m:
            continue
        mnem = m.group(3).lower()
        if not (mnem.startswith("call") or mnem.startswith("jmp")):
            continue
        tgt = _branch_target(m.group(4))
        if tgt is None:
            continue  # indirect (register/IAT) target - skip
        src, dst = containing(int(m.group(1), 16)), containing(tgt)
        if src is not None and dst is not None and src != dst:
            graph[src].add(dst)
            n += 1
    return graph, n


def bfs_graph(graph, seed, max_n):
    seen = {seed}
    order = [seed]
    q = collections.deque([seed])
    while q and len(order) < max_n:
        for d in sorted(graph.get(q.popleft(), ())):
            if d not in seen:
                seen.add(d)
                order.append(d)
                q.append(d)
                if len(order) >= max_n:
                    break
    return order


# --------------------------------------------------------- obfuscation detector
_OBF_LINE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(\S+)(.*)$")
_COND_JMP = {
    "jb",
    "jae",
    "jne",
    "je",
    "jbe",
    "ja",
    "jl",
    "jge",
    "jle",
    "jg",
    "js",
    "jns",
    "jo",
    "jno",
    "jp",
    "jnp",
    "jc",
    "jnc",
    "jz",
    "jnz",
    "jcxz",
    "jecxz",
    "jrcxz",
}
_SELF_CMP = re.compile(r"%(\w+),\s*%\1\b")  # cmp X, X  (always equal -> dead branch)


def obf_score(asm_text):
    """Score a disassembly listing for anti-disassembly obfuscation. Deterministic, cheap.
    Signals: decode desync (<unknown> lines), opaque predicates (clc/stc or cmp X,X right
    before a conditional jump), and jump targets that land mid-instruction (overlapping code).
    Returns a dict with a 'verdict' of clean/obfuscated/unknown so triage can skip trusting
    (and skip spending the model on) a function whose decompilation would be garbage."""
    addrs, mnems, ops = [], [], []
    n_unknown = 0
    for line in asm_text.splitlines():
        m = _OBF_LINE.match(line)
        if not m:
            continue
        mn = m.group(3).lower()
        addrs.append(int(m.group(1), 16))
        mnems.append(mn)
        ops.append(m.group(4))
        if mn.startswith("<unknown") or mn == "(bad)":
            n_unknown += 1
    n = len(addrs)
    if n == 0:
        return {
            "instrs": 0,
            "verdict": "unknown",
            "score": 0,
            "density": 0.0,
            "signals": {},
        }
    startset, lo, hi = set(addrs), min(addrs), max(addrs)
    opaque = 0
    for i, mn in enumerate(mnems):
        trigger = mn in ("clc", "stc") or (
            mn.startswith("cmp") and _SELF_CMP.search(ops[i])
        )
        if trigger and any(i + k < n and mnems[i + k] in _COND_JMP for k in (1, 2)):
            opaque += 1
    overlap = 0
    for mn, op in zip(mnems, ops):
        if mn.startswith("j") or mn.startswith("call"):
            t = _branch_target(op)
            if (
                t is not None and lo <= t <= hi and t not in startset
            ):  # target lands mid-instruction
                overlap += 1
    unk_ratio = n_unknown / n
    score = opaque * 2 + overlap * 2 + n_unknown
    density = score / n
    # strong signals carry the verdict; the desync-ratio rule needs an absolute floor so a single
    # boundary-misdecoded byte in a short region isn't called obfuscated.
    strong = (
        opaque >= 2
        or overlap >= 2
        or (n_unknown >= 3 and unk_ratio > 0.08)
        or density > 0.25
    )
    if strong:
        verdict = "obfuscated"
    elif opaque >= 1 or overlap >= 1 or n_unknown >= 2 or density > 0.12:
        verdict = "suspect"
    else:
        verdict = "clean"
    return {
        "instrs": n,
        "verdict": verdict,
        "score": score,
        "density": round(density, 3),
        "signals": {
            "unknown": n_unknown,
            "unknown_ratio": round(unk_ratio, 3),
            "opaque_predicates": opaque,
            "overlap_targets": overlap,
        },
    }


def _func_end(start, binf, handle_starts):
    """Best guess at a function's end = next known function start, for a bounded objdump."""
    i = bisect.bisect_right(handle_starts, start) if handle_starts else 0
    return (
        handle_starts[i] if handle_starts and i < len(handle_starts) else start + 1024
    )


def objdump_region(binf, start, end, objbin="objdump"):
    return subprocess.run(
        [
            objbin,
            "-d",
            "--start-address=0x%x" % start,
            "--stop-address=0x%x" % end,
            binf,
        ],
        capture_output=True,
        text=True,
        timeout=180,
    ).stdout


def objdump_classify(binf, starts, objbin="objdump"):
    """ONE `objdump -d` pass: bucket every instruction into its containing function (via the
    sorted FUN_ starts) and run obf_score on each. Returns {func_start: result} and a verdict
    tally. Lets triage keep only clean functions - obfuscated code never reaches the model."""
    sstarts = sorted(starts)
    proc = subprocess.run(
        [objbin, "-d", binf], capture_output=True, text=True, timeout=1800
    )
    buckets = collections.defaultdict(list)
    for line in proc.stdout.splitlines():
        m = _OBF_LINE.match(line)
        if not m:
            continue
        i = bisect.bisect_right(sstarts, int(m.group(1), 16)) - 1
        if i >= 0:
            buckets[sstarts[i]].append(line)
    results = {fs: obf_score("\n".join(lines)) for fs, lines in buckets.items()}
    tally = collections.Counter(r["verdict"] for r in results.values())
    tally["no_code"] = len(sstarts) - len(buckets)
    return results, tally


async def build_decomp(session, h, fn):
    j, _ = await code_json(session, h, fn)
    parts = [j.get("code", "")]
    vals = [
        (s.get("value") or s.get("string") or "") if isinstance(s, dict) else str(s)
        for s in (j.get("strings") or [])
    ]
    vals = [v for v in vals if v]
    if vals:
        parts.append("// strings: " + "  |  ".join(vals))
    cals = [
        (c.get("name") or c.get("target") or "") if isinstance(c, dict) else str(c)
        for c in (j.get("callees") or [])
    ]
    cals = [v for v in cals if v]
    if cals:
        parts.append("// calls: " + ", ".join(cals))
    return "\n".join(p for p in parts if p)


def list_models(base):
    import urllib.request

    try:
        d = (
            json.load(
                urllib.request.urlopen(base.rstrip("/") + "/v1/models", timeout=15)
            ).get("data")
            or []
        )
        return [m.get("id") for m in d if m.get("id")]
    except Exception:
        return []


def _answer_text(backend, j):
    if backend == "ollama":
        return j.get("response")
    ch = (j.get("choices") or [{}])[0]
    msg = ch.get("message") or {}
    for v in (
        msg.get("content"),
        ch.get("text"),
        msg.get("reasoning_content"),
        msg.get("reasoning"),
    ):
        if isinstance(v, str) and v.strip():
            return v
    return None


def _model_err(e, st):
    m = str(e).lower()
    if isinstance(e, (ConnectionError, OSError)) or "refused" in m or "connection" in m or "urlopen error" in m:
        return ("model server not reachable at %s — start it (e.g. `mlx_lm.server ...`) "
                "or `model off` to just see the bundle." % st["model_url"])
    return "model call failed: %s" % e


def ask_model(st, question, bundle):
    import urllib.request

    user = bundle + "\n\nQUESTION: " + question + ("" if st["think"] else "\n/no_think")
    base = st["model_url"]
    if st["backend"] == "ollama":
        url = base.rstrip("/") + "/api/generate"
        payload = {
            "model": st["model_name"] if st["model_name"] != "__auto__" else "llama3.1",
            "prompt": SYSTEM + "\n\n" + user,
            "stream": False,
            "options": {"num_predict": st["max_tokens"]},
        }
        if not st["think"]:
            payload["think"] = False
    else:
        model = st["model_name"]
        if model == "__auto__":
            ids = list_models(base)
            if len(ids) == 1:
                model = ids[0]
                log("[model] %s" % model)
            elif len(ids) > 1:
                return (
                    "ambiguous: the server reports %d models (%s).\n"
                    "Pick one so I don't load the wrong (big) one:  set model_name <id>"
                    % (len(ids), ", ".join(ids))
                )
            else:
                model = "default"
        url = base.rstrip("/") + "/v1/chat/completions"
        payload = {
            "model": model,
            "stream": False,
            "temperature": 0.2,
            "max_tokens": st["max_tokens"],
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user},
            ],
        }
        if not st["think"]:
            payload["chat_template_kwargs"] = {"enable_thinking": False}

    def post(p):
        req = urllib.request.Request(
            url,
            data=json.dumps(p).encode(),
            headers={"Content-Type": "application/json"},
        )
        return (
            urllib.request.urlopen(req, timeout=st["timeout"])
            .read()
            .decode("utf-8", "replace")
        )

    try:
        raw = post(payload)
    except Exception as e:
        if "chat_template_kwargs" in payload:
            payload.pop("chat_template_kwargs")
            try:
                raw = post(payload)
            except Exception as e2:
                return _model_err(e2, st)
        else:
            return _model_err(e, st)
    try:
        j = json.loads(raw)
    except Exception:
        return "non-JSON response:\n" + raw[:2000]
    ch = (j.get("choices") or [{}])[0]
    ans = _answer_text(st["backend"], j)
    if ans:
        if ch.get("finish_reason") == "length":
            ans += "\n\n[cut off at max_tokens=%d - raise it: `set max_tokens %d`]" % (
                st["max_tokens"],
                st["max_tokens"] * 2,
            )
        return ans
    return "model returned no recognizable text:\n" + json.dumps(j, indent=2)[:2000]


async def do_analyze(session, st, path, profile, force=False):
    """Analyze the binary at a Ghidra profile, mirroring the working tool:
    load(analyze=True, profile=…) then WAIT for the background analysis to be ready.
    Reuses an existing ready analysis at that profile unless `force`."""
    path = os.path.expanduser(path)
    base = os.path.basename(path)

    if not force:
        h = await best_handle(session, path, profile)
        if h and ("-" + profile) in h:
            ap = find_authors(path)
            st.update(path=path, handle=h, authors=load_authors(ap), authors_path=ap)
            log("reused existing %s analysis: %s" % (profile, co(h, YE)))
            log("now run:  %s" % co("rescan", YE))
            return

    with Spinner(
        "analyzing %s (profile=%s) - large binaries run in the background"
        % (base, profile)
    ) as sp:
        try:
            raw = await call_try(
                session,
                "load",
                [
                    {"path": path, "analyze": True, "profile": profile, "fresh": force},
                    {"path": path, "analyze": True, "profile": profile},
                    {
                        "binary": path,
                        "analyze": True,
                        "profile": profile,
                        "fresh": force,
                    },
                ],
            )
        except Exception as e:
            log("analyze failed (%s)" % e)
            return
        name, eta, j = None, None, {}
        try:
            j = json.loads(raw)
            name = j.get("name") or j.get("handle")
            eta = j.get("eta_sec") or j.get("eta") or j.get("eta_seconds")
        except Exception:
            pass
        # load() returns the handle IMMEDIATELY for a background job - a name is not
        # proof of completion. Only skip polling if load itself reports a done status
        # with no pending eta; otherwise wait for the job to actually finish.
        confirmed = bool(name) and _status_of(j) in _DONE_STATUS and not eta
        if not confirmed:
            if hasattr(sp, "set"):
                sp.set(
                    "analyzing (background job%s) - polling until ready"
                    % ((", ~%ss" % int(eta)) if eta else "")
                )
            name = await wait_ready(session, path, profile, name, eta)
    if not name:
        name = await best_handle(session, path, profile)
    if not name:
        log(
            co("analysis is still running in the background", YE)
            + " - it didn't finish in time. Re-run the same `analyze` in a bit; "
            "it reuses the job once it's done. (large binary? raise PYGHIDRA_LITE_TOOL_TIMEOUT)"
        )
        return
    ap = find_authors(path)
    st.update(
        path=path,
        handle=name,
        authors=load_authors(ap),
        authors_path=ap,
        last_path=path,
    )
    save_config(st)
    log("%s analysis ready: %s" % (profile, co(name, YE)))
    log("now run:  %s" % co("rescan", YE))


async def open_binary(session, st, path, force):
    """Load cached scores if present (fast); scan fresh only when forced or uncached."""
    path = os.path.expanduser(path)
    scores_p, _ = cache_paths(path)
    ap = find_authors(path)
    with Spinner("resolving binary"):
        h = await resolve_handle(session, path)
    if (not force) and os.path.exists(scores_p):
        st.update(
            path=path,
            handle=h,
            authors=load_authors(ap),
            authors_path=ap,
            scores=json.load(open(scores_p)),
            last_path=path,
        )
        save_config(st)
        log(
            "loaded cached scan: %d functions  (%s to refresh)"
            % (len(st["scores"].get("functions", {})), co("rescan", YE))
        )
        return
    if not ap:
        log(
            'no author list - scanning UNFILTERED. build one:  extract %s "<a string in the binary>"'
            % path
        )
    st.update(
        path=path, handle=h, authors=load_authors(ap), authors_path=ap, last_path=path
    )
    st["scores"] = await do_scan(
        session,
        h,
        ap,
        scores_p,
        st.get("scan_max", SCAN_LOCAL_MAX),
        st.get("req_budget", 3000),
    )
    save_config(st)


_NEG = [
    "not found",
    "cannot be determined",
    "cannot determine",
    "could not determine",
    "unable to determine",
    "not present",
    "not in the provided",
    "does not contain",
    "doesn't contain",
    "do not contain",
    "insufficient",
    "not enough information",
    "isn't in the",
    "is not shown",
    "not available in the",
    "can't determine",
    "not contained",
    "cannot be found",
    "could not be found",
    "not included here",
]


def answer_sufficient(ans):
    a = ans.lower()
    if "status: insufficient" in a:
        return False
    if "status: found" in a:
        return True
    return not any(p in a for p in _NEG)


def strip_status(ans):
    ans = re.sub(r"(?im)^\s*status:\s*(found|insufficient)\s*$", "", ans)
    ans = re.sub(
        r"(?im)^\s*next:\s*\S.*$", "", ans
    )  # drop the guided-mode NEXT: hop line
    return ans.strip()


def parse_next(ans):
    """The function the model asks to see next (guided dig). Returns the name or None."""
    m = re.search(r"(?im)^\s*next\s*:\s*([A-Za-z_][\w.]*)", ans)
    return m.group(1) if m else None


# credential-ish quoted value: a key/serial/password rather than prose or an algorithm name.
_CRED_SYM = re.compile(r"[@!#$%&*_+=?]")


def _claimed_values(ans):
    vals = []
    for a, b in re.findall(r'"([^"]{3,})"|\'([^\']{3,})\'', ans):
        q = a or b
        looks_cred = bool(_CRED_SYM.search(q)) or (
            len(q) >= 8
            and " " not in q
            and re.search(r"[A-Za-z]", q)
            and re.search(r"\d", q)
        )
        if looks_cred:
            vals.append(q)
    return vals


def _hex_forms(h):
    """The ways a constant might be rendered in a decompilation, so we don't false-flag a real
    value shown in another form: hex (with/without 0x), decimal, and 32/64-bit two's-complement
    negatives (Ghidra shows 0x9e3779b9 as -0x61c88647, etc.)."""
    try:
        v = int(h, 16)
    except ValueError:
        return set()
    forms = {"%x" % v, "0x%x" % v, str(v)}
    for bits in (32, 64):
        if 0 <= v < (1 << bits):
            neg = v - (1 << bits)
            forms |= {"-0x%x" % (-neg), "0x%x" % (-neg), str(neg)}
    return forms


def _claimed_hex(ans):
    # 8+ hex digits => 32-bit magic value / key the model should be quoting verbatim from code
    return re.findall(r"0x([0-9a-fA-F]{8,})\b", ans)


def verify_answer(ans, bundle_text):
    """Return any concrete value the model QUOTED that does NOT appear in the decompiled bytes we
    sent it - credential-like strings AND long hex constants (keys/magic values), checked across
    rendered forms. The model may reason, but it may not introduce a value absent from the tool
    output - that's how a confident hallucination (or a value leaked from another binary) sneaks
    in. Empty list = every quoted value is grounded."""
    low = bundle_text.lower()
    bad = [v for v in _claimed_values(ans) if v.lower() not in low]
    for h in _claimed_hex(ans):
        if not any(f in low for f in _hex_forms(h)):
            bad.append("0x" + h.lower())
    return bad


_DECOMP_FAIL = (
    "no pcode could be generated",
    "overlaps instruction",
    "unable to decompile",
    "could not be decompiled",
    "no instructions",
    "decompilation failure",
    "exception while decompiling",
    "instruction at(ram",
)


def decompile_failed(code):
    """True when a `code` result is a Ghidra decompile error / empty body rather than real code.
    Feeding the error text to the model is what let it hallucinate on an obfuscated function."""
    if not code or len(code.strip()) < 8:
        return True
    c = code.lower()
    return any(m in c for m in _DECOMP_FAIL)


_COMMENT = re.compile(r"/\*([^*]*(?:\*(?!/)[^*]*)*)\*/")


def decoded_strings(code):
    """Pull the quoted decoded values out of the /* "..." */ annotations so they can be
    re-emitted as plain text (small models underweight comment syntax)."""
    out = []
    for m in _COMMENT.finditer(code):
        for q in re.findall(r'"([^"]*)"', m.group(1)):
            if q and q not in out:
                out.append(q)
    return out


def ranked_for(scores, cats):
    """Functions ordered best-first by TOTAL score across the routed categories (magnitude, not
    category order) - so a strong crypto validator outranks a weak validation-keyword match even
    when 'validation' routed first. Functions with no routed-category score fall back to overall total."""
    funcs = scores.get("functions", {})
    catset = set(cats)

    def routed(d):
        cc = d.get("categories", {})
        return sum(v for c, v in cc.items() if c in catset)

    rows = [(routed(d), d.get("total", 0), n) for n, d in funcs.items()]
    order = [
        n for s, tot, n in sorted(rows, reverse=True) if s > 0
    ]  # routed-cat hits, by score
    seen = set(order)
    for _, tot, n in sorted(
        ((r, t, nm) for r, t, nm in rows), key=lambda x: x[1], reverse=True
    ):
        if n not in seen:  # backup: remaining by total
            seen.add(n)
            order.append(n)
    return order


async def do_ask(session, st, question):
    scores = st["scores"]
    hexes, names = st["authors"]
    h = st["handle"]
    cats = route(question)
    candidates = ranked_for(scores, cats)

    if not candidates:  # grep fallback: search the question's own words
        with Spinner("searching question terms"):
            counts = {}
            for term in free_terms(question):
                try:
                    for fn in [
                        f for f, _ in parse_search(await search(session, h, term))
                    ]:
                        if is_author(fn, hexes, names) or not (hexes or names):
                            counts[fn] = counts.get(fn, 0) + 1
                except Exception:
                    pass
            candidates = sorted(counts, key=counts.get, reverse=True)
    if not candidates:
        log("nothing matched - try rephrasing, or `set k 3`")
        return

    cache = {}

    async def gc(fn):
        if fn not in cache:
            cache[fn] = await build_decomp(session, h, fn)
        return cache[fn]

    included, inc_names, expanded = [], set(), set()  # included: list of (name, why)
    cand_idx = 0

    def seed_next():
        nonlocal cand_idx
        while cand_idx < len(candidates):
            fn = candidates[cand_idx]
            cand_idx += 1
            if fn not in inc_names:
                included.append((fn, "finalist"))
                inc_names.add(fn)
                return fn
        return None

    async def expand_wave(frontier, cap):
        """One deterministic hop out from `frontier`: append new author/funcish callers
        (xrefs) and callees (body) to `included` in stable order. Returns the next frontier."""
        newf = []
        for fn in frontier:
            if fn in expanded:
                continue
            expanded.add(fn)
            body = await gc(fn)
            try:
                raw = await xrefs(session, h, fn)
            except Exception:
                raw = ""
            for nb in callers_of(raw, hexes, names, fn):
                if nb not in inc_names and len(included) < cap:
                    included.append((nb, "caller of %s" % fn))
                    inc_names.add(nb)
                    newf.append(nb)
            for nb in callees_of(body, hexes, names, fn):
                if nb not in inc_names and len(included) < cap:
                    included.append((nb, "callee of %s" % fn))
                    inc_names.add(nb)
                    newf.append(nb)
        return newf

    for _ in range(max(1, st["k"])):
        seed_next()
    frontier = [n for n, _ in included]
    log(co("finalists: ", DIM) + ", ".join(co(n, YE) for n in frontier))

    rounds = max(1, st["max_rounds"]) if st["model"] else 1
    last = None
    used_round = 0
    unverified = []  # credential/serial values the model quoted that aren't in the bundle
    obf_funcs = (
        set()
    )  # functions pulled in that won't decompile (obfuscated) - stubbed, not fed
    guided = (
        st.get("dig_mode") == "guided" and st["model"]
    )  # v2: model picks the next hop
    guided_next = None  # function the model asked for last round (guided mode)
    known_funcs = set(scores.get("functions", {}).keys())
    text = ""

    for rnd in range(1, rounds + 1):
        used_round = rnd
        # Round 1 gathers TWO hops deterministically (free) so the common case is one model call.
        # v1 (static): later rounds expand one structural hop. v2 (guided): later rounds pull the
        # single function the model asked for, instead of fanning out. `included` stays append-only.
        waves = 2 if rnd == 1 else 1
        cap = st["max_funcs"] * (rnd + 1)
        if guided and rnd > 1 and guided_next:
            with Spinner("round %d: pulling model-requested %s" % (rnd, guided_next)):
                if guided_next not in inc_names:
                    included.append((guided_next, "model-requested next"))
                    inc_names.add(guided_next)
                frontier = [guided_next]
        else:
            with Spinner("round %d: following xrefs %d hop(s)" % (rnd, waves)):
                for _ in range(waves):
                    if not frontier:
                        break
                    frontier = await expand_wave(frontier, cap)
                if not frontier:  # branch exhausted -> pull the next-ranked function
                    s = seed_next()
                    if s:
                        frontier = [s]

        # show which functions the xref walk gathered, and how each got here
        for n, why in included:
            log(co("      %-20s %s" % (n, why), DIM))

        # decompile + compact everything included so far
        with Spinner("round %d: decompiling %d functions" % (rnd, len(included))):
            bundle, missing = [], []
            orig_total = trim_total = 0  # chars before / after the per-function passes
            csig = (
                _carve.load_signals(SIGFILE)
                if (_carve and st.get("carve", True))
                else None
            )
            for name, why in included:
                code = await gc(name)
                if (
                    (not code)
                    or "Function not found" in code
                    or code.lstrip()[:5] == "Error"
                ):
                    missing.append(name)
                    continue
                if decompile_failed(
                    code
                ):  # obfuscated/undecompilable -> stub, never the error text
                    obf_funcs.add(name)
                    bundle.append(
                        (
                            name,
                            why,
                            "// %s: UNAVAILABLE - will not decompile (obfuscated / overlapping instructions). "
                            "Its logic cannot be read statically; do not guess its contents."
                            % name,
                        )
                    )
                    continue
                if compact_ghidra and not st["raw"]:
                    try:
                        code = compact_ghidra(code)
                    except Exception:
                        pass
                orig_total += len(code)  # baseline: Ghidra output (post-compact)
                # carve: narrow THIS function to its highest-signal region (answer-agnostic). On a
                # multi-function bundle each function is narrowed independently, so the whole bundle
                # shrinks to the parts that matter. Small functions pass through whole.
                if csig is not None:
                    try:
                        r = _carve.carve(
                            code,
                            csig,
                            window=st.get("carve_window", 40),
                            ctx=st.get("carve_ctx", 12),
                            regions=st.get("carve_regions", 2),
                            intents=cats,
                        )
                        if not r.get("full"):
                            log(
                                co(
                                    "      %-20s carved %d->%d lines in %d region(s) (%d%% of fn) why: %s"
                                    % (
                                        name,
                                        r.get("total", 0),
                                        r.get("kept", len(r["lines"])),
                                        r.get("regions", 1),
                                        100
                                        * r.get("kept", len(r["lines"]))
                                        // max(r.get("total", 1), 1),
                                        ", ".join(k for k, _ in r["why"][:3]),
                                    ),
                                    DIM,
                                )
                            )
                            code = "\n".join(r["lines"])
                    except Exception:
                        pass
                if st.get("collapse", True):
                    bl, bc = code.count("\n") + 1, len(code)
                    code = collapse_repeats(code)
                    al, ac = code.count("\n") + 1, len(code)
                    if ac < bc:
                        log(
                            co(
                                "      %-20s collapsed %d->%d lines, %d->%d chars (~%d->%d tok, -%d%%)"
                                % (
                                    name,
                                    bl,
                                    al,
                                    bc,
                                    ac,
                                    bc // 4,
                                    ac // 4,
                                    (100 * (bc - ac) // bc) if bc else 0,
                                ),
                                DIM,
                            )
                        )
                if st.get("drop_simd", False) and _drop_simd:  # lossy, opt-in
                    try:
                        code = _drop_simd(code)
                    except Exception:
                        pass
                trim_total += len(code)
                bundle.append((name, why, code))
        # show which functions were actually decompiled (vs stubbed/obfuscated)
        for name, _why, _code in bundle:
            log(
                co(
                    "      %-20s %s"
                    % (
                        name,
                        "stub (obfuscated)" if name in obf_funcs else "decompiled",
                    ),
                    DIM,
                )
            )
        if missing:
            log(co("      %-20s %s" % (", ".join(missing), "not found / skipped"), DIM))
        if not bundle:
            log(
                "could not decompile any function (%s) - re-scan this binary"
                % ", ".join(missing)
            )
            return

        plain = [
            "QUESTION: %s\nrouted to: %s\n"
            % (question, ", ".join(cats) or "(overall top)")
        ]
        pretty = [
            rule("context sent to model (round %d)" % rnd),
            co("Q: ", DIM) + co(question, BOLD),
            co("routed to: ", DIM)
            + (", ".join(catc(c) for c in cats) or "(overall top)"),
        ]
        for name, why, code in bundle:
            d = scores.get("functions", {}).get(name)
            cat = (d or {}).get("top", "?") if why == "finalist" else why
            plain.append("\n### %s   (%s)" % (name, why))
            pretty.append("\n%s %s" % (co(name, YE), co("(%s)" % why, DIM)))
            # surface decoded strings as PLAIN TEXT too — weak models often skip /* */ comments
            ds = decoded_strings(code)
            if ds:
                line = "DECODED STRINGS/VALUES here: " + ", ".join(
                    '"%s"' % s for s in ds
                )
                plain.append(line)
                pretty.append(co(line, GR))
            plain.append(code.strip())
            pretty.append(code.strip())
        text = "\n".join(plain)
        if guided:
            text += (
                "\n\nIf your STATUS is INSUFFICIENT, append a final line 'NEXT: <function>' naming "
                "the single function shown above whose body you most need to read next to answer. "
                "Use an exact function name from the code above; do not invent one."
            )

        if not st["model"]:
            print("\n" + "\n".join(pretty) + "\n" + rule("", CY))
            return

        # minify the WHOLE assembled bundle at once so aliases are consistent across every function
        # (F_1 == the same function everywhere, cross-references line up). Lossless + reversible.
        send_text, rev_map = text, None
        if st.get("minify", True) and _minify:
            try:
                send_text, rev_map = _minify.minify(text)
            except Exception:
                send_text, rev_map = text, None
        # grey summary: Ghidra original -> after carve/trim -> after minify (what the model prefills)
        o, t, f = orig_total, trim_total, len(send_text)
        log(
            co(
                "      bundle: %d funcs | orig %d ch (~%d tok) -> carve/trim %d (~%d tok, -%d%%) -> "
                "minify %d (~%d tok, -%d%% total)"
                % (
                    len(bundle),
                    o,
                    o // 4,
                    t,
                    t // 4,
                    (100 * (o - t) // o) if o else 0,
                    f,
                    f // 4,
                    (100 * (o - f) // o) if o else 0,
                ),
                DIM,
            )
        )

        with Spinner("round %d: asking the model" % rnd):
            last = ask_model(st, question, send_text)
        if rev_map:  # aliases -> real Ghidra names for display + verify
            try:
                last = _minify.unminify(last, rev_map)
            except Exception:
                pass
        unverified = verify_answer(
            last, text
        )  # grounding check against the real (un-minified) bundle
        if unverified:
            log(
                co(
                    "  ⚠ model cited value(s) not in the analyzed code: %s — digging to verify"
                    % ", ".join('"%s"' % u for u in unverified),
                    "1;33",
                )
            )
        if answer_sufficient(last) and not unverified:
            break
        if rnd == rounds:
            break
        # v2: let the model choose the next function to pull — but only if it's a REAL function
        # (scored or referenced in the bundle), never a hallucinated name.
        guided_next = None
        if guided:
            cand = parse_next(last)
            if cand and cand not in inc_names and (cand in known_funcs or cand in text):
                guided_next = cand
                log(co("  model requests next: %s" % co(cand, YE), DIM))
            elif cand and cand not in known_funcs and cand not in text:
                log(
                    co(
                        "  model asked for '%s' — not a real referenced function, ignoring (static hop)"
                        % cand,
                        "1;33",
                    )
                )
            else:
                log(
                    co(
                        "  guided: model gave no NEXT hop — falling back to a static xref hop",
                        DIM,
                    )
                )
        if not guided_next and not frontier and cand_idx >= len(candidates):
            log(co("  no more functions to pull in — answering with what we have", DIM))
            break
        log(
            co(
                "  answer looks incomplete — digging deeper (round %d/%d)…"
                % (rnd + 1, rounds),
                DIM,
            )
        )

    # ---- final answer ----
    print()
    print(rule("answer", GR))
    shown = strip_status(last)
    if shown[:1] in "{[":
        try:
            print(pretty_json(json.loads(shown)))
        except Exception:
            print(shown)
    else:
        print(shown)
    if unverified:
        print(
            co(
                "⚠ UNVERIFIED: these value(s) are NOT present in the decompiled code and are likely "
                "model inventions — do not trust:",
                "1;31",
            )
        )
        for u in unverified:
            print(co('    "%s"' % u, "1;31"))
    if obf_funcs:
        print(
            co(
                "⚠ the analysis path includes obfuscated/undecompilable function(s): %s"
                % ", ".join(sorted(obf_funcs)),
                "1;33",
            )
        )
        print(
            co(
                "  their logic can't be read statically — the real check likely lives there; "
                "dynamic analysis (debugger/emulation) needed to go further.",
                DIM,
            )
        )
    print(rule("", GR))
    log(
        co(
            "(%d functions, %d model call%s)"
            % (len(inc_names), used_round, "" if used_round == 1 else "s"),
            DIM,
        )
    )


# ============================================================================= REPL
CONFIG = os.path.join(CACHE, "config.json")
_CFG_KEYS = (
    "model_name",
    "backend",
    "model_url",
    "think",
    "max_tokens",
    "k",
    "max_funcs",
    "timeout",
    "raw",
    "model",
    "profile",
    "max_rounds",
    "last_path",
    "scan_max",
    "req_budget",
    "objdump",
    "dig_mode",
    "collapse",
    "carve",
    "minify",
    "drop_simd",
    "carve_regions",
    "carve_window",
    "carve_ctx",
)


def load_config(st):
    if os.path.exists(CONFIG):
        try:
            for k, v in json.load(open(CONFIG)).items():
                if k in _CFG_KEYS:
                    st[k] = v
        except Exception:
            pass


def save_config(st):
    try:
        json.dump({k: st[k] for k in _CFG_KEYS}, open(CONFIG, "w"), indent=2)
    except Exception:
        pass


def cache_paths(path):
    base = os.path.basename(path)
    return (
        os.path.join(CACHE, "scores_%s.json" % base),
        os.path.join(CACHE, "module_%s.txt" % base),
    )


def find_authors(path):
    _, cached = cache_paths(path)
    local = os.path.join(
        os.path.dirname(os.path.abspath(path)), "module_%s.txt" % os.path.basename(path)
    )
    for p in (cached, local):
        if os.path.exists(p):
            return p
    return None


async def repl():
    os.makedirs(CACHE, exist_ok=True)
    st = {
        "path": None,
        "handle": None,
        "authors": (set(), set()),
        "authors_path": None,
        "scores": None,
        "model": False,
        "model_name": "__auto__",
        "backend": "mlx",
        "model_url": "http://127.0.0.1:8080",
        "think": False,
        "max_tokens": 1024,
        "timeout": 1200,
        "raw": False,
        "k": 1,
        "max_funcs": 4,
        "profile": "default",
        "max_rounds": 3,
        "last_path": None,
        "scan_max": SCAN_LOCAL_MAX,
        "req_budget": 3000,
        "objdump": "objdump",
        "dig_mode": "static",  # dig_mode: static (v1) | guided (v2)
        "collapse": True,  # collapse consecutive near-identical blocks (dedup for small models)
        "carve": True,
        "minify": True,
        "drop_simd": False,  # token-reduction passes before send
        "carve_window": 40,
        "carve_ctx": 12,
        "carve_regions": 2,
    }
    load_config(st)
    banner()

    # colored prompt: wrap the ANSI codes in \001..\002 so readline doesn't count
    # them as visible width (otherwise history editing corrupts the line).
    # PROMPT = (
    #    "\001\033[1;38;2;255;120;0m\002MISER> \001\033[0m\002" if _OUT else "MISER> "
    # )
    PROMPT = "\001\033[1;38;5;214m\002MISER> \001\033[0m\002" if _OUT else "MISER> "
    # arrow-key history (persisted)
    histfile = os.path.join(CACHE, "history")
    try:
        try:
            import gnureadline as readline
        except ImportError:
            import readline
        try:
            readline.read_history_file(histfile)
        except Exception:
            pass
        readline.set_history_length(1000)
    except Exception:
        readline = None
    print(_c("pyghidra-lite RE triage", "1;36") + "  (connecting to %s)" % URL)
    try:
        cm = sse_client(URL)
        read_write = await cm.__aenter__()
    except Exception as e:
        print(
            "could not connect to pyghidra-lite at %s (%s)\n"
            "start it first, e.g.:  pyghidra-lite serve --transport sse --port 8001 ...\n"
            "or set PYGHIDRA_URL to the right address." % (URL, e)
        )
        return
    r, w = read_write
    try:
        async with ClientSession(r, w) as session:
            await session.initialize()
            print("connected. type `help`.")
            # resume the last binary if it was scanned before
            lp = st.get("last_path")
            if lp:
                sp, _ = cache_paths(lp)
                if os.path.exists(sp):
                    try:
                        ap = find_authors(lp)
                        with Spinner("resuming %s" % os.path.basename(lp)):
                            h = await resolve_handle(session, lp)
                        st.update(
                            path=lp,
                            handle=h,
                            authors=load_authors(ap),
                            authors_path=ap,
                            scores=json.load(open(sp)),
                        )
                        print(
                            "resumed %s (%d functions) — just `ask`"
                            % (
                                co(os.path.basename(lp), YE),
                                len(st["scores"].get("functions", {})),
                            )
                        )
                    except Exception:
                        pass
            print()
            while True:
                try:
                    line = (await asyncio.to_thread(input, PROMPT)).strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    break
                if not line:
                    continue
                cmd, _, rest = line.partition(" ")
                cmd, rest = cmd.lower(), rest.strip()
                try:
                    if cmd in ("quit", "exit", "q"):
                        break
                    elif cmd in ("help", "?"):
                        render_help()
                    elif cmd == "status":
                        print("%s %s" % (c_key("binary:"), c_path(str(st["path"]))))
                        print(
                            "%s %s"
                            % (c_key("authors:"), c_path(str(st["authors_path"])))
                        )
                        print(
                            "%s %s"
                            % (
                                c_key("scores:"),
                                c_val("loaded") if st["scores"] else co("none", DIM),
                            )
                        )
                        print(
                            "%s %s (%s @ %s)"
                            % (
                                c_key("model:"),
                                c_val("on") if st["model"] else co("off", DIM),
                                c_fn(st["model_name"]),
                                c_path(st["model_url"]),
                            )
                        )
                        print(
                            "%s=%s %s=%s %s=%s %s=%s %s=%s"
                            % (
                                c_key("k"),
                                co(st["k"], YE),
                                c_key("max_funcs"),
                                co(st["max_funcs"], YE),
                                c_key("max_tokens"),
                                co(st["max_tokens"], YE),
                                c_key("raw"),
                                co(st["raw"], YE),
                                c_key("think"),
                                co(st["think"], YE),
                            )
                        )
                        print(
                            "%s=%s %s=%s  %s %s %s"
                            % (
                                c_key("scan_max"),
                                co(st.get("scan_max", SCAN_LOCAL_MAX), YE),
                                c_key("req_budget"),
                                co(st.get("req_budget", 3000), YE),
                                c_key("server calls this session="),
                                c_hex(str(REQ["n"])),
                                c_key("(cap ~10000)"),
                            )
                        )
                    elif cmd == "model":
                        st["model"] = rest.strip().lower() in ("on", "true", "1", "yes")
                        save_config(st)
                        print(
                            "model answers: %s"
                            % (co("on", GR) if st["model"] else co("off", DIM))
                        )
                    elif cmd == "models":
                        ids = list_models(st["model_url"])
                        if not ids:
                            print(
                                "no models reported by %s/v1/models" % st["model_url"]
                            )
                        else:
                            for m in ids:
                                print(
                                    "  %s%s"
                                    % (
                                        co(m, YE),
                                        co("  ← current", GR)
                                        if m == st["model_name"]
                                        else "",
                                    )
                                )
                            print(co("pick with:  set model_name <id>", DIM))
                    elif cmd == "set" and rest.split(" ", 1)[0] == "anchor":
                        # set anchor "string": narrow to author functions via a string anchor.
                        anchor = (
                            rest.split(" ", 1)[1].strip().strip('"').strip("'")
                            if " " in rest
                            else ""
                        )
                        if not st["path"]:
                            print("open a binary first (analyze/scan)")
                            continue
                        if not anchor:
                            print('usage: set anchor "a string in the binary"')
                            continue
                        h = st["handle"] or await resolve_handle(session, st["path"])
                        _, mod = cache_paths(st["path"])
                        if await do_extract(session, h, anchor, mod, os.path.expanduser(st["path"])):
                            st.update(
                                handle=h, authors=load_authors(mod), authors_path=mod
                            )
                            print("anchor set. now: %s" % co("scan", YE))
                    elif cmd == "set":
                        opt, _, val = rest.partition(" ")
                        if opt in (
                            "k",
                            "max_funcs",
                            "max_tokens",
                            "timeout",
                            "max_rounds",
                            "scan_max",
                            "req_budget",
                            "carve_window",
                            "carve_ctx",
                            "carve_regions",
                        ):
                            st[opt] = int(val)
                        elif opt in (
                            "raw",
                            "think",
                            "collapse",
                            "carve",
                            "minify",
                            "drop_simd",
                        ):
                            st[opt] = val.strip().lower() in ("on", "true", "1", "yes")
                        elif opt == "dig_mode":
                            v = val.strip().lower()
                            if v not in ("static", "guided"):
                                print("dig_mode must be 'static' (v1) or 'guided' (v2)")
                                continue
                            st[opt] = v
                        elif opt in (
                            "model_name",
                            "backend",
                            "model_url",
                            "profile",
                            "objdump",
                        ):
                            st[opt] = val.strip()
                        else:
                            print("unknown option")
                            continue
                        save_config(st)
                        print("%s = %s" % (c_key(opt), co(str(st[opt]), YE)))
                    elif cmd in (
                        "extract",
                        "anchor",
                    ):  # alias for `set anchor "..."`; path optional
                        anchor = rest.strip().strip('"').strip("'")
                        # tolerate an old-style leading path arg
                        if (
                            anchor
                            and " " in anchor
                            and os.path.exists(
                                os.path.expanduser(anchor.split(" ", 1)[0])
                            )
                        ):
                            anchor = (
                                anchor.split(" ", 1)[1].strip().strip('"').strip("'")
                            )
                        if not st["path"]:
                            print("open a binary first (analyze/scan)")
                            continue
                        if not anchor:
                            print('usage: set anchor "a string in the binary"')
                            continue
                        h = st["handle"] or await resolve_handle(session, st["path"])
                        _, mod = cache_paths(st["path"])
                        if await do_extract(session, h, anchor, mod, os.path.expanduser(st["path"])):
                            st.update(
                                handle=h, authors=load_authors(mod), authors_path=mod
                            )
                            print("anchor set. now: %s" % co("scan", YE))
                    elif cmd == "funcs":
                        path = rest or st["path"]
                        if not path:
                            print("open a binary first (analyze/scan)")
                            continue
                        h = await resolve_handle(session, os.path.expanduser(path))
                        print("handle: %s" % co(str(h), YE))
                        fns = await list_functions(session, h)
                        print(
                            "list_functions returned %s names"
                            % co(str(len(fns)), "1;" + CY)
                        )
                        if fns:
                            print("first: " + ", ".join(str(x) for x in fns[:12]))
                            print(
                                "scan_max=%d -> %s path"
                                % (
                                    st.get("scan_max", SCAN_LOCAL_MAX),
                                    co("LOCAL (constant-aware)", GR)
                                    if len(fns) <= st.get("scan_max", SCAN_LOCAL_MAX)
                                    else co("global string-search", DIM),
                                )
                            )
                        else:
                            # empty -> show the raw `functions` response so we can fix parsing
                            try:
                                raw = await call_try(
                                    session,
                                    "functions",
                                    [{"binary": h, "limit": 100000}, {"binary": h}],
                                )
                                print(
                                    "raw functions response (first 800 chars):\n"
                                    + raw[:800]
                                )
                            except Exception as e:
                                print("functions call failed: %s" % e)
                    elif cmd == "walk":
                        # stripped-binary narrowing: BFS the call graph from a seed (default the
                        # PE `entry`) to a bounded neighborhood, write it as the target list, so
                        # `rescan` decompiles+scores ONLY those - never all 18k.
                        parts = rest.split()
                        via = next(
                            (
                                p
                                for p in parts
                                if p in ("auto", "xref", "decomp", "disasm")
                            ),
                            "auto",
                        )
                        words = [
                            p
                            for p in parts
                            if p not in ("auto", "xref", "decomp", "disasm")
                        ]
                        seed = next((p for p in words if not p.isdigit()), "entry")
                        nums = [int(p) for p in words if p.isdigit()]
                        maxn = nums[0] if nums else 250
                        if not st["path"]:
                            print("open a binary first (scan/analyze)")
                            continue
                        h = st["handle"] or await resolve_handle(session, st["path"])
                        REQ["limit"] = REQ["n"] + st.get("req_budget", 3000)
                        try:
                            funcs = await walk_callgraph(
                                session, h, seed, maxn, via=via
                            )
                        except Exception as e:
                            print("walk failed: %s" % e)
                            REQ["limit"] = 0
                            continue
                        REQ["limit"] = 0
                        if len(funcs) <= 1:
                            print(
                                co(
                                    "seed '%s' has no callees the server will return — "
                                    "try another seed or `named` to find one." % seed,
                                    "1;33",
                                )
                            )
                            continue
                        _, mod = cache_paths(st["path"])
                        with open(mod, "w") as f:
                            f.write("\n".join(funcs))
                        st.update(authors=load_authors(mod), authors_path=mod)
                        print(
                            "wrote %d-function neighborhood -> %s" % (len(funcs), mod)
                        )
                        print(
                            "now: %s   (decompiles+scores only these)"
                            % co("rescan", YE)
                        )
                    elif cmd == "objwalk":
                        # build the call graph LOCALLY with objdump (sees through CFG and the
                        # decompile failures), BFS from entry/seed, write the neighborhood.
                        parts = rest.split()
                        nums = [int(p) for p in parts if p.isdigit()]
                        maxn = nums[0] if nums else 400
                        seedw = next(
                            (
                                p
                                for p in parts
                                if not p.isdigit()
                                and (
                                    p.lower() == "entry"
                                    or p.lower().startswith(("fun_", "0x"))
                                    or re.fullmatch(r"[0-9a-fA-F]{5,}", p)
                                )
                            ),
                            None,
                        )
                        if not st["path"]:
                            print("open a binary first (scan/analyze)")
                            continue
                        if not os.path.exists(os.path.expanduser(st["path"])):
                            print(
                                "objdump needs the binary file locally; not found at %s"
                                % st["path"]
                            )
                            continue
                        binf = os.path.expanduser(st["path"])
                        objbin = st.get("objdump", "objdump")
                        h = st["handle"] or await resolve_handle(session, binf)
                        allf = await list_functions(session, h)
                        starts = {}
                        for f in allf:
                            m = re.fullmatch(r"FUN_([0-9a-fA-F]+)", str(f))
                            if m:
                                starts[int(m.group(1), 16)] = str(f)
                        entry_addr = _objdump_entry(binf, objbin)
                        if (
                            entry_addr is None
                        ):  # fall back to the server's `entry` address
                            entry_addr = await func_address(session, h, "entry")
                        if entry_addr is not None:
                            starts.setdefault(entry_addr, "entry")
                        if not starts:
                            print(
                                "no FUN_ addresses from the server to anchor the graph"
                            )
                            continue
                        # cache key depends on the binary mtime AND the start set (entry is added
                        # above, so the key changes and we never reuse a graph keyed differently)
                        sig = hashlib.md5(
                            (",".join("%x" % a for a in sorted(starts))).encode()
                        ).hexdigest()[:8]
                        gcache = os.path.join(
                            CACHE,
                            "objgraph_%s_%d_%s.json"
                            % (
                                re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(binf)),
                                int(os.path.getmtime(binf)),
                                sig,
                            ),
                        )
                        graph, nedges = None, 0
                        if os.path.exists(gcache):
                            try:
                                d = json.load(open(gcache))
                                graph = {int(k): set(v) for k, v in d["graph"].items()}
                                nedges = d.get("edges", 0)
                                print(
                                    co(
                                        "reused cached call graph (%d edges)" % nedges,
                                        DIM,
                                    )
                                )
                            except Exception:
                                graph = None
                        if graph is None:
                            with Spinner(
                                "objdump -d (building call graph, %d funcs)"
                                % len(starts)
                            ):
                                try:
                                    graph, nedges = build_objdump_graph(
                                        binf, set(starts), objbin
                                    )
                                except FileNotFoundError:
                                    print(
                                        "'%s' not found. install binutils or `set objdump <path>`."
                                        % objbin
                                    )
                                    continue
                                except Exception as e:
                                    print("objdump failed: %s" % e)
                                    continue
                            try:
                                json.dump(
                                    {
                                        "edges": nedges,
                                        "graph": {
                                            str(k): sorted(v) for k, v in graph.items()
                                        },
                                    },
                                    open(gcache, "w"),
                                )
                            except Exception:
                                pass
                        sstarts = sorted(starts)

                        def _containing(a):
                            i = bisect.bisect_right(sstarts, a) - 1
                            return sstarts[i] if i >= 0 else None

                        # resolve seed address
                        if seedw and seedw.lower() == "entry":
                            seed = entry_addr
                        elif seedw and seedw.lower().startswith("fun_"):
                            seed = int(seedw[4:], 16)
                        elif seedw:
                            seed = int(seedw.replace("0x", ""), 16)
                        else:
                            seed = entry_addr
                        if seed is None:
                            print(
                                "couldn't determine a seed (objdump -f gave no entry; pass FUN_<addr>)"
                            )
                            continue
                        seed = _containing(seed)
                        if not graph.get(
                            seed
                        ):  # seed has no out-edges: try the FUN_ that
                            alt = _containing(
                                seed - 1
                            )  # physically precedes/contains this address
                            if alt is not None and graph.get(alt):
                                seed = alt
                        order = bfs_graph(graph, seed, maxn)
                        names = [starts.get(a, "FUN_%x" % a) for a in order]
                        print(
                            "call graph: %d edges; reached %d functions from %s"
                            % (nedges, len(names), starts.get(seed, "0x%x" % seed))
                        )
                        _, mod = cache_paths(binf)
                        with open(mod, "w") as f:
                            f.write("\n".join(names))
                        st.update(authors=load_authors(mod), authors_path=mod)
                        print(
                            "wrote %d-function neighborhood -> %s" % (len(names), mod)
                        )
                        print(
                            "now: %s   (decompiles+scores only these)"
                            % co("rescan", YE)
                        )
                    elif cmd == "triage":
                        # one objdump pass -> classify every function clean/obfuscated; write the
                        # clean set (capped) as the scan target list, so the model only sees code
                        # whose decompilation can be trusted.
                        parts = rest.split()
                        nums = [int(p) for p in parts if p.isdigit()]
                        keep = nums[0] if nums else 600
                        incl_suspect = "suspect" in parts
                        if not st["path"] or not os.path.exists(
                            os.path.expanduser(st["path"])
                        ):
                            print("objdump needs the binary locally")
                            continue
                        binf = os.path.expanduser(st["path"])
                        objbin = st.get("objdump", "objdump")
                        h = st["handle"] or await resolve_handle(session, binf)
                        starts = {}
                        for f in await list_functions(session, h):
                            m = re.fullmatch(r"FUN_([0-9a-fA-F]+)", str(f))
                            if m:
                                starts[int(m.group(1), 16)] = str(f)
                        if not starts:
                            print("no FUN_ addresses from the server")
                            continue
                        with Spinner(
                            "objdump -d + classifying %d functions" % len(starts)
                        ):
                            try:
                                results, tally = objdump_classify(
                                    binf, set(starts), objbin
                                )
                            except FileNotFoundError:
                                print("'%s' not found; `set objdump <path>`" % objbin)
                                continue
                            except Exception as e:
                                print("objdump failed: %s" % e)
                                continue
                        print(
                            "classified %d functions:  %s"
                            % (
                                len(starts),
                                "  ".join(
                                    "%s=%s" % (k, co(str(v), YE))
                                    for k, v in sorted(tally.items())
                                ),
                            )
                        )
                        wanted = {"clean"} | ({"suspect"} if incl_suspect else set())
                        clean = sorted(
                            fs for fs, r in results.items() if r["verdict"] in wanted
                        )
                        if not clean:
                            print(
                                co(
                                    "no clean functions found — this binary is fully wrapped; dynamic analysis needed.",
                                    "1;33",
                                )
                            )
                            continue
                        names = [starts.get(a, "FUN_%x" % a) for a in clean[:keep]]
                        _, mod = cache_paths(binf)
                        with open(mod, "w") as f:
                            f.write("\n".join(names))
                        st.update(authors=load_authors(mod), authors_path=mod)
                        print(
                            "kept %d %s functions%s -> %s"
                            % (
                                len(names),
                                "clean" + ("/suspect" if incl_suspect else ""),
                                (" (capped from %d)" % len(clean))
                                if len(clean) > keep
                                else "",
                                mod,
                            )
                        )
                        print(
                            "now: %s   (decompiles+scores only clean code)"
                            % co("rescan", YE)
                        )
                    elif cmd == "obf":
                        # classify a function/region as clean vs obfuscated from objdump (local).
                        tgt = rest.strip() or "entry"
                        if not st["path"] or not os.path.exists(
                            os.path.expanduser(st["path"])
                        ):
                            print("objdump needs the binary locally")
                            continue
                        binf = os.path.expanduser(st["path"])
                        objbin = st.get("objdump", "objdump")
                        if tgt.lower().startswith("fun_"):
                            start = int(tgt[4:], 16)
                        elif tgt.lower() == "entry":
                            start = _objdump_entry(binf, objbin) or (
                                await func_address(session, st["handle"], "entry")
                                if st["handle"]
                                else None
                            )
                        elif re.fullmatch(r"0x?[0-9a-fA-F]{4,}", tgt):
                            start = int(tgt.replace("0x", ""), 16)
                        else:
                            start = None
                        if start is None:
                            print(
                                "couldn't resolve '%s' to an address (try FUN_<addr> or 0x<addr>)"
                                % tgt
                            )
                            continue
                        hstarts = []
                        if st["handle"]:
                            hstarts = sorted(
                                int(m.group(1), 16)
                                for f in await list_functions(session, st["handle"])
                                for m in [re.fullmatch(r"FUN_([0-9a-fA-F]+)", str(f))]
                                if m
                            )
                        end = _func_end(start, binf, hstarts)
                        try:
                            raw = objdump_region(
                                binf, start, min(end, start + 8192), objbin
                            )
                        except FileNotFoundError:
                            print("'%s' not found; `set objdump <path>`" % objbin)
                            continue
                        r = obf_score(raw)
                        col = (
                            "1;31"
                            if r["verdict"] == "obfuscated"
                            else ("1;32" if r["verdict"] == "clean" else "1;33")
                        )
                        s = r["signals"]
                        print(
                            "%s  %s  (%d instrs, density %.2f)"
                            % (
                                co(r["verdict"].upper(), col),
                                co("0x%x" % start, YE),
                                r["instrs"],
                                r["density"],
                            )
                        )
                        if s:
                            print(
                                "  unknown/desync=%d (%.0f%%)  opaque_predicates=%d  overlap_targets=%d"
                                % (
                                    s["unknown"],
                                    100 * s["unknown_ratio"],
                                    s["opaque_predicates"],
                                    s["overlap_targets"],
                                )
                            )
                        if r["verdict"] == "obfuscated":
                            print(
                                co(
                                    "  -> decompilation here is unreliable; don't spend the model on it (dynamic analysis needed).",
                                    DIM,
                                )
                            )
                    elif cmd == "named":
                        # list functions with a REAL name (not FUN_<addr>) - these are the only
                        # usable xref anchors on a stripped binary (imports, main, thunks...).
                        h = st["handle"] or (
                            await resolve_handle(session, st["path"])
                            if st["path"]
                            else None
                        )
                        if not h:
                            print("open a binary first")
                            continue
                        allf = await list_functions(session, h)
                        named = [
                            f
                            for f in allf
                            if f
                            and not str(f).upper().startswith("FUN_")
                            and not re.fullmatch(
                                r"(?i)(sub|loc|lab)_[0-9a-f]+", str(f) or ""
                            )
                        ]
                        print(
                            "%d / %d functions carry a non-FUN_ name"
                            % (len(named), len(allf))
                        )
                        for f in named[:60]:
                            print("  " + str(f))
                        if len(named) > 60:
                            print("  ... (%d more)" % (len(named) - 60))
                    elif cmd == "info":
                        h = st["handle"] or (
                            await resolve_handle(session, st["path"])
                            if st["path"]
                            else None
                        )
                        if not h:
                            print("open a binary first")
                            continue
                        try:
                            raw = await call_try(
                                session,
                                "info",
                                [{"binary": h}, {"binary": h, "what": "all"}],
                            )
                            print(raw[:1500])
                        except Exception as e:
                            print("info failed: %s" % e)
                    elif cmd == "strings":
                        # list candidate anchor strings straight from the file (server-independent)
                        if not st["path"] or not os.path.exists(
                            os.path.expanduser(st["path"])
                        ):
                            print("open a binary first (the file must be on disk)")
                            continue
                        parts = rest.split()
                        nums = [p for p in parts if p.isdigit()]
                        limit = int(nums[-1]) if nums else 40
                        substr = (
                            " ".join(p for p in parts if not p.isdigit()).strip() or None
                        )
                        strs = _file_strings(
                            os.path.expanduser(st["path"]), 4, substr, limit
                        )
                        if not strs:
                            print(
                                "no strings%s"
                                % (" matching '%s'" % substr if substr else "")
                            )
                            continue
                        for t in strs:
                            print("  " + co('"%s"' % t, GR))
                        print(
                            co(
                                'pick one:  set anchor "<string>"   (%d shown%s)'
                                % (
                                    len(strs),
                                    "; add a number to show more" if len(strs) >= limit else "",
                                ),
                                DIM,
                            )
                        )
                    elif cmd == "symbols":
                        h = st["handle"] or (
                            await resolve_handle(session, st["path"])
                            if st["path"]
                            else None
                        )
                        if not h:
                            print("open a binary first")
                            continue
                        q = rest.strip()
                        for typ in ("symbols", "all"):
                            try:
                                raw = await call_try(
                                    session,
                                    "search",
                                    [
                                        {"binary": h, "query": q, "type": typ},
                                        {"binary": h, "query": q},
                                    ],
                                )
                            except Exception as e:
                                print("  [%s] ERR %s" % (typ, e))
                                continue
                            print("  [%s] %s" % (typ, raw[:700].replace("\n", " ")))
                    elif cmd == "xref":
                        # diagnostic: who references this function/symbol/address?
                        tgt = rest.strip()
                        if not tgt:
                            print(
                                "usage: xref <function|symbol|address>   (e.g. xref memcmp)"
                            )
                            continue
                        h = (
                            st["handle"] or await resolve_handle(session, st["path"])
                            if st["path"]
                            else None
                        )
                        if not h:
                            print("open a binary first (scan/analyze)")
                            continue
                        for direction in ("to", "from"):
                            try:
                                raw = await call_try(
                                    session,
                                    "xrefs",
                                    [
                                        {
                                            "binary": h,
                                            "target": tgt,
                                            "direction": direction,
                                        },
                                        {"binary": h, "target": tgt},
                                    ],
                                )
                            except Exception as e:
                                print("  [%s] ERR %s" % (direction, e))
                                continue
                            callers = parse_callers(raw)
                            print(
                                "  [%s] %d refs%s"
                                % (
                                    direction,
                                    len(callers),
                                    (": " + ", ".join(str(c) for c in callers[:10]))
                                    if callers
                                    else "",
                                )
                            )
                            if not callers:
                                print("      raw: " + raw[:240].replace("\n", " "))
                    elif cmd == "scan":
                        path = rest or st["path"]
                        if not path:
                            print(
                                "open a binary first (analyze <binary>), or: scan <binary>"
                            )
                            continue
                        await open_binary(session, st, path, force=False)
                    elif cmd == "rescan":
                        path = rest or st["path"]
                        if not path:
                            print(
                                "open a binary first (analyze <binary>), or: rescan <binary>"
                            )
                            continue
                        await open_binary(session, st, path, force=True)
                    elif cmd == "analyze":
                        parts = rest.split()
                        force = "fresh" in parts
                        parts = [p for p in parts if p != "fresh"]
                        path = parts[0] if parts else st["path"]
                        profile = parts[1] if len(parts) > 1 else st["profile"]
                        if not path:
                            print("usage: analyze <binary> [fast|default|deep] [fresh]")
                            continue
                        if profile not in ("fast", "default", "deep"):
                            print("profile must be fast, default, or deep")
                            continue
                        await do_analyze(session, st, path, profile, force=force)
                    elif cmd == "use":
                        path = os.path.expanduser(rest)
                        scores_p, _ = cache_paths(path)
                        if not os.path.exists(scores_p):
                            print("not scanned yet: scan %s" % path)
                            continue
                        ap = find_authors(path)
                        st.update(
                            path=path,
                            handle=await resolve_handle(session, path),
                            authors=load_authors(ap),
                            authors_path=ap,
                            scores=json.load(open(scores_p)),
                            last_path=path,
                        )
                        save_config(st)
                        print(
                            "using %s (%d scored functions)"
                            % (path, len(st["scores"].get("functions", {})))
                        )
                    elif cmd == "ask":
                        if not rest:
                            print("usage: ask <question>")
                            continue
                        if not st.get("scores") or not st["scores"].get("functions"):
                            print(
                                co(
                                    "run `scan` (or `rescan`) first — there are no scored functions to reason over yet.",
                                    "1;33",
                                )
                            )
                            continue
                        await do_ask(session, st, rest)
                    elif cmd == "disasm":
                        if not st["handle"]:
                            print("open a binary first: scan <binary>")
                            continue
                        if not rest:
                            print("usage: disasm <function>")
                            continue
                        raw = await call_try(
                            session,
                            "code",
                            [
                                {
                                    "binary": st["handle"],
                                    "target": rest.strip(),
                                    "what": "asm",
                                },
                                {
                                    "binary": st["handle"],
                                    "function": rest.strip(),
                                    "what": "asm",
                                },
                                {
                                    "binary": st["handle"],
                                    "target": rest.strip(),
                                    "what": "disassemble",
                                },
                            ],
                        )
                        print(rule(rest.strip() + " (asm)"))
                        print(colorize_code(raw))
                        print(rule())
                    elif cmd == "show":
                        if not st["handle"]:
                            print("open a binary first: scan <binary>")
                            continue
                        if not rest:
                            print("usage: show <function>")
                            continue
                        code = await build_decomp(session, st["handle"], rest.strip())
                        if compact_ghidra and not st["raw"]:
                            try:
                                code = compact_ghidra(code)
                            except Exception:
                                pass
                        if st.get("collapse", True) and not st["raw"]:
                            code = collapse_repeats(code)
                        print(rule(rest.strip()))
                        print(colorize_code(code))
                        print(rule())
                    else:
                        print("unknown command `%s` - type help" % cmd)
                except Exception as e:
                    log("error: %s" % e)
    finally:
        if readline is not None:
            try:
                readline.write_history_file(histfile)
            except Exception:
                pass
        try:
            await cm.__aexit__(None, None, None)
        except Exception:
            pass
    print("bye")


if __name__ == "__main__":
    try:
        asyncio.run(repl())
    except KeyboardInterrupt:
        pass
