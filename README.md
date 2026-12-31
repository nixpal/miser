<div align="center">

<img src="assets/miser-banner.svg" alt="MISER — Minimal-Inference Signature Engine for RE" width="820">

</div>

---

MISER is an interactive, model-frugal reverse-engineering **triage** tool. It drives a running
[`pyghidra-lite`](https://github.com/johnzfitch/pyghidra-lite) server to score, narrow, and read a
binary **deterministically**, and only spends a small **local** LLM at the very end — to confirm and
explain, never to do the heavy lifting. No cloud, no samples leaving your machine.

The thesis: deterministic tooling (capability scoring, call-graph walking, region carving, identifier
minification) can narrow an 18,000-function binary down to the 1–3 functions and the handful of lines
that actually matter. The LLM then reads a tiny, targeted bundle and answers — cheaply, quickly, and
with every quoted value checked against the code it was given.

```
locate  →  narrow  →  (minify)  →  ask the model  →  verify
 scan      carve       aliases      small & local     grep the answer
```

## Interface

<div align="left">

<img src="assets/gui.png" alt="MISER — Minimal-Inference Signature Engine for RE" width="820">

</div>
---

## Table of contents

- [How it works](#how-it-works)
- [Prerequisites](#prerequisites)
- [Install — macOS](#install--macos)
- [Install — Linux](#install--linux)
- [Start the servers](#start-the-servers)
- [Run MISER](#run-miser)
- [Quickstart](#quickstart)
- [Narrowing a stripped binary: `set anchor`](#narrowing-a-stripped-binary-set-anchor)
- [Command reference](#command-reference)
- [Settings](#settings)
- [Choosing a model](#choosing-a-model)
- [What the token-reduction passes do](#what-the-token-reduction-passes-do)
- [Limitations (read this)](#limitations-read-this)
- [Troubleshooting](#troubleshooting)
- [Repository layout](#repository-layout)

---

## How it works

Every stage before the model is deterministic and cheap:

1. **Scan** — each function is scored against `signatures.json` (APIs, crypto constants, strings,
   compare primitives) plus structural signals (transform loops like `dst = src ^ key`). Produces a
   ranked capability map, cached on disk.
2. **Narrow** — for a question, MISER routes to the relevant capability categories, picks the
   top-ranked functions, and walks the call graph a couple of hops to pull in their callers/callees.
3. **Carve** — each function is cut down to its highest-signal region(s) *answer-agnostically* — it
   never greps for the answer, only for where known signals and decision/transform structure cluster.
4. **Minify** — Ghidra's verbose identifiers (`FUN_140011b38`, `param_1`, `local_7f8`, `undefined8`)
   are losslessly renamed to short aliases (`F_1`, `p_1`, `v_3`, `u8`) with a reverse map. Constants
   and strings are never touched. The model's answer is mapped back to real names before you see it.
5. **Ask** — the small local model reads the narrowed, minified bundle and answers.
6. **Verify** — every concrete value the model quotes (keys, IPs, hex constants) is checked, by exact
   match, against the bytes that were sent. Anything not present is flagged as a likely hallucination.

The result: the model prefills a bundle that is often **~4× smaller** than the raw decompilation, and
its output is grounded rather than trusted.

---

## Prerequisites

| Component | Why | Notes |
|---|---|---|
| **Ghidra 11.x** | decompilation backend | `pyghidra-lite` drives it headlessly |
| **JDK 21+** | Ghidra runtime | |
| **`pyghidra-lite`** | the MCP server MISER talks to | SSE transport on port 8001 |
| **Python 3.11+** | MISER + pyghidra-lite | |
| **A local model server** | the LLM MISER asks | mlx (macOS) / ollama / llama.cpp |
| **`objdump`** (binutils) | local call-graph, obfuscation triage, anchor fallback | usually preinstalled on Linux; `brew install binutils` on macOS if missing |

MISER never sends anything off the machine. Everything — Ghidra, the model, the binary — stays local.

---

## Install — macOS

Apple Silicon (M-series) is the recommended platform: the model runs on the GPU via MLX.

```bash
# 1. Java + Ghidra (the RE backend)
brew install openjdk@21
brew install --cask ghidra

# 2. pyghidra-lite (the MCP server). Ghidra under /opt/ghidra or ~/ghidra is auto-detected;
#    otherwise export GHIDRA_INSTALL_DIR=/path/to/ghidra_11.x_PUBLIC
pip install pyghidra-lite
pyghidra-lite doctor          # verify Ghidra, JDK, decompiler are all found

# 3. The local model server (Apple Silicon only)
pip install mlx-lm

# 4. MISER itself
git clone <your-repo-url> miser && cd miser
pip install -r requirements.txt
```

## Install — Linux

Same, minus MLX (which is Apple-Silicon only). Use **ollama** or **llama.cpp** for the model.

```bash
# 1. Java + Ghidra
sudo apt install openjdk-21-jdk        # or your distro's equivalent
#    download Ghidra 11.x from https://ghidra-sre.org and unzip it, then:
export GHIDRA_INSTALL_DIR=/opt/ghidra_11.x_PUBLIC

# 2. pyghidra-lite
pip install pyghidra-lite
pyghidra-lite doctor

# 3. A local model server — pick one:
#    Ollama:
curl -fsSL https://ollama.com/install.sh | sh
#    or llama.cpp (build llama-server, serves an OpenAI-compatible API)

# 4. MISER
git clone <your-repo-url> miser && cd miser
pip install -r requirements.txt       # gnureadline is skipped automatically on Linux
```

---

## Start the servers

MISER needs **two** servers running. Use two terminals (or background them).

### 1. pyghidra-lite (the RE server) — port 8001

```bash
pyghidra-lite serve \
  --transport sse \
  --port 8001 \
  --project-dir /Users/you/re_project \
  --restrict-path /Users/you/re_files
```

- `--project-dir` — where Ghidra keeps its analysis projects (persisted across runs).
- `--restrict-path` — lock the server to the folder your binaries live in (recommended).
- MISER defaults to `http://127.0.0.1:8001/sse`. Point it elsewhere with
  `export PYGHIDRA_URL=http://127.0.0.1:8001/sse`.

### 2. The model server — port 8080

**macOS (MLX):**

```bash
mlx_lm.server \
  --model mlx-community/Qwen2.5-Coder-14B-Instruct-4bit \
  --port 8080 \
  --prompt-cache-size 1
```

> Leave this running. It loads the model **once** and serves every `ask`. The `--prompt-cache-size 1`
> keeps the last prompt's KV cache resident, so re-asking a similar bundle reuses the prefill instead
> of recomputing it (a big speedup).

**Linux (Ollama):**

```bash
ollama pull qwen2.5-coder:14b
ollama serve                      # serves on http://127.0.0.1:11434
```
then in MISER: `set backend ollama`, `set model_url http://127.0.0.1:11434`, `set model_name qwen2.5-coder:14b`.

**Linux (llama.cpp):** run `llama-server` (OpenAI-compatible) on a port, then point MISER at it with
`set backend mlx` and `set model_url http://127.0.0.1:<port>`.

---

## Run MISER

With both servers up:

```bash
python3 miser.py
```

You'll get the `MISER>` prompt. **Keep these files together** in the same directory — MISER imports
them at runtime and silently disables the matching feature if one is missing:

```
miser.py        carve_tool.py     minify_tool.py
collapse_tool.py  signatures.json   compact_ghidra.py (optional)
```

---

## Quickstart

```text
MISER> analyze ~/re_files/crackme            # open + analyze the binary
MISER> set anchor "Enter flag:"              # (optional) narrow to author functions via a string
MISER> scan                                  # score capabilities (auto-caches)

MISER> model on                              # turn on LLM answers
MISER> set model_name mlx-community/Qwen2.5-Coder-14B-Instruct-4bit
MISER> set model_url http://127.0.0.1:8080
MISER> set max_tokens 1024

MISER> ask what flag does the binary accept
```

One-time per binary: `analyze → set anchor → scan`. After that just `ask` as many times as you like;
the cache and model server stay warm. To resume a previously scanned binary in a new session, use
`use ~/re_files/crackme` (skips re-analysis).

For small binaries (crackmes), you can skip `set anchor` entirely — `scan` decompiles everything when
the binary is under `scan_max`, so narrowing isn't needed.

---

## Narrowing a stripped binary: `set anchor`

On a stripped binary, Ghidra hands you thousands of `FUN_<addr>` functions with no names — most of
them C-runtime and library noise. `set anchor` is how MISER finds the code **the author actually
wrote** and throws the rest away.

```text
MISER> strings flag             # browse strings in the file (local), filtered
MISER> set anchor "Enter flag:" # anchor on one of them
```

Use `strings [substring]` to list anchorable strings straight from the file, then pick one.
Given a string you know the program uses (a prompt, an error message, a banner), MISER:

1. **Finds** the function(s) that reference that string. If pyghidra-lite's string search misses it,
   MISER falls back to locating the bytes with `objdump -s` and xref-ing their address — so a string
   that's genuinely in the file gets found either way.
2. **Climbs up** the call graph from those functions to their roots (the author's entry points).
3. **Walks down** from the roots collecting callees, keeping only functions inside the anchor's
   address window and dropping library/thunk/runtime symbols.

The result is the **author-function list**, written to `~/.miser/module_<binary>.txt`. From then on,
`scan` and `ask` only look at that list — so an 18,000-function binary becomes the few hundred
functions that matter. This is also what makes the constant-aware local scan feasible (it decompiles
each target once, which is only practical on a narrowed set).

**When to use it:** large or stripped binaries, where you need to cut the noise before scanning.

**When to skip it:** small binaries (crackmes, single-purpose samples). If the binary has fewer
functions than `scan_max`, `scan` just decompiles and scores all of them — no anchor needed.

**No usable string?** For a stripped binary with nothing to anchor on, narrow by the call graph
instead:

- `walk entry 250` — BFS the call graph from the entry point (via the server's xrefs).
- `objwalk entry 400` — build the call graph **locally** with `objdump` (sees through Control-Flow-Guard
  and decompiler failures that defeat the server's xrefs), then BFS.
- `triage` — one `objdump` pass that classifies every function clean vs. obfuscated and keeps only the
  clean set, so obfuscated code never reaches the model.

Each of these writes the same author/target list that `scan` then consumes.

---

## Command reference

| Command | What it does |
|---|---|
| `analyze <binary> [fast\|default\|deep] [fresh]` | open/analyze a binary (sets the current one) |
| `set anchor "string"` | narrow to the author-function list via a known string |
| `scan` | score the current binary (loads cache if present, else fresh) |
| `rescan` | force a fresh scan (ignore cache) |
| `ask <question>` | answer from the scored functions |
| `show <function>` | print the compacted decompilation of one function |
| `disasm <function>` | print raw disassembly (lossless) |
| `use <binary>` | switch to an already-scanned binary (loads its cache) |
| `walk [seed] [N]` | BFS the call graph from a seed to N functions, then rescan |
| `objwalk [seed] [N]` | build the call graph locally with objdump (beats CFG), BFS, rescan |
| `triage [N] [suspect]` | classify all functions clean/obfuscated, keep the clean set, rescan |
| `obf <func>` | classify a function as clean vs obfuscated (anti-disasm detector) |
| `xref <name>` | who calls / is called by a function |
| `named` | list functions with real (non-`FUN_`) names — usable xref seeds |
| `strings [substring] [N]` | list candidate anchor strings from the file (local); pick one for `set anchor` |
| `models` | list models the server offers |
| `model on \| off` | toggle LLM answers (off = just print the bundle) |
| `status` | show current binary / model / settings |
| `help` | list commands |
| `quit` | exit |

---

## Settings

Set with `set <option> <value>`; all persist to `~/.miser/config.json`.

**Token-reduction pipeline** (run per `ask`, in this order):

| Option | Default | Meaning |
|---|---|---|
| `carve` | `on` | narrow each function to its highest-signal region(s) |
| `carve_regions` | `2` | how many separate signal windows to keep per function |
| `carve_window` | `40` | window size (lines) for scoring |
| `carve_ctx` | `12` | context lines kept around each window |
| `collapse` | `on` | fold consecutive near-identical blocks to one copy |
| `minify` | `on` | losslessly shorten Ghidra identifiers (answer mapped back) |
| `drop_simd` | `off` | remove SIMD byte-slice noise — **lossy, opt-in** |

**Model / dig:**

| Option | Default | Meaning |
|---|---|---|
| `model` | `off` | LLM answers on/off |
| `model_name` | `__auto__` | model id the server loads (must match what you launched) |
| `backend` | `mlx` | `mlx` (OpenAI-compatible) or `ollama` |
| `model_url` | `http://127.0.0.1:8080` | model server URL |
| `max_tokens` | `1024` | generation cap (**the expensive axis**) |
| `max_funcs` | `4` | how many functions to pull into a bundle |
| `max_rounds` | `3` | max dig rounds when an answer looks incomplete |
| `dig_mode` | `static` | `static` (xref hops) or `guided` (model picks the next hop) |
| `think` | `off` | allow the model to emit chain-of-thought |

**Scan budget:**

| Option | Default | Meaning |
|---|---|---|
| `scan_max` | `400` | max functions for the constant-aware local scan |
| `req_budget` | `3000` | per-scan server-request cap (pyghidra-lite self-terminates at ~10,000) |

> If a “how does it decrypt / validate” question comes back empty, the relevant region likely ranked
> just below the cutoff — raise `set carve_regions 3` (or `4`) and re-ask.

---

## Choosing a model

The model is optional-but-recommended, and **which** model changes the tradeoff a lot. From testing on
real malware and crackmes:

| Model | Verdict | Notes |
|---|---|---|
| **`mlx-community/Qwen2.5-Coder-14B-Instruct-4bit`** | **Recommended default** | Fast, direct answers. Correctly pulled out C2 IPs/ports, XOR keys, and identified crypto pipelines on a narrowed bundle. ~8 GB. Use `max_tokens 768–1024`. |
| `prism-ml/Ternary-Bonsai-2.5-27B-mlx-2bit` | Good for hard multi-function reasoning, **but slow** | A *reasoning* model: best at synthesizing across several functions, but generation-bound (minutes per answer). ~7 GB. **Needs `max_tokens 3072+`** or it cuts off mid-thought and returns empty; its answer lands in the `reasoning` field. Not for fast triage. |
| 7B-class instruct models | Workable on tiny, narrowed bundles | Weaker; more likely to skim. Fine for simple “what string/IP” questions. |

Rules of thumb learned the hard way:

- **Instruct beats reasoning for triage speed.** Once the input is narrowed, *generation* dominates
  runtime (it's serial and memory-bandwidth-bound), so a model that answers in a few hundred tokens
  wins end-to-end over one that narrates thousands.
- **Quant rank ≠ capability rank.** A correct, small, *narrowed* bundle let even a 2-bit model give a
  grounded answer, while a larger model on the whole 17k-token function skimmed and missed it. Bundle
  quality matters more than quant.
- **Give reasoning models room.** If a reasoning model returns nothing, raise `max_tokens` — it hit
  the cap while still thinking.

**Memory (24 GB Apple Silicon):** a 4-bit 14B (~8 GB) or 2-bit 27B (~7 GB) both fit, but a cold load +
prefill spike can OOM against the GPU wired limit. If you hit `Insufficient Memory`:

```bash
sudo sysctl iogpu.wired_limit_mb=21500      # raise the GPU's shareable-RAM cap (tune to your box)
```

and close other GPU apps before launching the model.

---

## What the token-reduction passes do

On a real obfuscated function, the pipeline compounds:

```
Ghidra decompilation            ~17,000 tokens
  → carve (narrow to region)
  → collapse (fold repeats)
  → minify (shorten identifiers)
  = bundle sent to the model     ~4,700 tokens      (≈ 72% smaller)
```

Each `ask` prints a grey summary so you can see it per run:

```
bundle: 3 funcs | orig 21242 ch (~5310 tok) -> carve/trim 7837 (~1959 tok, -63%) -> minify 6600 (~1650 tok, -79% total)
```

Why it matters: on a local model, **tokens are time, linearly, on both ends** — prefill scales with
input size, generation with output size. Shrinking the input (and capping the output) is the whole game.

- **carve** and **minify** are safe to leave on. Minify is a provable bijection (round-trips exactly);
  carve is answer-agnostic and keeps transform/compare regions via a must-keep rule.
- **drop_simd** is lossy (it deletes SIMD arithmetic). Turn it on per-binary only when you've eyeballed
  the SIMD as rendering-noise.

---

## Limitations (read this)

MISER is a **triage** tool: it finds, narrows, and explains. It does **not** solve.

- **It won't recover a value that isn't in the code.** If a flag/key is *computed* (e.g. a crackme that
  encrypts your input through several invertible layers and compares to a fixed target), there is no
  literal to read. The correct answer — and the one MISER's model will give — is “the flag is not
  present as a literal; here is the algorithm.” Getting the actual value is a **solve** (invert the
  pipeline in a script / emulate), which is a job for code, not an LLM.
- **The model identifies; it does not execute.** LLMs are good at recognizing “this is XTEA / RC4 /
  Fisher-Yates” and bad at being a flawless CPU over thousands of exact byte operations. Don't ask the
  model to run the algorithm in its head — hand the identified pipeline to a deterministic solver.
- **The grounding guard proves grounding, not completeness.** An empty guard means the model invented
  nothing; it does not guarantee the model didn't *miss* something.
- **Heavily obfuscated / CFG-flattened code** may not decompile. MISER stubs those functions rather than
  feeding the decompiler's error text to the model (which is what causes hallucinations). Use `obf`
  and `triage` to find and skip them; dynamic analysis is needed to go further.

---

## Troubleshooting

**The `MISER>` prompt shows white, not colored (macOS).** macOS Python's `readline` is libedit, which
strips ANSI from the prompt. Install real GNU readline so the prompt color and history both work:
`pip install gnureadline`. (This is in `requirements.txt` for macOS.)

**History recall shows `\040` for spaces.** Your history file was written by libedit. Delete it once:
`rm ~/.miser/history`.

**`set anchor` says “not found” for a string you can see in the binary.** pyghidra-lite's string/byte
search sometimes misses a string that's genuinely there. MISER falls back to locating it with
`objdump -s` and xref-ing its address — you'll see a `[local objdump VAs] 0x…` debug line. This needs
the binary on disk. If it still misses on a PIE, the Ghidra load base differs; tell the tool author.

**`model call failed … Connection refused`.** The model server isn't running. Start `mlx_lm.server`
(or ollama/llama.cpp), or `model off` to just inspect the narrowed bundle.

**Reasoning model returns an empty answer.** It hit `max_tokens` while thinking. Raise it
(`set max_tokens 3072`), or switch to an instruct model.

**`Insufficient Memory` when the model loads.** See [memory](#choosing-a-model) — raise
`iogpu.wired_limit_mb` and free other GPU apps, or use a smaller/lower-bit model.

**Scan stopped at the request budget.** pyghidra-lite terminates its own process near 10,000 requests;
MISER stops short. Decompilations are cached, so `set req_budget <higher>` and `rescan` resumes cheaply.

---

## Repository layout

```
miser.py          the MISER client / REPL (run this)
carve_tool.py       answer-agnostic intra-function region carving
minify_tool.py      lossless, reversible identifier minification
collapse_tool.py    repeat-block collapse + optional SIMD-noise drop
signatures.json     capability signatures (APIs, crypto constants, strings)
compact_ghidra.py   optional decompiled-C compaction (tree-sitter)
requirements.txt    Python dependencies

# proof / tests (not needed at runtime)
carve_validate.py   carve recall + narrowing harness
minify_validate.py  minify round-trip + constant-preservation harness
collapse_validate.py collapse signal-preservation harness
testkit/            integration tests + fixtures
```

---

## Credits

Built on [`pyghidra-lite`](https://github.com/johnzfitch/pyghidra-lite) (Ghidra MCP server) and a local
model served by [MLX](https://github.com/ml-explore/mlx-lm) / Ollama / llama.cpp. Ghidra by the NSA.
