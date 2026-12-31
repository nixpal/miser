import re
import subprocess
import tree_sitter_c as tsc
from tree_sitter import Language, Parser

C_LANGUAGE = Language(tsc.language())
parser = Parser(C_LANGUAGE)


def preprocess_ghidra(code: str) -> str:
  # 1. Remove comments
  code = re.sub(r"/\*.*?\*/|//[^\r\n]*", "", code, flags=re.DOTALL)
  # 2. Remove stack canary setup & check (GCC/ELF)
  code = re.sub(r".*in_FS_OFFSET.*\n?", "", code)
  code = re.sub(
      r"if\s*\([^)]*\)\s*\{\s*__stack_chk_fail\(\);\s*\}",
      "",
      code,
      flags=re.DOTALL,
  )
  # 2b. Stack canary (MSVC/PE) - crypsis.dll and most Windows malware
  code = re.sub(r".*in_GS_OFFSET.*\n?", "", code)
  code = re.sub(r".*__security_check_cookie.*\n?", "", code)
  # 3. Simplify Ghidra truncation macros like SUB84(x, 0) -> x
  code = re.sub(r"\bSUB\d+\(([^,]+),\s*0\)", r"\1", code)
  # 4. Strip noisy type casts like (int), (undefined8 *), (undefined8 ****), (ulong)
  code = re.sub(
      r"\(\s*(?:unsigned\s+|signed\s+|struct\s+|const\s+)?[a-zA-Z_]\w*\s*\**\s*\)",
      "",
      code,
  )
  # 5. Strip standalone local variable declarations
  decl_pattern = r"^[ \t]+(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|enum\s+)?[a-zA-Z_]\w*(?:\s*\*+|\s+)[a-zA-Z_]\w*(?:\s*\[[^\]]*\])*\s*;\s*$"
  code = re.sub(decl_pattern, "", code, flags=re.MULTILINE)
  return code


def inline_single_use_vars(code: str) -> str:
  while True:
    tree = parser.parse(code.encode("utf-8"))
    root = tree.root_node

    id_counts = {}

    def count_ids(node):
      if node.type == "identifier":
        name = node.text.decode("utf-8")
        id_counts[name] = id_counts.get(name, 0) + 1
      for child in node.children:
        count_ids(child)

    count_ids(root)

    assignments = {}

    def find_assignments(node):
      if node.type == "expression_statement" and len(node.children) >= 1:
        expr = node.children[0]
        if expr.type == "assignment_expression":
          lhs = expr.child_by_field_name("left")
          rhs = expr.child_by_field_name("right")
          if lhs and rhs and lhs.type == "identifier":
            var_name = lhs.text.decode("utf-8")
            rhs_text = rhs.text.decode("utf-8")
            if id_counts.get(var_name) == 2 and var_name not in rhs_text:
              assignments[var_name] = (node.start_byte, node.end_byte, rhs_text)
      for child in node.children:
        find_assignments(child)

    find_assignments(root)
    if not assignments:
      break

    applied = False
    code_bytes = code.encode("utf-8")

    def find_and_replace(node):
      nonlocal applied, code_bytes
      if applied:
        return
      if node.type == "identifier":
        name = node.text.decode("utf-8")
        if name in assignments:
          stmt_start, stmt_end, rhs_text = assignments[name]
          if node.start_byte > stmt_end:
            replacement = (
                f"({rhs_text})"
                if any(op in rhs_text for op in ["+", "-", "*", "/", "&", "|"])
                else rhs_text
            )
            code_bytes = (
                code_bytes[: node.start_byte]
                + replacement.encode("utf-8")
                + code_bytes[node.end_byte :]
            )
            code_bytes = code_bytes[:stmt_start] + code_bytes[stmt_end:]
            applied = True
            return
      for child in node.children:
        find_and_replace(child)

    find_and_replace(root)
    if not applied:
      break
    code = code_bytes.decode("utf-8")

  return code


def format_and_collapse(code: str) -> str:
  # 1. Use clang-format to unwrap multi-line expressions and collapse short blocks onto 1 line
  style = (
      "{BasedOnStyle: LLVM, "
      "ColumnLimit: 250, "
      "AllowShortIfStatementsOnASingleLine: AllIfsAndElse, "
      "AllowShortLoopsOnASingleLine: true, "
      "AllowShortBlocksOnASingleLine: Always, "
      "AllowShortFunctionsOnASingleLine: All, "
      "BreakBeforeBraces: Attach, "
      "IndentWidth: 2}"
  )
  try:
    result = subprocess.run(
        ["clang-format", f"-style={style}"],
        input=code.encode("utf-8"),
        stdout=subprocess.PIPE,
        check=True,
    )
    formatted = result.stdout.decode("utf-8")
  except (FileNotFoundError, subprocess.CalledProcessError):
    # clang-format not installed: skip the reflow, still strip braces below
    formatted = code

  # 2. Strip remaining { and } into clean Python-style indentation
  lines = []
  indent = 0
  for raw_line in formatted.splitlines():
    line = raw_line.strip()
    if not line:
      continue
    if line.startswith("}"):
      indent = max(0, indent - 1)
      line = line[1:].strip()

    opens_block = line.endswith("{")
    if opens_block:
      line = line[:-1].strip()

    closes_after = False
    if line.endswith("}"):
      line = line[:-1].strip()
      closes_after = True

    if line:
      lines.append("  " * indent + line)

    if opens_block:
      indent += 1
    if closes_after:
      indent = max(0, indent - 1)

  return "\n".join(lines)


# decompiler-invented temporaries; safe to drop when only zeroed
_LOCAL = r"(?:[a-z]*Stack_[0-9a-fA-F]+|[a-z]*Var\d+|uStack\d*)"


def strip_noise(code: str) -> str:
  """Drop lines that carry no behavior the model needs. Conservative on purpose:
  the canary rule only fires on `^ x ^ x` (same var), so real crypto XOR survives."""
  out = []
  for line in code.splitlines():
    s = line.strip()
    # 1. zeroing of decompiler temporaries: uStack_770 = 0;  auStack_2b8[2] = 0;
    if re.fullmatch(r"%s(?:\[[^\]]*\])?(?:\._\d+_\d+)?\s*=\s*(?:0|0x0);" % _LOCAL, s):
      continue
    # 2. stack-canary epilogue: FUN_x(DAT_x ^ auStack_7e8 ^ auStack_7e8);  (same var twice)
    if re.search(r"\^\s*(\w*Stack_[0-9a-fA-F]+)\s*\^\s*\1\b", s):
      continue
    # 3. breakpoint / unreachable artifacts
    if "swi(3)" in s:
      continue
    # 4. std::string / allocator teardown thunks
    if s.startswith("thunk_FUN_"):
      continue
    out.append(line)
  return "\n".join(out)


def _hex_to_ascii(hexstr: str):
  """Little-endian hex immediate -> ASCII if it looks like text. Returns None otherwise."""
  h = hexstr.lower().replace("0x", "")
  if len(h) % 2:
    h = "0" + h
  be = [h[i:i + 2] for i in range(0, len(h), 2)]
  chars = []
  for b in reversed(be):            # memory order is little-endian
    v = int(b, 16)
    if v == 0:
      break                         # NUL terminates the string (leading NUL = it's a number)
    if 32 <= v < 127:
      chars.append(chr(v))
    else:
      return None                   # any non-printable byte -> not a string
  s = "".join(chars)
  # require at least one letter/digit so we don't annotate plain small numbers like 0x20
  return s if (s and any(c.isalnum() for c in s)) else None


_HEXLIT = re.compile(r"0x[0-9a-fA-F]+")


def annotate_stack_strings(code: str) -> str:
  """Decode packed-ASCII hex literals ANYWHERE they appear — assignments
  (uStack_217 = 0x3230326c40707821;) AND call arguments (memcpy(dst,&0x654b...,16)) —
  since keys/strings are often split across a store and a call immediate. Each line gets a
  trailing comment listing the decoded fragment(s): ... ;  /* "!xp@l202" */"""
  out = []
  for line in code.splitlines():
    if "/*" in line:
      out.append(line); continue
    frags = []
    for m in _HEXLIT.finditer(line):
      asc = _hex_to_ascii(m.group(0))
      if asc and len(asc) >= 4:            # >=4 so single-byte seeds/flags (0x5a='Z') don't become "fragments"
        frags.append(asc)
    if frags:
      line = line.rstrip() + "  /* " + " ".join('"%s"' % f for f in frags) + " */"
    out.append(line)
  return "\n".join(out)


def ascii_fragments(code: str):
  """Packed-ASCII hex literals >=4 chars, in appearance order, deduped. The >=4 floor keeps
  small integer constants (a 0x5a XOR seed decodes to 'Z') out of the fragment list."""
  frags, seen = [], set()
  for m in _HEXLIT.finditer(code):
    asc = _hex_to_ascii(m.group(0))
    if asc and len(asc) >= 4 and asc not in seen:
      seen.add(asc); frags.append(asc)
  return frags


_STORE = re.compile(r"\b[A-Za-z_]\w*?_([0-9a-fA-F]+)\s*=\s*(0x[0-9a-fA-F]+)\s*;")


def reassemble_stack_strings(code: str):
  """Rebuild whole stack-built strings so the MODEL never has to concatenate chunks.
  Groups runs of consecutive constant-stores (a non-store line ends a run), orders each
  run by descending stack offset (= increasing address = reading order), and joins them."""
  results, buf = [], []

  def flush():
    if not buf:
      return
    buf.sort(key=lambda s: -s[0])          # descending offset = reading order
    s = "".join(d for _, d in buf)
    if len(s) >= 3 and any(c.isalnum() for c in s):
      results.append(s)

  for line in code.splitlines():
    m = _STORE.search(line)
    dec = _hex_to_ascii(m.group(2)) if m else None
    if dec is not None:
      buf.append((int(m.group(1), 16), dec))
    else:
      flush()
      buf = []
  flush()
  seen, out = set(), []
  for s in results:
    if s not in seen:
      seen.add(s)
      out.append(s)
  return out


# common page/alloc/protection flag values that are clearer left as hex (not decimal)
_FLAG_SKIP = {0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800,
              0x1000, 0x2000, 0x3000, 0x4000, 0x8000, 0x10000, 0x20, 0x104}
_HEX_TOKEN = re.compile(r"\b0x[0-9a-fA-F]+\b")


def annotate_numbers(code: str) -> str:
  """Append the decimal value of integer-looking hex immediates (0x115c -> /* =4444 */)
  so small models don't have to do hex->decimal (ports, counts, sizes). Skips addresses
  (>= 0x100000), tiny values, and common flag constants; leaves already-annotated lines."""
  out = []
  for line in code.splitlines():
    if "/*" in line:                      # already carries a comment/annotation
      out.append(line); continue

    def rep(m):
      v = int(m.group(0), 16)
      if 0x20 <= v < 0x100000 and v not in _FLAG_SKIP:
        return "%s /* =%d */" % (m.group(0), v)
      return m.group(0)
    out.append(_HEX_TOKEN.sub(rep, line))
  return "\n".join(out)


def compact_ghidra(ghidra_c: str) -> str:
  step1 = preprocess_ghidra(ghidra_c)
  step2 = inline_single_use_vars(step1)
  step3 = format_and_collapse(step2)
  step4 = strip_noise(step3)
  step5 = annotate_stack_strings(step4)
  step5 = annotate_numbers(step5)
  strings = reassemble_stack_strings(step4)        # contiguous store-based reconstruction
  frags = ascii_fragments(step4)                   # every decoded ASCII literal, in order
  extra = [f for f in frags if not any(f in s for s in strings)]
  parts = []
  if strings:
    parts.append("reconstructed stack strings: " + ", ".join('"%s"' % s for s in strings))
  if extra:
    parts.append("decoded fragments (may be parts of one split string): "
                 + ", ".join('"%s"' % f for f in extra))
  if parts:
    step5 = "/* " + " | ".join(parts) + " */\n" + step5
  return step5


if __name__ == "__main__":
  # standalone test:  python3 compact_ghidra.py somefunc.c   (or pipe stdin)
  import sys
  raw = open(sys.argv[1]).read() if len(sys.argv) > 1 else sys.stdin.read()
  out = compact_ghidra(raw)
  sys.stderr.write("RAW : %d chars / %d lines\nCOMP: %d chars / %d lines\n----\n" %
                   (len(raw), raw.count("\n") + 1, len(out), out.count("\n") + 1))
  print(out)
