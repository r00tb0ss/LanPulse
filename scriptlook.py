# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Undoing the tricks attackers use to hide what a captured shell script does, and pulling out what it downloads.

Droppers seen by honeypots hide their download lines behind variables glued together (a=ht; b=tp; $a$b://...),
base64 or hex that is decoded and handed to eval or sh, reversed strings, ${IFS} in place of spaces, quotes in the
middle of words (w'g'et), and loops over a list of CPU architectures (for a in arm mips x86; do wget .../bot.$a).
This module rewrites the text the way the shell would read it, as far as that can be done by reading alone, and
lists the downloads, addresses and per-architecture program names it finds.

SAFETY: this is text processing only. Nothing is executed and no shell, interpreter or other program is started.
Commands whose output can't be known without running them ($(...) and backticks, other than the decoders handled
here) are left as written. Every loop, every value and the output are bounded, because the input is written by an
attacker.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re

MAX_INPUT = 400_000          # characters of a script that are read
MAX_OUTPUT = 600_000         # the rewritten text never grows past this
MAX_PASSES = 6               # rounds of rewriting (each round can reveal another layer)
MAX_VARS = 500
MAX_VALUE = 4096             # longest variable value tracked
MAX_LOOP_ITEMS = 40
MAX_EXAMPLES = 3             # before/after examples kept for each technique
MAX_DOWNLOADS = 200
MAX_WORK = 4_000_000         # characters of variable values worked out per pass; past this, lines are left as written

# File names that say which processor a program was built for. IoT droppers fetch one build per architecture.
ARCHES = {
    "arm": "ARM", "arm4": "ARMv4", "arm5": "ARMv5", "arm6": "ARMv6", "arm7": "ARMv7", "armv4l": "ARMv4",
    "armv5l": "ARMv5", "armv6l": "ARMv6", "armv7l": "ARMv7", "armv4": "ARMv4", "armv5": "ARMv5", "armv6": "ARMv6",
    "armv7": "ARMv7", "aarch64": "AArch64", "arm64": "AArch64", "mips": "MIPS", "mipsel": "MIPS little-endian",
    "mpsl": "MIPS little-endian", "mips64": "MIPS64", "x86": "x86", "i386": "x86", "i486": "x86", "i586": "x86",
    "i686": "x86", "x86_64": "x86-64", "x64": "x86-64", "amd64": "x86-64", "ppc": "PowerPC", "ppc440": "PowerPC",
    "powerpc": "PowerPC", "m68k": "m68k", "m68": "m68k", "sh4": "SuperH", "spc": "SPARC", "sparc": "SPARC",
    "arc": "ARC", "riscv64": "RISC-V", "riscv": "RISC-V",
}
_ARCH_ALT = "|".join(sorted((re.escape(a) for a in ARCHES), key=len, reverse=True))
RE_ARCH_NAME = re.compile(r"(?<![\w.-])([\w-]{0,40}?[._-]?(?:" + _ARCH_ALT + r"))(?![\w-])", re.I)

_PRINTABLE = re.compile(r"[\t\n\r\x20-\x7e]")
_VAR_REF = re.compile(r"\$\{([A-Za-z_]\w*)(?::(-?\d+)(?::(\d+))?)?\}|\$([A-Za-z_]\w*)")
_ASSIGN = re.compile(r"^\s*(?:(?:export|local|readonly|declare(?:\s+-\w+)?)\s+)?([A-Za-z_]\w*)(\+?)=(.*)$", re.S)
_KNOWN_CMDS = ("wget", "curl", "chmod", "busybox", "tftp", "ftpget", "bash", "sh", "nohup", "base64", "eval",
               "echo", "printf", "rm", "cd", "cat", "nc", "ncat", "python", "perl", "kill", "pkill", "crontab")


def _readable(b: bytes) -> bool:
    """Decoded bytes that read as text (so they can be shown inline in the script)."""
    if not b:
        return False
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return len(_PRINTABLE.findall(s)) / len(s) >= 0.95


def _b64(s: str) -> bytes | None:
    s = re.sub(r"\s+", "", s)
    if len(s) < 4:
        return None
    s = s.rstrip("=")
    if len(s) % 4 == 1:
        return None
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _unescape(s: str) -> str | None:
    """\\xNN, octal \\NNN and the usual backslash escapes, as printf, echo -e and $'...' read them. None when the
    result isn't readable text."""
    out, i, n = [], 0, len(s)
    simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "", "e": "", "0": ""}
    while i < n:
        c = s[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        nx = s[i + 1]
        if nx == "x" and re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:i + 4]):
            h = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:i + 4]).group()
            out.append(chr(int(h, 16)))
            i += 2 + len(h)
        elif nx in "01234567" and re.match(r"[0-7]{1,3}", s[i + 1:i + 4]):
            o = re.match(r"[0-7]{1,3}", s[i + 1:i + 4]).group()
            if o == "0" and nx == "0" and len(o) == 1:
                i += 2
                continue
            out.append(chr(int(o, 8) & 0xFF))
            i += 1 + len(o)
        elif nx in simple:
            out.append(simple[nx])
            i += 2
        else:
            out.append("\\" + nx)
            i += 2
    r = "".join(out)
    raw = r.encode("latin-1", "replace")
    return r if _readable(raw) else None


def _strip_quotes(v: str) -> str:
    """A shell word with its quoting removed: 'a'"b"c -> abc. Escapes inside single quotes are kept as written."""
    v = v.strip()[:MAX_VALUE * 2]
    if not re.search(r"['\"\\\s#]", v):
        return v
    out, i = [], 0
    while i < len(v):
        c = v[i]
        if c == "'":
            j = v.find("'", i + 1)
            if j < 0:
                out.append(v[i + 1:])
                break
            out.append(v[i + 1:j])
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < len(v) and v[j] != '"':
                j += 2 if v[j] == "\\" else 1
            out.append(re.sub(r'\\(["\\$`])', r"\1", v[i + 1:j]))
            i = j + 1
        elif c == "\\" and i + 1 < len(v):
            out.append(v[i + 1])
            i += 2
        elif c in " \t" or c == "#":
            break                                      # a = b c runs c with b in the environment; # starts a comment
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _split_statements(line: str) -> list[str]:
    """One line split at ; && || | outside quotes. The separators stay attached so the line can be rebuilt as is."""
    parts, cur, q, i = [], [], "", 0
    while i < len(line):
        c = line[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < len(line):
                cur.append(line[i + 1])
                i += 2
                continue
            if c == q:
                q = ""
        elif c in "'\"":
            q = c
            cur.append(c)
        elif c == "\\" and i + 1 < len(line):
            cur.append(line[i:i + 2])
            i += 2
            continue
        elif c in ";|&":
            sep = line[i:i + 2] if line[i:i + 2] in ("&&", "||") else c
            cur.append(sep)
            parts.append("".join(cur))
            cur = []
            i += len(sep)
            continue
        else:
            cur.append(c)
        i += 1
    if cur:
        parts.append("".join(cur))
    return parts


def _hides_text(escaped: str) -> bool:
    """True when escapes spell out letters or digits (\\x77\\x67\\x65\\x74 is wget). Colour codes (\\033[1m), \\n, \\t
    and a lone escaped symbol (printf '\\076') are how scripts format their output, not a way to hide what they run."""
    letters = 0
    for m in re.finditer(r"\\x([0-9a-fA-F]{1,2})|\\([0-7]{3})", escaped):
        code = int(m.group(1), 16) if m.group(1) else int(m.group(2), 8)
        if chr(code).isalnum():
            letters += 1
            if letters >= 2:
                return True
    return False


class _Rewriter:
    def __init__(self):
        self.vars: dict[str, str] = {}
        self.loop_vars: set[str] = set()
        self.techniques: dict[str, dict] = {}

    def note(self, how: str, before: str, after: str):
        t = self.techniques.setdefault(how, {"how": how, "count": 0, "examples": []})
        t["count"] += 1
        if len(t["examples"]) < MAX_EXAMPLES:
            t["examples"].append({"before": before.strip()[:200], "after": after.strip()[:200]})

    # ---------------------------------------------------------------- variables
    def _subst(self, s: str) -> str:
        def rep(m):
            name = m.group(1) or m.group(4)
            if name in self.loop_vars or name not in self.vars:
                return m.group()
            v = self.vars[name]
            if m.group(2) is not None:                     # ${NAME:offset:length}
                off = int(m.group(2))
                v = v[off:] if off >= 0 else v[off:]
                if m.group(3) is not None:
                    v = v[:int(m.group(3))]
            return v
        return _VAR_REF.sub(rep, s)

    def variables(self, text: str) -> str:
        out_lines, work = [], 0
        for line in text.split("\n"):
            if work > MAX_WORK:
                out_lines.append(line)
                continue
            m = re.match(r"\s*for\s+([A-Za-z_]\w*)\s+in\b", line)
            if m:
                self.loop_vars.add(m.group(1))
            if "$" not in line and "=" not in line:
                out_lines.append(line)
                continue
            pieces = []
            for stmt in _split_statements(line):
                body = stmt.rstrip(";|& \t")
                tail = stmt[len(body):]
                am = _ASSIGN.match(body)
                if am and "$(" not in am.group(3) and "`" not in am.group(3) and not am.group(3).startswith("("):
                    name, plus, raw = am.groups()
                    value = _strip_quotes(self._subst(raw))[:MAX_VALUE]
                    work += len(value) + len(raw)
                    if name not in self.loop_vars and (name in self.vars or len(self.vars) < MAX_VARS):
                        self.vars[name] = (self.vars.get(name, "") + value)[:MAX_VALUE] if plus else value
                    pieces.append(stmt)                    # the assignment itself is kept so the reader sees it
                    continue
                new = self._subst(body)
                work += len(new)
                if new != body:
                    self.note("variables joined", body, new)
                pieces.append(new + tail)
            out_lines.append("".join(pieces))
        return "\n".join(out_lines)

    # ---------------------------------------------------------------- decoders
    def decoders(self, text: str) -> str:
        def inline(how, whole, decoded: bytes, runner: str = ""):
            if not _readable(decoded):
                kind = ("Linux program" if decoded[:4] == b"\x7fELF" else
                        "gzip data" if decoded[:2] == b"\x1f\x8b" else "binary data")
                new = f": '[{how}-encoded {kind}, {len(decoded)} bytes]'"
            else:
                new = decoded.decode("utf-8").strip("\n")
                if not runner:                             # decoded text that is only printed stays a printed string
                    new = "echo '" + new.replace("'", "'\\''") + "'"
            self.note(how + (" then run" if runner else ""), whole, new)
            return new

        run = r"(?:\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?P<run>(?:ba|da|z|k)?sh)\b(?:\s+-s)?)?"
        q = r"(?P<q>['\"]?)"

        def b64_pipe(m):
            data = _b64(m.group("data"))
            return inline("base64", m.group(), data, m.group("run") or "") if data else m.group()

        def wrapped(m):                                    # eval "$(echo X | base64 -d)", sh -c "$(...)"
            inner = m.group("inner")
            data = _b64(m.group("data"))
            if not data:
                return m.group()
            return inline("base64", m.group(), data, "eval")
        text = re.sub(r"(?:eval|(?:ba)?sh\s+-c)\s+[\"']?\$\((?P<inner>\s*(?:echo|printf)\s+(?:-[neE]+\s+)?" + q +
                      r"(?P<data>[A-Za-z0-9+/=]{8,})(?P=q)\s*\|\s*base64\s+(?:-d|--decode|-D)\s*)\)[\"']?", wrapped, text)

        text = re.sub(r"(?:echo|printf)\s+(?:-[neE]+\s+)?" + q + r"(?P<data>[A-Za-z0-9+/=]{8,})(?P=q)\s*\|\s*"
                      r"(?:/usr/bin/)?base64\s+(?:-d|--decode|-D|-di)\b\s*" + run, b64_pipe, text)
        text = re.sub(r"(?:/usr/bin/)?base64\s+(?:-d|--decode|-D)\s*<<<\s*" + q + r"(?P<data>[A-Za-z0-9+/=]{8,})(?P=q)\s*" + run,
                      b64_pipe, text)

        def hexpipe(m):
            try:
                data = bytes.fromhex(m.group("data"))
            except ValueError:
                return m.group()
            return inline("hex", m.group(), data, m.group("run") or "")
        text = re.sub(r"(?:echo|printf)\s+(?:-[neE]+\s+)?" + q + r"(?P<data>(?:[0-9a-fA-F]{2}){4,})(?P=q)\s*\|\s*"
                      r"xxd\s+(?:-r\s+-p|-p\s+-r|-rp|-pr|-r\s+-ps)\b\s*" + run, hexpipe, text)

        def rev(m):
            s = m.group("data")[::-1]
            return inline("reversed text", m.group(), s.encode("utf-8", "replace"), m.group("run") or "")
        text = re.sub(r"(?:echo|printf)\s+(?:-[neE]+\s+)?(?P<qq>['\"])(?P<data>[^'\"\n]{4,})(?P=qq)\s*\|\s*rev\b\s*" + run, rev, text)
        text = re.sub(r"\brev\s*<<<\s*(?P<qq>['\"])(?P<data>[^'\"\n]{4,})(?P=qq)\s*" + run, rev, text)

        def rot13(m):
            s = codecs.decode(m.group("data"), "rot13")
            return inline("ROT13", m.group(), s.encode("utf-8", "replace"), m.group("run") or "")
        text = re.sub(r"(?:echo|printf)\s+(?:-[neE]+\s+)?(?P<qq>['\"])(?P<data>[^'\"\n]{4,})(?P=qq)\s*\|\s*"
                      r"tr\s+['\"]?(?:A-Za-z|a-zA-Z)['\"]?\s+['\"]?(?:N-ZA-Mn-za-m|n-za-mN-ZA-M)['\"]?\s*" + run, rot13, text)

        def escapes(m):
            s = _unescape(m.group("data"))
            if s is None or s == m.group("data"):
                return m.group()
            new = m.group("pre") + "'" + s.replace("'", "'\\''") + "'"
            if _hides_text(m.group("data")):
                self.note("escaped characters", m.group(), new)
            return new
        text = re.sub(r"(?P<pre>\b(?:printf|echo\s+-[neE]*e[neE]*)\s+)(?P<qq>['\"])(?P<data>(?:(?!(?P=qq))[^\n]){0,4000}?\\(?:x[0-9a-fA-F]|[0-7]{3})(?:(?!(?P=qq))[^\n]){0,4000}?)(?P=qq)",
                      escapes, text)

        def printed(m):                                   # printf 'wget ...' | sh runs the printed text
            body = m.group("data")
            if "\\" in body or "$" in body:
                return m.group()
            new = body.replace("'\\''", "'")
            self.note("printed text then run", m.group(), new)
            return new
        text = re.sub(r"\b(?:printf|echo)\s+(?:-[neE]+\s+)?'(?P<data>[^'\n]{1,4000})'\s*\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|da)?sh\b",
                      printed, text)

        def ansi_c(m):                                    # $'\x77\x67\x65\x74' -> wget
            s = _unescape(m.group("data"))
            if s is None:
                return m.group()
            new = "'" + s.replace("'", "'\\''") + "'" if re.search(r"[\s;|&<>]", s) else s
            if _hides_text(m.group("data")):
                self.note("escaped characters", m.group(), new)
            return new
        text = re.sub(r"\$'(?P<data>(?:[^'\\\n]|\\.){1,4000})'", ansi_c, text)
        return text

    # ---------------------------------------------------------------- small tricks
    def tricks(self, text: str) -> str:
        def ifs(m):
            self.note("${IFS} used as a space", m.group(0), "(a space)")
            return " "
        # OIFS=${IFS} / OIFS="$IFS" saves the separator before changing it; that is not a space in disguise.
        text = re.sub(r"(?<!=)(?<!=\")(?:\$\{IFS\}|\$IFS\b(?:\$9|\$\{9\})?)", ifs, text)

        def empty_vars(m):
            self.note("empty values inserted into words", m.group(0), m.group(1) + m.group(2))
            return m.group(1) + m.group(2)
        text = re.sub(r"(\w)(?:\$@|\$\*|\$\{[@*]\}|\$\(\))+(\w)", empty_vars, text)

        def glued(m):
            joined = m.group().replace("'", "").replace('"', "")
            if joined == m.group() or not re.search(r"\w['\"]|['\"]\w", m.group()):
                return m.group()
            parts = re.findall(r"'[^']*'|\"[^\"]*\"|[^'\"]+", m.group())
            if len(parts) < 2:
                return m.group()
            if re.search(r"\w['\"]+\w", m.group()):        # w'g'et hides a word; "/usr/bin"/x or -d'.' is just quoting
                self.note("quotes inside words", m.group(), joined)
            return joined
        # One unquoted run, then quoted runs each followed by an optional unquoted run. Two unquoted runs can never sit
        # side by side, so a long word followed by a quote cannot be split every possible way (that backtracking took
        # minutes on a 30-character word). A match starts only at the beginning of a word, so a long dotted word is
        # read once rather than once per letter.
        text = re.sub(r"(?<![\w./:'\"$\\=-])[\w./:-]*(?:(?:'[\w./:-]*'|\"[\w./:-]*\")[\w./:-]*)+(?![\w'\"])", glued, text)

        def backslashed(m):
            plain = m.group().replace("\\", "")
            if plain.lower() not in _KNOWN_CMDS:
                return m.group()
            self.note("backslashes inside command names", m.group(), plain)
            return plain
        text = re.sub(r"(?<![\w\\])(?:\\?[A-Za-z]){2,10}(?![\w\\])", lambda m: backslashed(m) if "\\" in m.group() else m.group(), text)
        return text

    # ---------------------------------------------------------------- loops
    def loops(self, text: str) -> str:
        lines = text.split("\n")
        out, i = [], 0
        while i < len(lines):
            line = lines[i]
            m = re.match(r"(\s*)for\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*(?:;\s*do\b\s*(.*))?$", line)
            if not m:
                out.append(line)
                i += 1
                continue
            indent, var, items_raw, rest = m.groups()
            body, j, depth = [], i + 1, 1
            if rest is not None:
                one = re.match(r"(.*?);?\s*\bdone\b\s*;?\s*(.*)$", rest)
                if one and not re.search(r"\bfor\b", one.group(1)):
                    body, j, depth, after = [one.group(1)], i + 1, 0, one.group(2)
                else:
                    body = [rest] if rest.strip() else []
            else:
                if j < len(lines) and re.match(r"\s*do\b", lines[j]):
                    tail = re.sub(r"^\s*do\b\s*", "", lines[j])
                    if tail.strip():
                        body.append(tail)
                    j += 1
            if depth:
                after = ""
                while j < len(lines) and len(body) < 400:
                    ln = lines[j]
                    if re.match(r"\s*for\b", ln):
                        depth += 1
                    if re.match(r"\s*done\b", ln):
                        depth -= 1
                        if depth == 0:
                            after = re.sub(r"^\s*done\b\s*;?", "", ln)
                            j += 1
                            break
                    body.append(ln)
                    j += 1
                if depth:                                   # no matching done: leave it alone
                    out.append(line)
                    i += 1
                    continue
            items = _strip_quotes_list(items_raw)
            if not items or len(items) > MAX_LOOP_ITEMS or any(re.search(r"[$`*?(]", x) for x in items):
                out.extend([line] + lines[i + 1:j])
                i = j
                continue
            ref = re.compile(r"\$\{" + var + r"\}|\$" + var + r"\b")
            expanded = [f"{indent}# for {var} in {' '.join(items)} (loop written out by LanPulse)"]
            for it in items:
                expanded.extend(indent + ref.sub(lambda _m, v=it: v, b.strip()) for b in body if b.strip())
            if after.strip():
                expanded.append(indent + after.strip())
            self.note("loop written out for each value", "\n".join([line] + lines[i + 1:j])[:200], "\n".join(expanded[:4]))
            out.extend(expanded)
            i = j
        return "\n".join(out)


def _strip_quotes_list(raw: str) -> list[str]:
    return [_strip_quotes(x) for x in re.findall(r"'[^']*'|\"[^\"]*\"|\S+", raw)]


# -------------------------------------------------------------------- what it downloads
def _host_path(arg: str) -> str:
    """A download argument as a URL: wget accepts 1.2.3.4/x without a scheme."""
    arg = arg.strip("'\"")
    if re.match(r"(?:https?|ftp|tftp)://", arg, re.I):
        return arg
    if re.match(r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/\S*$|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?::\d+)?/\S*$", arg, re.I):
        return "http://" + arg
    return ""


def downloads(text: str) -> list[dict]:
    """Every file the script fetches, with the tool, the URL and the name it saves the file under."""
    out, seen = [], set()

    def add(tool, url, line, saved=""):
        url = url.rstrip(";,)'\"")
        if not url or (tool, url, saved) in seen or len(out) >= MAX_DOWNLOADS:
            return
        seen.add((tool, url, saved))
        name = url.rstrip("/").rsplit("/", 1)[-1] if "/" in url else ""
        out.append({"tool": tool, "url": url, "line": line, "saved_as": saved[:120],
                    "arch": arch_of(saved) or arch_of(name)})

    for n, line in enumerate(text.split("\n"), 1):
        for stmt in _split_statements(line):
            words = _strip_quotes_list(stmt.rstrip(";|& "))
            if not words:
                continue
            while words and words[0] in ("busybox", "/bin/busybox", "sudo", "nohup", "exec", "command"):
                words = words[1:]
            if not words:
                continue
            cmd = words[0].rsplit("/", 1)[-1].lower()
            args = words[1:]
            if cmd in ("wget", "curl"):
                saved = ""
                for k, a in enumerate(args):
                    if a in ("-O", "-o", "--output", "--output-document") and k + 1 < len(args) \
                            and not _host_path(args[k + 1]):
                        saved = args[k + 1]
                    elif a.startswith("--output-document=") or a.startswith("--output="):
                        saved = a.split("=", 1)[1]
                for a in args:
                    url = _host_path(a)
                    if url:
                        add(cmd, url, n, saved)
            elif cmd == "tftp":
                remote = local = host = ""
                port = ""
                k = 0
                while k < len(args):
                    a = args[k]
                    if a in ("-r", "-l") and k + 1 < len(args):
                        if a == "-r":
                            remote = args[k + 1]
                        else:
                            local = args[k + 1]
                        k += 2
                        continue
                    if a == "-c" and k + 2 < len(args) and args[k + 1] == "get":
                        remote = args[k + 2]
                        k += 3
                        continue
                    if not a.startswith("-"):
                        if not host:
                            host = a
                        elif a.isdigit():
                            port = a
                    k += 1
                if host and remote:
                    add("tftp", f"tftp://{host}{':' + port if port and port != '69' else ''}/{remote.lstrip('/')}", n,
                        local or remote)
            elif cmd == "ftpget":
                pos, k, port = [], 0, ""
                while k < len(args):
                    if args[k] in ("-u", "-p", "-P") and k + 1 < len(args):
                        if args[k] == "-P":
                            port = args[k + 1]
                        k += 2
                        continue
                    if not args[k].startswith("-"):
                        pos.append(args[k])
                    k += 1
                if len(pos) >= 2:
                    host, local = pos[0], pos[1]
                    remote = pos[2] if len(pos) > 2 else local
                    add("ftpget", f"ftp://{host}{':' + port if port and port != '21' else ''}/{remote.lstrip('/')}", n, local)
        dev = re.search(r"/dev/tcp/([\w.-]+)/(\d{1,5})", line)
        get = re.search(r"\bGET\s+(/\S*)", line)
        if dev and get:
            port = "" if dev.group(2) == "80" else ":" + dev.group(2)
            add("/dev/tcp", f"http://{dev.group(1)}{port}{get.group(1)}", n)
    return out


def arch_of(name: str) -> str:
    """The processor a file name says it is built for ("bot.arm7" -> "ARMv7"), or ""."""
    name = (name or "").rsplit("/", 1)[-1].lower()
    if not name:
        return ""
    if name in ARCHES:
        return ARCHES[name]
    m = re.search(r"[._-](" + _ARCH_ALT + r")$", name, re.I)
    return ARCHES.get(m.group(1).lower(), "") if m else ""


def arch_binaries(text: str, dl: list[dict]) -> list[dict]:
    """Program names that carry a processor in their name (mirai.arm7, sora.mips, bins/x86_64), from the downloads
    and from the rest of the script."""
    found: dict[str, dict] = {}
    for d in dl:
        for nm in (d["url"].rstrip("/").rsplit("/", 1)[-1], d["saved_as"].rsplit("/", 1)[-1]):
            a = arch_of(nm)
            if a and nm not in found:
                found[nm] = {"name": nm[:80], "arch": a, "source": "download"}
    for m in RE_ARCH_NAME.finditer(text):
        nm = m.group(1).strip("._-")
        if nm.lower() in ARCHES and text[m.start() - 1:m.start()] != "/":
            continue                                       # a bare word such as "arm" is a file name only as bins/arm
        a = arch_of(nm)
        if a and nm not in found and len(found) < 80:
            found[nm] = {"name": nm[:80], "arch": a, "source": "script text"}
    return list(found.values())


# -------------------------------------------------------------------- the whole job
def deobfuscate(text: str) -> dict:
    """The script rewritten the way the shell would read it, the techniques that were undone (with before and after
    examples), the downloads and the per-architecture program names. Never runs anything."""
    text = (text or "")[:MAX_INPUT].replace("\r\n", "\n")
    rw = _Rewriter()
    cur = text
    passes = 0
    for passes in range(1, MAX_PASSES + 1):
        before = cur
        cur = rw.tricks(cur)
        cur = rw.variables(cur)
        cur = rw.loops(cur)
        cur = rw.decoders(cur)
        rw.vars.clear()                                    # each pass reads the assignments again in order
        if len(cur) > MAX_OUTPUT:
            cur = cur[:MAX_OUTPUT]
            break
        if cur == before:
            break
    dl = downloads(cur)
    return {"changed": cur != text, "passes": passes, "text": cur,
            "techniques": sorted(rw.techniques.values(), key=lambda t: -t["count"]),
            "downloads": dl, "arch_binaries": arch_binaries(cur, dl)}
