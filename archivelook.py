# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Opening captured archives (zip, tar, gzip, bzip2, xz and their combinations) so each file inside can be analysed.

SAFETY: everything happens in memory. Nothing is written to disk, so a member named ../../etc/cron.d/x can't land
anywhere, and nothing inside is run. An archive can claim anything about itself, so none of its own size fields are
trusted: every decompression is asked for at most the bytes still allowed, and unpacking stops at a fixed number of
members, a fixed total size, a fixed nesting depth and a time limit. A zip bomb therefore costs at most MAX_TOTAL
bytes of memory and MAX_SECONDS of time, and is reported as one.
"""
from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import re
import tarfile
import time
import zipfile
import zlib

MAX_MEMBERS = 200              # files listed across all levels
MAX_MEMBER = 20 * 1024 * 1024  # largest single file unpacked (same as the largest capture kept)
MAX_TOTAL = 64 * 1024 * 1024   # all unpacked bytes together, across all levels
MAX_DEPTH = 3                  # an archive inside an archive inside an archive
MAX_SECONDS = 15
MAX_RATIO = 200                # more than this many unpacked bytes per packed byte is called a likely bomb
CHUNK = 256 * 1024


class _Budget:
    def __init__(self):
        self.left = MAX_TOTAL
        self.members = 0
        self.deadline = time.monotonic() + MAX_SECONDS
        self.notes: list[str] = []
        self.bomb = False
        self.stopped = ""

    def stop(self, why: str):
        if not self.stopped:
            self.stopped = why
            self.notes.append(why)

    def out_of_time(self) -> bool:
        if time.monotonic() > self.deadline:
            self.stop(f"Unpacking stopped after {MAX_SECONDS} seconds; the rest of the archive was not opened.")
            return True
        return False


def kind(data: bytes) -> str:
    """Which container this is, from its first bytes: zip, tar, gzip, bzip2, xz, or ""."""
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:3] == b"BZh":
        return "bzip2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if data[257:262] == b"ustar":
        return "tar"
    return ""


def _clean_name(name: str) -> str:
    """A member name made safe to show: printable characters only, short."""
    name = "".join(c if c.isprintable() and c not in "\r\n\t" else "?" for c in str(name))
    return name[:200] or "(no name)"


def _decompress(fmt: str, data: bytes, limit: int) -> tuple[bytes, bool, str, int, str]:
    """Decompress complete, concatenated streams up to limit bytes.
    Returns (bytes, cut_short, error, packed bytes used, warning).

    A stream that stops before its format's end marker, is damaged partway, or is followed by bytes that are
    not another stream still gives back what could be unpacked, with a warning, so the caller can analyse it
    and mark it as partial. Captured downloads are often cut off; the beginning of a payload is still evidence.
    error is set only when nothing at all could be unpacked.
    """
    magic = {"gzip": b"\x1f\x8b", "bzip2": b"BZh", "xz": b"\xfd7zXZ\x00"}[fmt]
    out = bytearray()
    pending = data
    used = 0

    def partial(why: str):
        if out:
            return bytes(out), False, "", used, why
        return b"", False, why, used, ""

    while pending:
        if not pending.startswith(magic):
            # Gzip permits zero padding after its final member. Other trailing bytes are not another stream:
            # keep what was unpacked and say the rest was left alone.
            if fmt == "gzip" and not pending.strip(b"\x00"):
                used += len(pending)
                break
            return bytes(out), False, "", used, \
                f"has {len(pending):,} bytes of trailing data after the compressed data; those were not unpacked"
        try:
            if fmt == "gzip":
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                part = d.decompress(pending, limit + 1 - len(out))
            elif fmt == "bzip2":
                d = bz2.BZ2Decompressor()
                part = d.decompress(pending, max_length=limit + 1 - len(out))
            else:
                d = lzma.LZMADecompressor()
                part = d.decompress(pending, max_length=limit + 1 - len(out))
        except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as e:
            return partial(f"could not be decompressed past byte {used:,} ({str(e)[:80]})" if out
                           else f"could not be decompressed ({str(e)[:80]})")
        out.extend(part)
        consumed = len(pending) - len(getattr(d, "unused_data", b"")) - len(getattr(d, "unconsumed_tail", b""))
        if len(out) > limit:
            used += max(0, consumed)
            return bytes(out[:limit]), True, "", used, ""
        if not d.eof:
            used += max(0, consumed)
            return partial("is incomplete (the compressed data stops early)")
        unused = d.unused_data
        used += len(pending) - len(unused)
        pending = unused
    return bytes(out), False, "", used, ""


def _gzip_name(data: bytes) -> str:
    """The original file name a gzip header may carry."""
    if len(data) < 10 or not data[3] & 0x08:
        return ""
    p = 10
    if data[3] & 0x04 and len(data) >= 12:
        p += 2 + int.from_bytes(data[10:12], "little")
    end = data.find(b"\x00", p, p + 256)
    return data[p:end].decode("latin-1") if end > p else ""


def _read_capped(fileobj, limit: int) -> tuple[bytes, bool]:
    """Read at most limit bytes from an archive member, in chunks; never trusts the size the archive claims."""
    parts, total = [], 0
    while total <= limit:
        chunk = fileobj.read(min(CHUNK, limit + 1 - total))
        if not chunk:
            break
        parts.append(chunk)
        total += len(chunk)
    data = b"".join(parts)
    return data[:limit], len(data) > limit


def unpack(data: bytes) -> dict:
    """Open an archive and everything nested in it. Returns
    {format, members: [{path, size, packed, sha256, truncated, note, depth}], files: [(path, bytes)], total,
     ratio, bomb, notes}. "files" holds the unpacked bytes of each member that is not itself an archive (nested
    archives are opened in place, up to MAX_DEPTH). The caller analyses those bytes; nothing here runs them."""
    b = _Budget()
    members: list[dict] = []
    files: list[tuple[str, bytes]] = []
    fmt = kind(data)
    if not fmt:
        return {"format": "", "members": [], "files": [], "total": 0, "ratio": 0, "bomb": False,
                "notes": ["Not an archive LanPulse can open."]}

    def member(path: str, blob: bytes, packed: int, truncated: bool, depth: int, note: str = "",
               partial: bool = False):
        if b.members >= MAX_MEMBERS:
            b.stop(f"Only the first {MAX_MEMBERS} files were listed.")
            return
        b.members += 1
        inner = kind(blob)
        row = {"path": path, "size": len(blob), "packed": packed, "sha256": hashlib.sha256(blob).hexdigest(),
               "truncated": truncated or partial, "partial": partial, "note": note, "depth": depth,
               "container": inner}
        members.append(row)
        if truncated:
            row["note"] = (note + " " if note else "") + "Cut short at the size limit, so only the beginning was analysed."
        if inner and not truncated and not partial:
            if depth >= MAX_DEPTH:
                row["note"] = (row["note"] + " " if row["note"] else "") + \
                    f"Another archive, nested deeper than {MAX_DEPTH} levels; not opened."
                files.append((path, blob))
            else:
                walk(blob, path, depth + 1)
        else:
            files.append((path, blob))

    def walk(blob: bytes, where: str, depth: int):
        if b.stopped or b.out_of_time():
            return
        f = kind(blob)
        if f in ("gzip", "bzip2", "xz"):
            limit = min(MAX_MEMBER, b.left)
            out, cut, err, used, warn = _decompress(f, blob, limit)
            if err:
                b.notes.append(f"{where or 'The file'} {err}.")
                return
            if warn:
                b.notes.append(f"{where or 'The file'} {warn}. The {len(out):,} bytes that could be unpacked "
                               "were analysed as a partial file.")
            b.left -= len(out)
            if cut:
                b.bomb = b.bomb or len(out) > MAX_RATIO * max(1, used)
                b.notes.append(f"{where or 'The file'} unpacks to more than {len(out):,} bytes; only that much was read.")
                if b.left <= 0:
                    b.stop(f"The unpacked size limit ({MAX_TOTAL // (1024 * 1024)} MB) was reached.")
            name = _gzip_name(blob) if f == "gzip" else ""
            inner_path = (where + "/" if where else "") + (name or {"gzip": "(gunzipped)", "bzip2": "(bunzipped)",
                                                                   "xz": "(unxz)"}[f])
            if kind(out) == "tar" and not cut and not warn:
                walk(out, where, depth)                    # .tar.gz: list the tar's own files, not the tar itself
            else:
                member(_clean_name(inner_path), out, len(blob), cut, depth,
                       note="Partial: only what could be unpacked was analysed." if warn else "", partial=bool(warn))
        elif f == "tar":
            try:
                tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:")
            except (tarfile.TarError, OSError, EOFError, ValueError) as e:
                b.notes.append(f"{where or 'The tar archive'} could not be read ({str(e)[:80]}).")
                return
            with tf:
                while not b.stopped and not b.out_of_time():
                    try:
                        info = tf.next()
                    except (tarfile.TarError, OSError, EOFError, ValueError) as e:
                        b.notes.append(f"{where or 'The tar archive'} is damaged after {b.members} files ({str(e)[:60]}).")
                        break
                    if info is None:
                        break
                    path = _clean_name((where + "/" if where else "") + info.name)
                    if not info.isreg():
                        if info.issym() or info.islnk():
                            b.notes.append(f"{path} is a link to {_clean_name(info.linkname)[:80]}; links are listed, not followed.")
                        continue
                    if b.left <= 0:
                        b.stop(f"The unpacked size limit ({MAX_TOTAL // (1024 * 1024)} MB) was reached.")
                        break
                    fo = tf.extractfile(info)
                    if fo is None:
                        continue
                    out, cut = _read_capped(fo, min(MAX_MEMBER, b.left))
                    b.left -= len(out)
                    member(path, out, info.size, cut, depth)
        elif f == "zip":
            try:
                zf = zipfile.ZipFile(io.BytesIO(blob))
                infos = zf.infolist()
            except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError, EOFError) as e:
                b.notes.append(f"{where or 'The zip archive'} could not be read ({str(e)[:80]}).")
                return
            seen_offsets: set[int] = set()
            with zf:
                for info in infos:
                    if b.stopped or b.out_of_time():
                        break
                    if info.is_dir():
                        continue
                    path = _clean_name((where + "/" if where else "") + info.filename)
                    if info.header_offset in seen_offsets:  # many entries pointing at one compressed block: a known bomb trick
                        b.bomb = True
                        b.stop("Several entries share the same compressed data, a zip bomb trick; stopped there.")
                        break
                    seen_offsets.add(info.header_offset)
                    if info.flag_bits & 0x1:
                        member(path, b"", info.compress_size, False, depth, "Password-protected; not opened.")
                        continue
                    if b.left <= 0:
                        b.stop(f"The unpacked size limit ({MAX_TOTAL // (1024 * 1024)} MB) was reached.")
                        break
                    try:
                        with zf.open(info) as fo:
                            out, cut = _read_capped(fo, min(MAX_MEMBER, b.left))
                    except NotImplementedError:
                        member(path, b"", info.compress_size, False, depth, "Uses a compression method LanPulse can't open.")
                        continue
                    except (zipfile.BadZipFile, zlib.error, OSError, EOFError, ValueError, lzma.LZMAError) as e:
                        b.notes.append(f"{path} is damaged ({str(e)[:60]}).")
                        continue
                    b.left -= len(out)
                    if cut and len(out) > MAX_RATIO * max(1, info.compress_size):
                        b.bomb = True
                    member(path, out, info.compress_size, cut, depth)

    walk(data, "", 1)
    total = sum(m["size"] for m in members)
    ratio = round(total / max(1, len(data)), 1)
    if ratio > MAX_RATIO and total > 1024 * 1024:
        b.bomb = True
    if b.bomb:
        b.notes.insert(0, "This looks like a decompression bomb: it expands far beyond its own size. "
                          "LanPulse stopped at its limits, so only part of it was looked at.")
    return {"format": fmt, "members": members, "files": files, "total": total, "ratio": ratio,
            "bomb": b.bomb, "notes": b.notes[:20]}
