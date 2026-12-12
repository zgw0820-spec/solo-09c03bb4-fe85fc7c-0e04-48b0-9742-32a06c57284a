"""Streaming GNU ``ar`` static-library parser.

A GNU ar archive is a flat sequence of 60-byte member headers followed by
the member data (padded to an even length).  Names longer than 15 bytes are
stored in a special ``//`` long-name table and referenced from the header's
name field as ``/OFFSET``.  Duplicate member names are allowed: members are
identified by their archive ordinal, never by name.

Only the headers and the (small) long-name table are held in memory; member
bytes are reached later with pread against the archive file, so a library
containing a 32 MiB object never pushes those bytes into RSS.

Every structural defect is raised as an :class:`app.elf.PackError` whose
``offset`` is the byte position *inside the archive* of the offending bytes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from . import elf as E

AR_MAGIC = b"!<arch>\n"
HEADER_SIZE = 60
MAX_MEMBERS = 12
MAX_LONGTAB = 1 * 1024 * 1024


@dataclass(slots=True)
class ArMember:
    index: int          # 0-based ordinal among regular object members
    ordinal: int        # 1-based display ordinal (index + 1)
    name: str           # resolved member file name
    header_offset: int  # archive-relative offset of this member's header
    data_offset: int    # archive-relative offset of the member data
    size: int           # member data length (excludes the ar padding byte)
    padded: bool        # whether a padding byte follows the data


def _ar_error(reason, offset, kind="bad_archive"):
    return E.PackError(reason, offset=offset, module="<archive>", kind=kind)


def _decode_name(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace")
    return text.rstrip()


def _read_long_names(fh, offset: int, size: int, file_size: int) -> bytes:
    if size > MAX_LONGTAB:
        raise _ar_error(
            "GNU long name table is %d bytes, larger than the 1 MiB limit" % size,
            offset,
            kind="longtab_too_large",
        )
    if offset + size > file_size:
        raise _ar_error(
            "truncated archive: long name table ends at 0x%x, file size is 0x%x"
            % (offset + size, file_size),
            offset,
            kind="truncated",
        )
    return os.pread(fh.fileno(), size, offset)


def _resolve_long_name(longtab: bytes, ref: int, header_offset: int) -> str:
    if ref >= len(longtab):
        raise _ar_error(
            "long name reference /%d is outside the long name table "
            "(table size %d)" % (ref, len(longtab)),
            header_offset,
            kind="long_name_oob",
        )
    end = longtab.find(b"/", ref)
    if end < 0:
        end = longtab.find(b"\n", ref)
    if end < 0:
        end = len(longtab)
    raw = longtab[ref:end]
    if not raw:
        raise _ar_error(
            "long name reference /%d resolves to an empty name" % ref,
            header_offset,
            kind="bad_member_name",
        )
    if b"\x00" in raw:
        raw = raw[: raw.index(b"\x00")]
    return _decode_name(raw)


def _is_special(name: str) -> bool:
    # GNU symbol tables (/ and /SYM64/), the GNU long-name table (//) and
    # the BSD/thin variants are never selectable object members.
    return name in ("/", "//", "/SYM64/") or name.startswith("/SYM64/")


def parse_archive(path: str) -> list[ArMember]:
    """Return the regular object members of the GNU ar archive at ``path``.

    Raises :class:`PackError` with an archive-relative offset on any
    structural problem.
    """
    size = os.path.getsize(path)
    if size < len(AR_MAGIC):
        raise _ar_error(
            "file is too short to be an ar archive (missing %r magic)"
            % AR_MAGIC.decode(),
            0,
            kind="bad_magic",
        )
    with open(path, "rb") as fh:
        fd = fh.fileno()
        magic = fh.read(len(AR_MAGIC))
        if magic != AR_MAGIC:
            raise _ar_error(
                "bad ar magic %r (expected %r)" % (magic, AR_MAGIC),
                0,
                kind="bad_magic",
            )
        pos = len(AR_MAGIC)
        longtab = b""
        members: list[ArMember] = []
        while pos < size:
            header_offset = pos
            if pos + HEADER_SIZE > size:
                raise _ar_error(
                    "truncated archive: member header at 0x%x needs %d bytes "
                    "but only %d remain" % (pos, HEADER_SIZE, size - pos),
                    header_offset,
                    kind="truncated",
                )
            header = os.pread(fd, HEADER_SIZE, pos)
            if header[58:60] != b"`\n":
                raise _ar_error(
                    "bad member header ending %r at offset 0x%x (expected "
                    "magic '`\\n')" % (header[58:60], header_offset),
                    header_offset + 58,
                    kind="bad_header",
                )
            name_field = header[0:16]
            try:
                member_size = int(header[48:58].decode("ascii"))
            except ValueError:
                raise _ar_error(
                    "member size field %r is not a decimal number"
                    % header[48:58],
                    header_offset + 48,
                    kind="bad_header",
                )
            if member_size < 0:
                raise _ar_error(
                    "member size %d is negative" % member_size,
                    header_offset + 48,
                    kind="bad_header",
                )
            data_offset = header_offset + HEADER_SIZE
            data_end = data_offset + member_size
            if data_end > size:
                raise _ar_error(
                    "truncated archive: member data ends at 0x%x but the "
                    "file is only 0x%x bytes" % (data_end, size),
                    data_offset,
                    kind="truncated",
                )
            raw_name = name_field.decode("ascii", "replace").rstrip()
            if raw_name == "//":
                longtab = _read_long_names(fh, data_offset, member_size, size)
            elif raw_name and raw_name[0] == "/" and raw_name != "/":
                # GNU long-name reference "/OFFSET" (decimal).  Reject the
                # BSD "#SIZE" convention explicitly rather than misreading it.
                if raw_name.startswith("/#"):
                    raise _ar_error(
                        "BSD-style long name reference %r is not supported "
                        "(only GNU ar archives)" % raw_name,
                        header_offset,
                        kind="unsupported_archive",
                    )
                try:
                    ref = int(raw_name[1:])
                except ValueError:
                    raise _ar_error(
                        "long name reference %r is not a decimal offset"
                        % raw_name,
                        header_offset,
                        kind="bad_member_name",
                    )
                if ref < 0 or ref >= len(longtab):
                    raise _ar_error(
                        "long name reference /%d is outside the long name "
                        "table (table size %d)" % (ref, len(longtab)),
                        header_offset,
                        kind="long_name_oob",
                    )
                name = _resolve_long_name(longtab, ref, header_offset)
            else:
                # Short names are stored as "name/" and space padded.
                stripped = raw_name.rstrip()
                if stripped.endswith("/"):
                    stripped = stripped[:-1]
                name = stripped
            padded = member_size % 2 == 1
            pos = data_end + (1 if padded else 0)
            if pos > size:
                raise _ar_error(
                    "truncated archive: missing padding byte after member "
                    "ending at 0x%x" % data_end,
                    data_end,
                    kind="truncated",
                )
            if not name or _is_special(name):
                continue
            members.append(
                ArMember(
                    index=len(members),
                    ordinal=len(members) + 1,
                    name=name,
                    header_offset=header_offset,
                    data_offset=data_offset,
                    size=member_size,
                    padded=padded,
                )
            )
            if len(members) > MAX_MEMBERS:
                raise _ar_error(
                    "archive contains more than %d object members (%d found)"
                    % (MAX_MEMBERS, len(members)),
                    header_offset,
                    kind="too_many_members",
                )
    if not members:
        raise _ar_error(
            "archive contains no selectable object members",
            len(AR_MAGIC),
            kind="empty_archive",
        )
    return members


def load_member_modules(path: str, members: list[ArMember], id_prefix: str):
    """Parse the ELF metadata of every member through an archive slice.

    The returned :class:`app.elf.Module` objects keep ``base``/``slice_length``
    so later reads stay inside the member.  ELF validation errors are
    translated to archive-relative offsets.
    """
    modules = []
    for member in members:
        mid = "%s:%d" % (id_prefix, member.index)
        try:
            mod = E.load_slice(
                path, mid, member.name, member.data_offset, member.size
            )
        except E.PackError as exc:
            offset = None
            if exc.offset is not None:
                offset = member.data_offset + exc.offset
            raise _ar_error(
                "archive member #%d %r is invalid: %s"
                % (member.ordinal, member.name, exc.reason),
                offset,
                kind="bad_member",
            )
        modules.append(mod)
    return modules


def extract_member(path: str, member: ArMember, dest: str) -> None:
    """Copy one member's bytes to ``dest`` without holding them all in RAM."""
    left = member.size
    with open(path, "rb") as src, open(dest, "wb") as out:
        fd = src.fileno()
        while left:
            take = min(E.CHUNK, left)
            chunk = os.pread(fd, take, member.data_offset + member.size - left)
            if len(chunk) != take:
                raise _ar_error(
                    "short read while extracting member #%d" % member.ordinal,
                    member.data_offset,
                    kind="truncated",
                )
            out.write(chunk)
            left -= take
