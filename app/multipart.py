"""Dependency-free streaming ``multipart/form-data`` parser.

The standard library's ``email`` parser buffers the whole request body; a
32 MiB archive upload would then cost 32 MiB of RSS.  This parser instead
streams each file part straight to a temporary file in fixed-size chunks and
only keeps small non-file fields in memory.
"""

from __future__ import annotations
import os
import tempfile


class MultipartError(ValueError):
    pass


class _LimitedReader:
    """Buffered reader over the HTTP request stream with one-byte pushback."""

    def __init__(self, rfile, content_length: int, chunk: int = 64 * 1024):
        self.rfile = rfile
        self.left = content_length
        self.chunk = chunk
        self.buf = b""
        self.pos = 0
        self.pushed = None

    def read(self, n: int) -> bytes:
        if self.pushed is not None:
            # Pushed bytes were already counted in ``left`` when first read,
            # so serving them back must not decrement it again.
            data = self.pushed
            if len(data) >= n:
                self.pushed = data[n:] or None
                return data[:n]
            self.pushed = None
            return data + self._read(n - len(data))
        return self._read(n)

    def _read(self, n: int) -> bytes:
        n = min(n, self.left) if self.left is not None else n
        if n <= 0:
            return b""
        if self.pos < len(self.buf):
            data = self.buf[self.pos:self.pos + n]
            self.pos += len(data)
            if len(data) == n:
                return data
            self.buf = b""
            self.pos = 0
            return data + self._fill(n - len(data))
        self.buf = b""
        self.pos = 0
        return self._fill(n)

    def _fill(self, n: int) -> bytes:
        take = min(n, self.chunk, self.left)
        if take <= 0:
            return b""
        data = self.rfile.read(take)
        if not data:
            raise MultipartError("multipart body ended early")
        self.left -= len(data)
        if len(data) > n:
            self.buf = data[n:]
            self.pos = 0
            return data[:n]
        return data

    def unread(self, data: bytes) -> None:
        if data:
            self.pushed = data

    def readline(self, limit: int = 65536) -> bytes:
        out = bytearray()
        while len(out) < limit:
            ch = self.read(1)
            if not ch:
                break
            out += ch
            if ch == b"\n":
                break
        return bytes(out)


def _parse_headers(reader: _LimitedReader) -> dict:
    headers = {}
    while True:
        line = reader.readline()
        if not line:
            raise MultipartError("multipart part headers ended early")
        if line in (b"\r\n", b"\n"):
            return headers
        try:
            text = line.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            raise MultipartError("non-UTF8 multipart header")
        if ":" not in text:
            raise MultipartError("malformed multipart header %r" % text)
        key, value = text.split(":", 1)
        headers[key.strip().lower()] = value.strip()


def _disposition(headers: dict):
    raw = headers.get("content-disposition", "")
    if not raw:
        raise MultipartError("multipart part is missing Content-Disposition")
    params = {}
    parts = [p.strip() for p in raw.split(";")]
    if not parts or parts[0].lower() != "form-data":
        raise MultipartError("only form-data multipart parts are supported")
    for part in parts[1:]:
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        params[key.strip().lower()] = value
    name = params.get("name")
    if not name:
        raise MultipartError("multipart part has no name")
    return name, params.get("filename")


def _stream_part(reader: _LimitedReader, marker: bytes, sink, chunk: int):
    """Pipe one part's bytes into ``sink`` until the boundary marker is hit.

    A part boundary is always ``CRLF--boundary``; requiring the CRLF prefix
    means binary content that happens to contain ``--boundary`` without it
    is streamed verbatim instead of ending the part early.  The matched
    marker is pushed back so the boundary line can be parsed normally.
    """
    token = b"\r\n" + marker
    tail = b""
    guard = len(token) - 1
    while True:
        data = reader.read(chunk)
        if not data:
            raise MultipartError("multipart body ended before boundary")
        combined = tail + data
        idx = combined.find(token)
        if idx >= 0:
            prefix = combined[:idx]
            if prefix:
                sink(prefix)
            reader.unread(combined[idx + 2:])  # keep marker, drop CRLF
            suffix = reader.readline()
            if not suffix.startswith(marker):
                raise MultipartError("lost multipart boundary while streaming part")
            return suffix
        if len(combined) >= guard:
            emit = combined[:-guard]
            tail = combined[-guard:]
        else:
            tail = combined
            continue
        if emit:
            sink(emit)


def parse_multipart(rfile, content_length: int, content_type: str,
                    tmpdir: str, max_field: int = 1 * 1024 * 1024):
    """Parse a multipart body, streaming file parts into ``tmpdir``.

    Returns ``(fields, files)`` where fields maps name -> str and files maps
    name -> {'path', 'filename', 'size'}.
    """
    boundary = None
    for item in (content_type or "").split(";"):
        item = item.strip()
        if item.startswith("boundary="):
            boundary = item[len("boundary="):].strip().strip('"')
    if not boundary:
        raise MultipartError("multipart request has no boundary")
    marker = b"--" + boundary.encode("latin-1")
    reader = _LimitedReader(rfile, content_length)

    # Preamble (normally empty): read up to the first boundary line.
    while True:
        line = reader.readline()
        if not line:
            raise MultipartError("multipart body contains no boundary")
        if line.rstrip(b"\r\n") == marker:
            break

    fields, files = {}, {}
    while True:
        headers = _parse_headers(reader)
        name, filename = _disposition(headers)
        if filename is not None:
            safe = os.path.basename(filename) or "upload.bin"
            dest = os.path.join(tmpdir, "part-%s" % name)
            size = 0
            with open(dest, "wb") as out:
                def sink(chunk, out=out):
                    nonlocal size
                    out.write(chunk)
                    size += len(chunk)
                suffix = _stream_part(reader, marker, sink, 64 * 1024)
            files[name] = {"path": dest, "filename": safe, "size": size}
        else:
            buf = bytearray()

            def sink(chunk, buf=buf):
                buf.extend(chunk)
                if len(buf) > max_field:
                    raise MultipartError("multipart field %r exceeds %d bytes"
                                         % (name, max_field))
            suffix = _stream_part(reader, marker, sink, 64 * 1024)
            fields[name] = bytes(buf).decode("utf-8", "replace")
        stripped = suffix.rstrip(b"\r\n")
        if stripped == marker + b"--":
            return fields, files
        if stripped != marker:
            raise MultipartError("malformed multipart boundary line %r" % suffix)
