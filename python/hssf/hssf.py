"""Spec-compliant HSSF v1 binary stream/file reader and writer.

Matches DESIGN.md, c/hssf.h, and dart/lib/hssf.dart byte-for-byte.
Zero external dependencies (Python standard library only).
"""

from __future__ import annotations

import re
import struct
import zipfile
import zlib
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence


class HssfRecordIds:
    """Standard reserved and user HSSF v1 record IDs."""

    TIME_SYNC = 1
    CRC_CHECKPOINT = 2
    SUMMARY = 3
    USER_MIN = 16
    USER_MAX = 254


class HssfFormatError(ValueError):
    """Raised when an HSSF v1 header or stream violates the format specification."""


def crc32_update(crc: int, data: bytes | bytearray | memoryview) -> int:
    """CRC-32/ISO-HDLC matching zlib.crc32, c/hssf.h, and dart/lib/hssf.dart."""
    return zlib.crc32(data, crc & 0xFFFFFFFF) & 0xFFFFFFFF


class HssfScalarType(Enum):
    U8 = ("u8", "B", 1)
    I8 = ("i8", "b", 1)
    U16 = ("u16", "H", 2)
    I16 = ("i16", "h", 2)
    U32 = ("u32", "I", 4)
    I32 = ("i32", "i", 4)
    U64 = ("u64", "Q", 8)
    I64 = ("i64", "q", 8)
    F32 = ("f32", "f", 4)
    F64 = ("f64", "d", 8)
    BOOL = ("bool", "?", 1)
    CHAR = ("char", "B", 1)

    def __init__(self, spec_name: str, struct_code: str, byte_size: int) -> None:
        self.spec_name = spec_name
        self.struct_code = struct_code
        self.byte_size = byte_size

    @classmethod
    def parse(cls, raw: str) -> "HssfScalarType":
        for member in cls:
            if member.spec_name == raw:
                return member
        raise HssfFormatError(f'Unknown scalar type "{raw}"')


_IDENT_RE = re.compile(r"^[a-zA-Z0-9_]+$")
_ARRAY_RE = re.compile(r"^([a-zA-Z0-9_]+)\[(\d+)\]$")


@dataclass(frozen=True)
class HssfFieldDef:
    name: str
    scalar: HssfScalarType
    offset: int
    array_length: int | None = None

    @property
    def is_array(self) -> bool:
        return self.array_length is not None

    @property
    def byte_length(self) -> int:
        return self.scalar.byte_size * (self.array_length or 1)

    @property
    def type_spec(self) -> str:
        if self.array_length is not None:
            return f"{self.scalar.spec_name}[{self.array_length}]"
        return self.scalar.spec_name

    def decode(self, payload: bytes | memoryview) -> Any:
        view = memoryview(payload)
        if self.array_length is None:
            raw_val = struct.unpack_from(f"<{self.scalar.struct_code}", view, self.offset)[0]
            if self.scalar is HssfScalarType.CHAR:
                return chr(raw_val)
            return raw_val

        count = self.array_length
        chunk = bytes(view[self.offset : self.offset + self.byte_length])
        if self.scalar is HssfScalarType.CHAR:
            nul = chunk.find(0)
            trimmed = chunk[:nul] if nul >= 0 else chunk
            return trimmed.decode("utf-8", errors="replace")
        if self.scalar is HssfScalarType.U8:
            return chunk
        return list(struct.unpack(f"<{count}{self.scalar.struct_code}", chunk))

    def encode(self, value: Any) -> bytes:
        if self.array_length is None:
            if self.scalar is HssfScalarType.CHAR:
                if isinstance(value, str):
                    if len(value) != 1:
                        raise ValueError(f"char field '{self.name}' expects length 1, got {value!r}")
                    value = ord(value)
                return struct.pack("<B", int(value))
            if self.scalar is HssfScalarType.BOOL:
                return struct.pack("<?", bool(value))
            return struct.pack(f"<{self.scalar.struct_code}", value)

        count = self.array_length
        if self.scalar is HssfScalarType.CHAR:
            raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
            return raw[:count].ljust(count, b"\x00")
        if self.scalar is HssfScalarType.U8 and isinstance(value, (bytes, bytearray, memoryview)):
            raw = bytes(value)
            if len(raw) != count:
                raise ValueError(f"u8[{count}] field '{self.name}' got {len(raw)} bytes")
            return raw
        seq = list(value)
        if len(seq) != count:
            raise ValueError(f"{self.type_spec} field '{self.name}' expects {count} items, got {len(seq)}")
        return struct.pack(f"<{count}{self.scalar.struct_code}", *seq)


@dataclass(frozen=True)
class HssfRecordSchema:
    id: int
    payload_length: int
    name: str
    fields: tuple[HssfFieldDef, ...]
    raw_spec: str

    @property
    def wire_length(self) -> int:
        return 1 + self.payload_length

    @property
    def body_spec(self) -> str:
        return ";".join([self.name, *(f"{f.name}:{f.type_spec}" for f in self.fields)])

    def decode(self, payload: bytes | memoryview) -> dict[str, Any]:
        if len(payload) != self.payload_length:
            raise HssfFormatError(
                f"rec_{self.id} ({self.name}) expects {self.payload_length} B payload, got {len(payload)} B"
            )
        return {f.name: f.decode(payload) for f in self.fields}

    def encode(self, values: Mapping[str, Any]) -> bytes:
        buf = bytearray(self.payload_length)
        for f in self.fields:
            if f.name not in values:
                raise KeyError(f"Missing required field '{f.name}' for rec_{self.id} ({self.name})")
            enc = f.encode(values[f.name])
            buf[f.offset : f.offset + f.byte_length] = enc
        return bytes(buf)

    @classmethod
    def parse(cls, record_id: int, spec_value: str) -> "HssfRecordSchema":
        if record_id < 1 or record_id > HssfRecordIds.USER_MAX:
            raise HssfFormatError(f"Record ID {record_id} out of valid range 1..254")
        parts = spec_value.split(";")
        if len(parts) < 3:
            raise HssfFormatError(f'Invalid rec_{record_id} definition: "{spec_value}"')
        try:
            declared_len = int(parts[0])
        except ValueError as exc:
            raise HssfFormatError(f'Invalid payload length in rec_{record_id}: "{parts[0]}"') from exc
        if declared_len < 8 or declared_len > 65535:
            raise HssfFormatError(f"Invalid payload length {declared_len} in rec_{record_id}")

        rec_name = parts[1]
        if not _IDENT_RE.match(rec_name):
            raise HssfFormatError(f'Invalid record name "{rec_name}" in rec_{record_id}')

        fields: list[HssfFieldDef] = []
        running_offset = 0
        for token in parts[2:]:
            colon = token.find(":")
            if colon <= 0 or colon == len(token) - 1:
                raise HssfFormatError(f'Invalid field "{token}" in rec_{record_id}')
            fname = token[:colon]
            ftype_raw = token[colon + 1 :]
            if not _IDENT_RE.match(fname):
                raise HssfFormatError(f'Invalid field identifier "{fname}" in rec_{record_id}')

            arr_match = _ARRAY_RE.match(ftype_raw)
            if arr_match is not None:
                scalar = HssfScalarType.parse(arr_match.group(1))
                arr_len: int | None = int(arr_match.group(2))
                if arr_len <= 0:
                    raise HssfFormatError(f'Invalid array length in "{token}"')
            else:
                scalar = HssfScalarType.parse(ftype_raw)
                arr_len = None

            fdef = HssfFieldDef(name=fname, scalar=scalar, offset=running_offset, array_length=arr_len)
            fields.append(fdef)
            running_offset += fdef.byte_length

        if (
            not fields
            or fields[0].name != "ts"
            or fields[0].scalar is not HssfScalarType.I64
            or fields[0].is_array
        ):
            raise HssfFormatError(f"rec_{record_id} must start with ts:i64")
        if running_offset != declared_len:
            raise HssfFormatError(
                f"rec_{record_id} ({rec_name}) declared {declared_len} bytes, "
                f"but fields sum to {running_offset} bytes"
            )

        return cls(
            id=record_id,
            payload_length=declared_len,
            name=rec_name,
            fields=tuple(fields),
            raw_spec=spec_value,
        )


@dataclass(frozen=True)
class HssfHeader:
    version: int
    data_offset: int
    header_crc32: int
    metadata: dict[str, str]
    schemas: dict[int, HssfRecordSchema]
    raw_text: str

    @property
    def device_id(self) -> str:
        return self.metadata.get("device_id", "")

    @property
    def boot_id(self) -> int:
        return int(self.metadata.get("boot_id", "0"))

    @property
    def file_seq(self) -> int:
        return int(self.metadata.get("file_seq", "0"))

    @property
    def fw_ver(self) -> str:
        return self.metadata.get("fw_ver", "")

    @property
    def device_description(self) -> str:
        return self.metadata.get("device_description", "")

    @property
    def rel_time_units(self) -> str:
        return self.metadata.get("rel_time_units", "ms")

    @property
    def tz_offset_mins(self) -> int:
        return int(self.metadata.get("tz_offset_mins", "0"))

    @property
    def unit_to_seconds_factor(self) -> float:
        return {
            "s": 1.0,
            "ms": 1e-3,
            "us": 1e-6,
            "ns": 1e-9,
        }.get(self.rel_time_units, 1e-3)


@dataclass(frozen=True)
class HssfSummaryInfo:
    ts: int
    utc_ts: int
    first_utc_ts: int
    record_count: int
    close_reason: str
    crc32: int


@dataclass(frozen=True)
class HssfRecord:
    id: int
    schema: HssfRecordSchema
    offset: int
    ts: int
    utc_ts: int | None
    payload: bytes

    def decode_fields(self) -> dict[str, Any]:
        return self.schema.decode(self.payload)


@dataclass(frozen=True)
class HssfParsedFile:
    header: HssfHeader
    records: list[HssfRecord]
    summary: HssfSummaryInfo | None
    ends_with_summary: bool
    verified_checkpoints: int
    failed_checkpoints: int
    truncated: bool
    source_name: str = ""

    @property
    def all_crcs_valid(self) -> bool:
        return self.failed_checkpoints == 0

    @property
    def is_cleanly_closed(self) -> bool:
        return self.ends_with_summary

    def records_by_name(self, name: str) -> list[HssfRecord]:
        return [r for r in self.records if r.schema.name == name]

    def records_by_id(self, record_id: int) -> list[HssfRecord]:
        return [r for r in self.records if r.id == record_id]


class HssfReader:
    FIXED_HEADER_SIZE = 16
    MAX_LINE_LENGTH = 512
    SUMMARY_WIRE_SIZE = 45  # 1 + 44

    _MANDATORY_KEYS = (
        "device_id",
        "boot_id",
        "file_seq",
        "fw_ver",
        "device_description",
        "rel_time_units",
        "tz_offset_mins",
    )

    _CANONICAL_RESERVED_SPECS = {
        HssfRecordIds.TIME_SYNC: "32;time_sync;ts:i64;unix_utc:i64;src:char[16]",
        HssfRecordIds.CRC_CHECKPOINT: (
            "19;crc_checkpoint;ts:i64;marker:char[3];block_bytes:u32;crc32:u32"
        ),
        HssfRecordIds.SUMMARY: (
            "44;summary;ts:i64;utc_ts:i64;first_utc_ts:i64;record_count:u32;"
            "close_reason:char[8];crc32:u32;marker:char[4]"
        ),
    }

    @classmethod
    def parse_header(cls, data: bytes | bytearray | memoryview) -> HssfHeader:
        view = memoryview(data)
        if len(view) < cls.FIXED_HEADER_SIZE:
            raise HssfFormatError("File shorter than 16-byte fixed header")
        if bytes(view[0:4]) != b"HSSF":
            raise HssfFormatError('Invalid magic (expected "HSSF")')
        version = view[4]
        if version != 1:
            raise HssfFormatError(f"Unsupported HSSF version {version}")
        if view[5] != ord("L"):
            raise HssfFormatError(f'Unsupported endianness "{chr(view[5])}" (expected "L")')
        if view[6] != 0 or view[7] != 0:
            raise HssfFormatError("Non-zero reserved fixed header bytes")

        data_offset, expected_crc = struct.unpack_from("<II", view, 8)
        if (
            data_offset < cls.FIXED_HEADER_SIZE
            or (data_offset & 7) != 0
            or data_offset > len(view)
        ):
            raise HssfFormatError(f"Invalid data_offset={data_offset} (file={len(view)} B)")

        crc = crc32_update(0, view[0:12])
        crc = crc32_update(crc, view[cls.FIXED_HEADER_SIZE : data_offset])
        if crc != expected_crc:
            raise HssfFormatError(
                f"Header CRC32 mismatch: computed 0x{crc:08X}, expected 0x{expected_crc:08X}"
            )

        text_end = data_offset
        in_pad = False
        line_start = cls.FIXED_HEADER_SIZE
        lines: list[str] = []

        for i in range(cls.FIXED_HEADER_SIZE, data_offset):
            b = view[i]
            if in_pad:
                if b != 0:
                    raise HssfFormatError("Non-zero byte inside header 8B padding")
                continue
            if b == 0:
                if i != line_start or (data_offset - i) > 7:
                    raise HssfFormatError("Unexpected NUL byte in flexible header")
                text_end = i
                in_pad = True
                continue
            if b == 0x0D:
                raise HssfFormatError("CR (0x0D) is not permitted in header")
            if b == 0x0A:
                line_len = i - line_start
                if line_len > cls.MAX_LINE_LENGTH:
                    raise HssfFormatError(f"Header line exceeds {cls.MAX_LINE_LENGTH} bytes")
                lines.append(bytes(view[line_start:i]).decode("utf-8"))
                line_start = i + 1
            elif (i - line_start + 1) >= cls.MAX_LINE_LENGTH:
                raise HssfFormatError(f"Header line exceeds {cls.MAX_LINE_LENGTH} bytes")

        if not in_pad and line_start != data_offset:
            raise HssfFormatError("Unterminated header line before data_offset")

        metadata: dict[str, str] = {}
        schemas: dict[int, HssfRecordSchema] = {}
        for line in lines:
            if not line:
                continue
            eq = line.find("=")
            if eq <= 0:
                raise HssfFormatError(f'Header line missing "=": "{line}"')
            key = line[:eq]
            val = line[eq + 1 :]
            if not _IDENT_RE.match(key):
                raise HssfFormatError(f'Invalid header key "{key}"')
            if key.startswith("rec_"):
                try:
                    rid = int(key[4:])
                except ValueError as exc:
                    raise HssfFormatError(f'Invalid record definition key "{key}"') from exc
                schemas[rid] = HssfRecordSchema.parse(rid, val)
            else:
                metadata[key] = val

        for req in cls._MANDATORY_KEYS:
            if req not in metadata:
                raise HssfFormatError(f'Missing mandatory header key "{req}"')

        for rid, canonical in cls._CANONICAL_RESERVED_SPECS.items():
            actual = schemas.get(rid)
            if actual is None or actual.raw_spec != canonical:
                raise HssfFormatError(f"Missing or non-canonical standard rec_{rid} definition")

        raw_text = bytes(view[cls.FIXED_HEADER_SIZE : text_end]).decode("utf-8")
        return HssfHeader(
            version=version,
            data_offset=data_offset,
            header_crc32=expected_crc,
            metadata=metadata,
            schemas=schemas,
            raw_text=raw_text,
        )

    @classmethod
    def try_read_tail_summary(
        cls,
        data: bytes | bytearray | memoryview,
        *,
        data_offset: int = FIXED_HEADER_SIZE,
    ) -> HssfSummaryInfo | None:
        view = memoryview(data)
        if len(view) < data_offset + cls.SUMMARY_WIRE_SIZE:
            return None
        start = len(view) - cls.SUMMARY_WIRE_SIZE
        if view[start] != HssfRecordIds.SUMMARY:
            return None
        if bytes(view[-4:]) != b"FSSH":
            return None
        ts, utc_ts, first_utc_ts, record_count, reason_raw, exp_crc = struct.unpack_from(
            "<qqqI8sI", view, start + 1
        )
        calc_crc = crc32_update(0, view[start : start + 1 + 36])
        if calc_crc != exp_crc:
            return None
        nul = reason_raw.find(0)
        reason = (reason_raw[:nul] if nul >= 0 else reason_raw).decode("utf-8", errors="replace")
        return HssfSummaryInfo(
            ts=ts,
            utc_ts=utc_ts,
            first_utc_ts=first_utc_ts,
            record_count=record_count,
            close_reason=reason,
            crc32=exp_crc,
        )

    @classmethod
    def parse(
        cls,
        data: bytes | bytearray | memoryview,
        *,
        verify_checkpoints: bool = True,
        interpolate_utc: bool = False,
        source_name: str = "",
    ) -> HssfParsedFile:
        """Parses a complete HSSF v1 stream/file.

        When ``interpolate_utc`` is True and multiple ``time_sync`` records
        exist in the segment, UTC timestamps between consecutive anchors are
        linearly interpolated to account for crystal drift (per DESIGN.md).
        """
        view = memoryview(data)
        header = cls.parse_header(view)
        tail_summary = cls.try_read_tail_summary(view, data_offset=header.data_offset)

        # Pass 1: parse wire records, verify checkpoints/summaries, collect time_sync anchors.
        raw_records: list[tuple[int, HssfRecordSchema, int, int, bytes]] = []
        time_anchors: list[tuple[int, int]] = []  # (ts, unix_utc)
        verified_checkpoints = 0
        failed_checkpoints = 0
        truncated = False
        last_valid_summary = tail_summary

        pos = header.data_offset
        n = len(view)
        while pos < n:
            rid = view[pos]
            if rid == 0x00 or rid == 0xFF:
                break
            schema = header.schemas.get(rid)
            if schema is None:
                raise HssfFormatError(f"Unknown record ID {rid} at byte offset {pos}")
            wire_len = 1 + schema.payload_length
            if pos + wire_len > n:
                truncated = True
                break

            payload_view = view[pos + 1 : pos + wire_len]
            payload_bytes = bytes(payload_view)
            (ts,) = struct.unpack_from("<q", payload_view, 0)

            if rid == HssfRecordIds.TIME_SYNC:
                (unix_utc,) = struct.unpack_from("<q", payload_view, 8)
                if unix_utc != 0:
                    time_anchors.append((ts, unix_utc))
            elif rid == HssfRecordIds.CRC_CHECKPOINT and verify_checkpoints:
                marker = bytes(payload_view[8:11])
                block_bytes, exp_crc = struct.unpack_from("<II", payload_view, 11)
                if marker != b"CRC" or block_bytes == 0 or pos < header.data_offset + block_bytes:
                    failed_checkpoints += 1
                else:
                    calc_crc = crc32_update(0, view[pos - block_bytes : pos])
                    if calc_crc == exp_crc:
                        verified_checkpoints += 1
                    else:
                        failed_checkpoints += 1
            elif rid == HssfRecordIds.SUMMARY:
                marker = bytes(payload_view[40:44])
                utc_ts, first_utc_ts, record_count, reason_raw, exp_crc = struct.unpack_from(
                    "<qqI8sI", payload_view, 8
                )
                calc_crc = crc32_update(0, view[pos : pos + 1 + 36])
                if marker != b"FSSH" or calc_crc != exp_crc:
                    failed_checkpoints += 1
                else:
                    nul = reason_raw.find(0)
                    reason = (reason_raw[:nul] if nul >= 0 else reason_raw).decode(
                        "utf-8", errors="replace"
                    )
                    last_valid_summary = HssfSummaryInfo(
                        ts=ts,
                        utc_ts=utc_ts,
                        first_utc_ts=first_utc_ts,
                        record_count=record_count,
                        close_reason=reason,
                        crc32=exp_crc,
                    )

            raw_records.append((rid, schema, pos, ts, payload_bytes))
            pos += wire_len

        # Pass 2: resolve UTC timestamps using summary / time_sync anchors.
        fallback_offset: int | None = None
        if last_valid_summary is not None and last_valid_summary.utc_ts != 0:
            fallback_offset = last_valid_summary.utc_ts - last_valid_summary.ts
        elif time_anchors:
            fallback_offset = time_anchors[0][1] - time_anchors[0][0]

        records: list[HssfRecord] = []
        anchor_idx = -1
        cur_offset = fallback_offset

        for rid, schema, rec_off, ts, payload_bytes in raw_records:
            if rid == HssfRecordIds.TIME_SYNC:
                (unix_utc,) = struct.unpack_from("<q", payload_bytes, 8)
                if unix_utc != 0:
                    anchor_idx += 1
                    cur_offset = unix_utc - ts

            if interpolate_utc and len(time_anchors) >= 2:
                if anchor_idx < 0:
                    utc_ts: int | None = ts + (time_anchors[0][1] - time_anchors[0][0])
                elif anchor_idx + 1 < len(time_anchors):
                    ts0, utc0 = time_anchors[anchor_idx]
                    ts1, utc1 = time_anchors[anchor_idx + 1]
                    if ts1 > ts0:
                        frac = (ts - ts0) / (ts1 - ts0)
                        utc_ts = round(utc0 + frac * (utc1 - utc0))
                    else:
                        utc_ts = ts + (utc0 - ts0)
                else:
                    ts0, utc0 = time_anchors[-1]
                    utc_ts = ts + (utc0 - ts0)
            else:
                utc_ts = (ts + cur_offset) if cur_offset is not None else None

            records.append(
                HssfRecord(
                    id=rid,
                    schema=schema,
                    offset=rec_off,
                    ts=ts,
                    utc_ts=utc_ts,
                    payload=payload_bytes,
                )
            )

        return HssfParsedFile(
            header=header,
            records=records,
            summary=last_valid_summary,
            ends_with_summary=(tail_summary is not None and not truncated),
            verified_checkpoints=verified_checkpoints,
            failed_checkpoints=failed_checkpoints,
            truncated=truncated,
            source_name=source_name,
        )


@dataclass(frozen=True)
class HssfUserSchemaDef:
    id: int
    payload_length: int
    body_spec: str


class HssfWriter:
    """Spec-compliant HSSF v1 binary stream/file writer with automatic ~2 KB CRC checkpoints."""

    _CHECKPOINT_WIRE_SIZE = 20  # 1 + 19
    _SUMMARY_WIRE_SIZE = 45  # 1 + 44

    def __init__(
        self,
        *,
        device_id: str,
        boot_id: int,
        file_seq: int,
        fw_ver: str,
        device_description: str,
        rel_time_units: str,
        tz_offset_mins: int,
        user_schemas: Sequence[HssfUserSchemaDef],
        block_buffer_capacity: int = 2048,
    ) -> None:
        self._block_cap = max(128, int(block_buffer_capacity))
        self._out = bytearray()
        self._block = bytearray()
        self._record_count = 0
        self._first_ts = 0
        self._last_ts = 0
        self._has_first_ts = False
        self._closed = False
        self._schemas: dict[int, HssfRecordSchema] = {}

        lines = [
            f"device_id={device_id}",
            f"boot_id={boot_id}",
            f"file_seq={file_seq}",
            f"fw_ver={fw_ver}",
            f"device_description={device_description}",
            f"rel_time_units={rel_time_units}",
            f"tz_offset_mins={tz_offset_mins}",
            "rec_1=32;time_sync;ts:i64;unix_utc:i64;src:char[16]",
            "rec_2=19;crc_checkpoint;ts:i64;marker:char[3];block_bytes:u32;crc32:u32",
            "rec_3=44;summary;ts:i64;utc_ts:i64;first_utc_ts:i64;record_count:u32;close_reason:char[8];crc32:u32;marker:char[4]",
        ]

        for rid, spec in HssfReader._CANONICAL_RESERVED_SPECS.items():
            self._schemas[rid] = HssfRecordSchema.parse(rid, spec)

        for s in user_schemas:
            if s.id < HssfRecordIds.USER_MIN or s.id > HssfRecordIds.USER_MAX:
                raise ValueError(f"User schema ID {s.id} must be in 16..254")
            full_spec = f"{s.payload_length};{s.body_spec}"
            self._schemas[s.id] = HssfRecordSchema.parse(s.id, full_spec)
            lines.append(f"rec_{s.id}={full_spec}")

        flex_bytes = ("\n".join(lines) + "\n").encode("utf-8")
        raw_end = HssfReader.FIXED_HEADER_SIZE + len(flex_bytes)
        pad_len = (8 - (raw_end & 7)) & 7
        self._data_offset = raw_end + pad_len
        pad_bytes = b"\x00" * pad_len

        fixed_prefix = struct.pack("<4sBBHI", b"HSSF", 1, ord("L"), 0, self._data_offset)
        crc = crc32_update(0, fixed_prefix)
        crc = crc32_update(crc, flex_bytes)
        if pad_len:
            crc = crc32_update(crc, pad_bytes)

        self._out.extend(fixed_prefix)
        self._out.extend(struct.pack("<I", crc))
        self._out.extend(flex_bytes)
        self._out.extend(pad_bytes)

    @property
    def data_offset(self) -> int:
        return self._data_offset

    @property
    def record_count(self) -> int:
        return self._record_count

    @property
    def length(self) -> int:
        return len(self._out) + len(self._block)

    def append_payload(self, record_id: int, payload: bytes | bytearray | memoryview) -> None:
        if self._closed:
            raise RuntimeError("HssfWriter is already closed")
        if record_id <= 0 or record_id == 0xFF or len(payload) < 8:
            raise ValueError(f"Invalid HSSF record id={record_id} or payload len={len(payload)}")
        wire_len = 1 + len(payload)
        if wire_len + self._CHECKPOINT_WIRE_SIZE > self._block_cap:
            raise ValueError(f"Record wire length {wire_len} exceeds block buffer")

        (ts,) = struct.unpack_from("<q", payload, 0)
        if len(self._block) + wire_len + self._CHECKPOINT_WIRE_SIZE > self._block_cap:
            self.flush(ts)

        self._block.append(record_id)
        self._block.extend(payload)

        if not self._has_first_ts:
            self._first_ts = ts
            self._has_first_ts = True
        if ts > self._last_ts or self._record_count == 0:
            self._last_ts = ts
        self._record_count += 1

    def append_record(self, record_id: int, **fields: Any) -> None:
        schema = self._schemas.get(record_id)
        if schema is None:
            raise KeyError(f"Unknown record schema id={record_id}")
        self.append_payload(record_id, schema.encode(fields))

    def append_time_sync(self, *, ts: int, unix_utc: int, src: str) -> None:
        src_bytes = src.encode("utf-8")[:16].ljust(16, b"\x00")
        payload = struct.pack("<qq16s", ts, unix_utc, src_bytes)
        self.append_payload(HssfRecordIds.TIME_SYNC, payload)

    def flush(self, ts: int) -> None:
        if not self._block:
            return
        eff_ts = self._last_ts if (self._has_first_ts and ts < self._last_ts) else ts
        blk_bytes = len(self._block)
        blk_crc = crc32_update(0, self._block)

        self._out.extend(self._block)
        self._out.extend(
            struct.pack(
                "<Bq3sII",
                HssfRecordIds.CRC_CHECKPOINT,
                eff_ts,
                b"CRC",
                blk_bytes,
                blk_crc,
            )
        )
        self._block.clear()
        self._record_count += 1
        self._last_ts = eff_ts

    def to_flushed_bytes(self, ts: int) -> bytes:
        self.flush(ts)
        return bytes(self._out)

    def append_summary(self, *, ts: int, utc_ts: int, reason: str) -> None:
        """Appends a `rec_3=summary` (`FSSH`) record while keeping the writer open."""
        if self._closed:
            raise RuntimeError("HssfWriter is already closed")
        eff_ts = self._last_ts if (self._has_first_ts and ts < self._last_ts) else ts
        self.flush(eff_ts)

        first_utc = (utc_ts - eff_ts + self._first_ts) if (utc_ts != 0 and self._has_first_ts) else utc_ts
        reason_bytes = reason.encode("utf-8")[:8].ljust(8, b"\x00")
        prefix = struct.pack(
            "<BqqqI8s",
            HssfRecordIds.SUMMARY,
            eff_ts,
            utc_ts,
            first_utc,
            self._record_count,
            reason_bytes,
        )
        sum_crc = crc32_update(0, prefix)
        self._out.extend(prefix)
        self._out.extend(struct.pack("<I4s", sum_crc, b"FSSH"))
        self._record_count += 1
        self._last_ts = eff_ts

    def close(self, *, ts: int, utc_ts: int, reason: str) -> bytes:
        if self._closed:
            return bytes(self._out)
        self.append_summary(ts=ts, utc_ts=utc_ts, reason=reason)
        self._closed = True
        return bytes(self._out)


def load_file(
    path: str | Path,
    *,
    verify_checkpoints: bool = True,
    interpolate_utc: bool = False,
) -> HssfParsedFile:
    p = Path(path)
    return HssfReader.parse(
        p.read_bytes(),
        verify_checkpoints=verify_checkpoints,
        interpolate_utc=interpolate_utc,
        source_name=p.name,
    )


def load_directory(
    directory: str | Path,
    *,
    verify_checkpoints: bool = True,
    interpolate_utc: bool = False,
) -> list[HssfParsedFile]:
    d = Path(directory)
    files = sorted(d.glob("*.hssf"))
    return [
        load_file(
            f,
            verify_checkpoints=verify_checkpoints,
            interpolate_utc=interpolate_utc,
        )
        for f in files
    ]


def load_zip(
    zip_path: str | Path,
    *,
    verify_checkpoints: bool = True,
    interpolate_utc: bool = False,
) -> list[HssfParsedFile]:
    out: list[HssfParsedFile] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = sorted(n for n in zf.namelist() if n.endswith(".hssf"))
        for name in names:
            out.append(
                HssfReader.parse(
                    zf.read(name),
                    verify_checkpoints=verify_checkpoints,
                    interpolate_utc=interpolate_utc,
                    source_name=Path(name).name,
                )
            )
    return out
