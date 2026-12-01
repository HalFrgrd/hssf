//! Spec-compliant HSSF v1 binary stream/file reader and writer.
//!
//! Matches `DESIGN.md`, `c/hssf.h`, `dart/lib/hssf.dart`, and `python/hssf/hssf.py` byte-for-byte
//! with zero external dependencies (`std` only).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

/// Standard reserved and user HSSF v1 record IDs.
pub mod record_ids {
    pub const TIME_SYNC: u8 = 1;
    pub const CRC_CHECKPOINT: u8 = 2;
    pub const SUMMARY: u8 = 3;
    pub const USER_MIN: u8 = 16;
    pub const USER_MAX: u8 = 254;
}

pub const FIXED_HEADER_SIZE: usize = 16;
pub const MAX_LINE_LENGTH: usize = 512;
pub const CHECKPOINT_WIRE_SIZE: usize = 20; // 1 + 19
pub const SUMMARY_WIRE_SIZE: usize = 45; // 1 + 44

const MANDATORY_KEYS: [&str; 7] = [
    "device_id",
    "boot_id",
    "file_seq",
    "fw_ver",
    "device_description",
    "rel_time_units",
    "tz_offset_mins",
];

const CANONICAL_TIME_SYNC_SPEC: &str = "32;time_sync;ts:i64;unix_utc:i64;src:char[16]";
const CANONICAL_CHECKPOINT_SPEC: &str =
    "19;crc_checkpoint;ts:i64;marker:char[3];block_bytes:u32;crc32:u32";
const CANONICAL_SUMMARY_SPEC: &str = "44;summary;ts:i64;utc_ts:i64;first_utc_ts:i64;record_count:u32;close_reason:char[8];crc32:u32;marker:char[4]";

/// Errors returned when parsing, validating, or encoding HSSF streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HssfError {
    Format(String),
    CrcMismatch { computed: u32, expected: u32 },
    ValueError(String),
    Io(String),
}

impl fmt::Display for HssfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HssfError::Format(msg) => write!(f, "HSSF format error: {msg}"),
            HssfError::CrcMismatch { computed, expected } => write!(
                f,
                "HSSF header CRC32 mismatch: computed 0x{computed:08X}, expected 0x{expected:08X}"
            ),
            HssfError::ValueError(msg) => write!(f, "HSSF value error: {msg}"),
            HssfError::Io(msg) => write!(f, "HSSF I/O error: {msg}"),
        }
    }
}

impl std::error::Error for HssfError {}

impl From<std::io::Error> for HssfError {
    fn from(err: std::io::Error) -> Self {
        HssfError::Io(err.to_string())
    }
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut b = 0;
        while b < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
            b += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// CRC-32/ISO-HDLC matching `zlib.crc32` and `c/hssf.h`.
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &byte in data {
        let idx = ((c ^ (byte as u32)) & 0xFF) as usize;
        c = (c >> 8) ^ CRC32_TABLE[idx];
    }
    !c
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Time units declared in `rel_time_units` header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelTimeUnits {
    Seconds,
    Millis,
    Micros,
    Nanos,
}

impl RelTimeUnits {
    pub fn parse(raw: &str) -> Result<Self, HssfError> {
        match raw {
            "s" => Ok(Self::Seconds),
            "ms" => Ok(Self::Millis),
            "us" => Ok(Self::Micros),
            "ns" => Ok(Self::Nanos),
            other => Err(HssfError::Format(format!(
                "Unsupported rel_time_units \"{other}\""
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Seconds => "s",
            Self::Millis => "ms",
            Self::Micros => "us",
            Self::Nanos => "ns",
        }
    }

    /// Converts a timestamp in `self` units into UTC/relative microseconds.
    pub fn to_micros(self, ts: i64) -> i64 {
        match self {
            Self::Seconds => ts.saturating_mul(1_000_000),
            Self::Millis => ts.saturating_mul(1_000),
            Self::Micros => ts,
            Self::Nanos => ts.div_euclid(1_000),
        }
    }
}

/// Scalar field types supported by HSSF v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HssfScalarType {
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F32,
    F64,
    Bool,
    Char,
}

impl HssfScalarType {
    pub fn parse(raw: &str) -> Result<Self, HssfError> {
        match raw {
            "u8" => Ok(Self::U8),
            "i8" => Ok(Self::I8),
            "u16" => Ok(Self::U16),
            "i16" => Ok(Self::I16),
            "u32" => Ok(Self::U32),
            "i32" => Ok(Self::I32),
            "u64" => Ok(Self::U64),
            "i64" => Ok(Self::I64),
            "f32" => Ok(Self::F32),
            "f64" => Ok(Self::F64),
            "bool" => Ok(Self::Bool),
            "char" => Ok(Self::Char),
            _ => Err(HssfError::Format(format!("Unknown scalar type \"{raw}\""))),
        }
    }

    pub fn spec_name(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::I8 => "i8",
            Self::U16 => "u16",
            Self::I16 => "i16",
            Self::U32 => "u32",
            Self::I32 => "i32",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::Char => "char",
        }
    }

    pub fn byte_size(self) -> usize {
        match self {
            Self::U8 | Self::I8 | Self::Bool | Self::Char => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }
}

/// Decoded or encodable HSSF field value.
#[derive(Debug, Clone, PartialEq)]
pub enum HssfValue {
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    U64(u64),
    I64(i64),
    F32(f32),
    F64(f64),
    Bool(bool),
    Char(char),
    Bytes(Vec<u8>),
    Str(String),
    Array(Vec<HssfValue>),
}

impl HssfValue {
    /// Returns a finite `f64` representation for numeric scalar fields (used for summary stats).
    /// Non-finite floats (`NaN` / `±Inf`) return `None`.
    pub fn as_finite_f64(&self) -> Option<f64> {
        let v = match self {
            Self::U8(x) => *x as f64,
            Self::I8(x) => *x as f64,
            Self::U16(x) => *x as f64,
            Self::I16(x) => *x as f64,
            Self::U32(x) => *x as f64,
            Self::I32(x) => *x as f64,
            Self::U64(x) => *x as f64,
            Self::I64(x) => *x as f64,
            Self::F32(x) => *x as f64,
            Self::F64(x) => *x,
            _ => return None,
        };
        v.is_finite().then_some(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HssfFieldDef {
    pub name: String,
    pub scalar: HssfScalarType,
    pub offset: usize,
    pub array_length: Option<usize>,
}

impl HssfFieldDef {
    pub fn is_array(&self) -> bool {
        self.array_length.is_some()
    }

    pub fn byte_length(&self) -> usize {
        self.scalar.byte_size() * self.array_length.unwrap_or(1)
    }

    pub fn type_spec(&self) -> String {
        match self.array_length {
            Some(n) => format!("{}[{n}]", self.scalar.spec_name()),
            None => self.scalar.spec_name().to_string(),
        }
    }

    fn decode_scalar(scalar: HssfScalarType, s: &[u8]) -> HssfValue {
        match scalar {
            HssfScalarType::U8 => HssfValue::U8(s[0]),
            HssfScalarType::I8 => HssfValue::I8(s[0] as i8),
            HssfScalarType::U16 => HssfValue::U16(u16::from_le_bytes([s[0], s[1]])),
            HssfScalarType::I16 => HssfValue::I16(i16::from_le_bytes([s[0], s[1]])),
            HssfScalarType::U32 => HssfValue::U32(u32::from_le_bytes([s[0], s[1], s[2], s[3]])),
            HssfScalarType::I32 => HssfValue::I32(i32::from_le_bytes([s[0], s[1], s[2], s[3]])),
            HssfScalarType::U64 => HssfValue::U64(u64::from_le_bytes(s[0..8].try_into().unwrap())),
            HssfScalarType::I64 => HssfValue::I64(i64::from_le_bytes(s[0..8].try_into().unwrap())),
            HssfScalarType::F32 => HssfValue::F32(f32::from_le_bytes([s[0], s[1], s[2], s[3]])),
            HssfScalarType::F64 => HssfValue::F64(f64::from_le_bytes(s[0..8].try_into().unwrap())),
            HssfScalarType::Bool => HssfValue::Bool(s[0] != 0),
            HssfScalarType::Char => HssfValue::Char(s[0] as char),
        }
    }

    fn encode_scalar(scalar: HssfScalarType, value: &HssfValue, out: &mut Vec<u8>) -> Result<(), HssfError> {
        match (scalar, value) {
            (HssfScalarType::U8, HssfValue::U8(v)) => out.push(*v),
            (HssfScalarType::I8, HssfValue::I8(v)) => out.push(*v as u8),
            (HssfScalarType::U16, HssfValue::U16(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::I16, HssfValue::I16(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::U32, HssfValue::U32(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::I32, HssfValue::I32(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::U64, HssfValue::U64(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::I64, HssfValue::I64(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::F32, HssfValue::F32(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::F64, HssfValue::F64(v)) => out.extend_from_slice(&v.to_le_bytes()),
            (HssfScalarType::Bool, HssfValue::Bool(v)) => out.push(u8::from(*v)),
            (HssfScalarType::Char, HssfValue::Char(c)) => {
                if (*c as u32) > 0xFF {
                    return Err(HssfError::ValueError(format!("char out of byte range: {c:?}")));
                }
                out.push(*c as u8);
            }
            (HssfScalarType::Char, HssfValue::Str(s)) if s.len() == 1 => out.push(s.as_bytes()[0]),
            _ => {
                return Err(HssfError::ValueError(format!(
                    "Type mismatch: expected {}, got {value:?}",
                    scalar.spec_name()
                )));
            }
        }
        Ok(())
    }

    pub fn decode(&self, payload: &[u8]) -> HssfValue {
        let slice = &payload[self.offset..self.offset + self.byte_length()];
        match self.array_length {
            None => Self::decode_scalar(self.scalar, slice),
            Some(count) => match self.scalar {
                HssfScalarType::Char => {
                    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                    HssfValue::Str(String::from_utf8_lossy(&slice[..end]).into_owned())
                }
                HssfScalarType::U8 => HssfValue::Bytes(slice.to_vec()),
                other => {
                    let elem_size = other.byte_size();
                    let mut items = Vec::with_capacity(count);
                    for idx in 0..count {
                        let start = idx * elem_size;
                        items.push(Self::decode_scalar(other, &slice[start..start + elem_size]));
                    }
                    HssfValue::Array(items)
                }
            },
        }
    }

    pub fn encode(&self, value: &HssfValue) -> Result<Vec<u8>, HssfError> {
        let mut out = Vec::with_capacity(self.byte_length());
        match self.array_length {
            None => Self::encode_scalar(self.scalar, value, &mut out)?,
            Some(count) => match (self.scalar, value) {
                (HssfScalarType::Char, HssfValue::Str(s)) => {
                    let raw = s.as_bytes();
                    let take = raw.len().min(count);
                    out.extend_from_slice(&raw[..take]);
                    out.resize(count, 0);
                }
                (HssfScalarType::Char, HssfValue::Bytes(raw)) => {
                    let take = raw.len().min(count);
                    out.extend_from_slice(&raw[..take]);
                    out.resize(count, 0);
                }
                (HssfScalarType::U8, HssfValue::Bytes(raw)) => {
                    if raw.len() != count {
                        return Err(HssfError::ValueError(format!(
                            "u8[{count}] field '{}' got {} bytes",
                            self.name,
                            raw.len()
                        )));
                    }
                    out.extend_from_slice(raw);
                }
                (scalar, HssfValue::Array(items)) => {
                    if items.len() != count {
                        return Err(HssfError::ValueError(format!(
                            "{} field '{}' expects {count} items, got {}",
                            self.type_spec(),
                            self.name,
                            items.len()
                        )));
                    }
                    for item in items {
                        Self::encode_scalar(scalar, item, &mut out)?;
                    }
                }
                _ => {
                    return Err(HssfError::ValueError(format!(
                        "Array field '{}' ({}) got incompatible value {value:?}",
                        self.name,
                        self.type_spec()
                    )));
                }
            },
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HssfRecordSchema {
    pub id: u8,
    pub payload_length: u16,
    pub name: String,
    pub fields: Vec<HssfFieldDef>,
    pub raw_spec: String,
}

impl HssfRecordSchema {
    pub fn wire_length(&self) -> usize {
        1 + (self.payload_length as usize)
    }

    pub fn body_spec(&self) -> String {
        let mut s = self.name.clone();
        for f in &self.fields {
            s.push(';');
            s.push_str(&f.name);
            s.push(':');
            s.push_str(&f.type_spec());
        }
        s
    }

    pub fn parse(record_id: u8, spec_value: &str) -> Result<Self, HssfError> {
        if record_id < 1 || record_id > record_ids::USER_MAX {
            return Err(HssfError::Format(format!(
                "Record ID {record_id} out of valid range 1..254"
            )));
        }
        let parts: Vec<&str> = spec_value.split(';').collect();
        if parts.len() < 3 {
            return Err(HssfError::Format(format!(
                "Invalid rec_{record_id} definition: \"{spec_value}\""
            )));
        }
        let declared_len: usize = parts[0].parse().map_err(|_| {
            HssfError::Format(format!(
                "Invalid payload length in rec_{record_id}: \"{}\"",
                parts[0]
            ))
        })?;
        if !(8..=65535).contains(&declared_len) {
            return Err(HssfError::Format(format!(
                "Invalid payload length {declared_len} in rec_{record_id}"
            )));
        }
        let rec_name = parts[1];
        if !is_valid_ident(rec_name) {
            return Err(HssfError::Format(format!(
                "Invalid record name \"{rec_name}\" in rec_{record_id}"
            )));
        }

        let mut fields = Vec::with_capacity(parts.len() - 2);
        let mut running_offset = 0usize;
        for token in &parts[2..] {
            let Some((fname, ftype_raw)) = token.split_once(':') else {
                return Err(HssfError::Format(format!(
                    "Invalid field \"{token}\" in rec_{record_id}"
                )));
            };
            if !is_valid_ident(fname) || ftype_raw.is_empty() {
                return Err(HssfError::Format(format!(
                    "Invalid field identifier \"{token}\" in rec_{record_id}"
                )));
            }

            let (scalar, array_length) = if let Some(open) = ftype_raw.find('[') {
                if !ftype_raw.ends_with(']') {
                    return Err(HssfError::Format(format!(
                        "Invalid array syntax \"{token}\" in rec_{record_id}"
                    )));
                }
                let base = &ftype_raw[..open];
                let count_str = &ftype_raw[open + 1..ftype_raw.len() - 1];
                if !is_valid_ident(base) || count_str.is_empty() || !count_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HssfError::Format(format!(
                        "Invalid array type \"{token}\" in rec_{record_id}"
                    )));
                }
                let count: usize = count_str.parse().map_err(|_| {
                    HssfError::Format(format!("Invalid array length in \"{token}\""))
                })?;
                if count == 0 {
                    return Err(HssfError::Format(format!(
                        "Array length must be > 0 in \"{token}\""
                    )));
                }
                (HssfScalarType::parse(base)?, Some(count))
            } else {
                (HssfScalarType::parse(ftype_raw)?, None)
            };

            let fdef = HssfFieldDef {
                name: fname.to_string(),
                scalar,
                offset: running_offset,
                array_length,
            };
            running_offset += fdef.byte_length();
            fields.push(fdef);
        }

        if fields.is_empty()
            || fields[0].name != "ts"
            || fields[0].scalar != HssfScalarType::I64
            || fields[0].is_array()
        {
            return Err(HssfError::Format(format!(
                "rec_{record_id} must start with ts:i64"
            )));
        }
        if running_offset != declared_len {
            return Err(HssfError::Format(format!(
                "rec_{record_id} ({rec_name}) declared {declared_len} bytes, but fields sum to {running_offset} bytes"
            )));
        }

        Ok(Self {
            id: record_id,
            payload_length: declared_len as u16,
            name: rec_name.to_string(),
            fields,
            raw_spec: spec_value.to_string(),
        })
    }

    pub fn decode(&self, payload: &[u8]) -> Result<BTreeMap<String, HssfValue>, HssfError> {
        if payload.len() != self.payload_length as usize {
            return Err(HssfError::Format(format!(
                "rec_{} ({}) expects {} B payload, got {} B",
                self.id,
                self.name,
                self.payload_length,
                payload.len()
            )));
        }
        let mut map = BTreeMap::new();
        for f in &self.fields {
            map.insert(f.name.clone(), f.decode(payload));
        }
        Ok(map)
    }

    pub fn encode(&self, values: &[(&str, HssfValue)]) -> Result<Vec<u8>, HssfError> {
        let mut buf = vec![0u8; self.payload_length as usize];
        for f in &self.fields {
            let Some((_, val)) = values.iter().find(|(k, _)| *k == f.name) else {
                return Err(HssfError::ValueError(format!(
                    "Missing required field '{}' for rec_{} ({})",
                    f.name, self.id, self.name
                )));
            };
            let enc = f.encode(val)?;
            buf[f.offset..f.offset + enc.len()].copy_from_slice(&enc);
        }
        Ok(buf)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HssfHeader {
    pub version: u8,
    pub data_offset: u32,
    pub header_crc32: u32,
    pub metadata: BTreeMap<String, String>,
    pub schemas: BTreeMap<u8, HssfRecordSchema>,
    pub raw_text: String,
    pub time_units: RelTimeUnits,
}

impl HssfHeader {
    pub fn device_id(&self) -> &str {
        self.metadata.get("device_id").map_or("", String::as_str)
    }

    pub fn boot_id(&self) -> u32 {
        self.metadata
            .get("boot_id")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    pub fn file_seq(&self) -> u32 {
        self.metadata
            .get("file_seq")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    pub fn fw_ver(&self) -> &str {
        self.metadata.get("fw_ver").map_or("", String::as_str)
    }

    pub fn device_description(&self) -> &str {
        self.metadata
            .get("device_description")
            .map_or("", String::as_str)
    }

    pub fn rel_time_units_str(&self) -> &str {
        self.metadata
            .get("rel_time_units")
            .map_or("ms", String::as_str)
    }

    pub fn tz_offset_mins(&self) -> i16 {
        self.metadata
            .get("tz_offset_mins")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HssfSummaryInfo {
    pub ts: i64,
    pub utc_ts: i64,
    pub first_utc_ts: i64,
    pub record_count: u32,
    pub close_reason: String,
    pub crc32: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HssfRecord {
    pub id: u8,
    pub schema: HssfRecordSchema,
    pub offset: usize,
    pub ts: i64,
    pub utc_ts: Option<i64>,
    pub utc_us: Option<i64>,
    pub payload: Vec<u8>,
}

impl HssfRecord {
    pub fn is_user_record(&self) -> bool {
        (record_ids::USER_MIN..=record_ids::USER_MAX).contains(&self.id)
    }

    pub fn decode_fields(&self) -> Result<BTreeMap<String, HssfValue>, HssfError> {
        self.schema.decode(&self.payload)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HssfParsedFile {
    pub header: HssfHeader,
    pub records: Vec<HssfRecord>,
    pub summary: Option<HssfSummaryInfo>,
    pub ends_with_summary: bool,
    pub verified_checkpoints: usize,
    pub failed_checkpoints: usize,
    pub truncated: bool,
    pub source_name: String,
}

impl HssfParsedFile {
    pub fn all_crcs_valid(&self) -> bool {
        self.failed_checkpoints == 0
    }

    pub fn is_cleanly_closed(&self) -> bool {
        self.ends_with_summary
    }

    pub fn records_by_name(&self, name: &str) -> Vec<&HssfRecord> {
        self.records
            .iter()
            .filter(|r| r.schema.name == name)
            .collect()
    }

    pub fn records_by_id(&self, record_id: u8) -> Vec<&HssfRecord> {
        self.records.iter().filter(|r| r.id == record_id).collect()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ParseOptions {
    pub verify_checkpoints: bool,
    pub interpolate_utc: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            verify_checkpoints: true,
            interpolate_utc: false,
        }
    }
}

pub struct HssfReader;

impl HssfReader {
    pub fn parse_header(data: &[u8]) -> Result<HssfHeader, HssfError> {
        if data.len() < FIXED_HEADER_SIZE {
            return Err(HssfError::Format(
                "File shorter than 16-byte fixed header".into(),
            ));
        }
        if &data[0..4] != b"HSSF" {
            return Err(HssfError::Format("Invalid magic (expected \"HSSF\")".into()));
        }
        let version = data[4];
        if version != 1 {
            return Err(HssfError::Format(format!(
                "Unsupported HSSF version {version}"
            )));
        }
        if data[5] != b'L' {
            return Err(HssfError::Format(format!(
                "Unsupported endianness {:?} (expected 'L')",
                data[5] as char
            )));
        }
        if data[6] != 0 || data[7] != 0 {
            return Err(HssfError::Format(
                "Non-zero reserved fixed header bytes".into(),
            ));
        }

        let data_offset = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        let expected_crc = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
        let doff = data_offset as usize;
        if doff < FIXED_HEADER_SIZE || (doff & 7) != 0 || doff > data.len() {
            return Err(HssfError::Format(format!(
                "Invalid data_offset={data_offset} (file={} B)",
                data.len()
            )));
        }

        let mut crc = crc32_update(0, &data[0..12]);
        crc = crc32_update(crc, &data[FIXED_HEADER_SIZE..doff]);
        if crc != expected_crc {
            return Err(HssfError::CrcMismatch {
                computed: crc,
                expected: expected_crc,
            });
        }

        let mut text_end = doff;
        let mut in_pad = false;
        let mut line_start = FIXED_HEADER_SIZE;
        let mut lines = Vec::new();

        for (idx, &b) in data[FIXED_HEADER_SIZE..doff].iter().enumerate() {
            let i = FIXED_HEADER_SIZE + idx;
            if in_pad {
                if b != 0 {
                    return Err(HssfError::Format(
                        "Non-zero byte inside header 8B padding".into(),
                    ));
                }
                continue;
            }
            if b == 0 {
                if i != line_start || (doff - i) > 7 {
                    return Err(HssfError::Format(
                        "Unexpected NUL byte in flexible header".into(),
                    ));
                }
                text_end = i;
                in_pad = true;
                continue;
            }
            if b == 0x0D {
                return Err(HssfError::Format(
                    "CR (0x0D) is not permitted in header".into(),
                ));
            }
            if b == 0x0A {
                let line_len = i - line_start;
                if line_len > MAX_LINE_LENGTH {
                    return Err(HssfError::Format(format!(
                        "Header line exceeds {MAX_LINE_LENGTH} bytes"
                    )));
                }
                let line = std::str::from_utf8(&data[line_start..i])
                    .map_err(|_| HssfError::Format("Invalid UTF-8 in flexible header".into()))?;
                lines.push(line);
                line_start = i + 1;
            } else if (i - line_start + 1) >= MAX_LINE_LENGTH {
                return Err(HssfError::Format(format!(
                    "Header line exceeds {MAX_LINE_LENGTH} bytes"
                )));
            }
        }

        if !in_pad && line_start != doff {
            return Err(HssfError::Format(
                "Unterminated header line before data_offset".into(),
            ));
        }

        let mut metadata = BTreeMap::new();
        let mut schemas = BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                return Err(HssfError::Format(format!(
                    "Header line missing '=': \"{line}\""
                )));
            };
            if !is_valid_ident(key) {
                return Err(HssfError::Format(format!("Invalid header key \"{key}\"")));
            }
            if let Some(rest) = key.strip_prefix("rec_") {
                let rid: u8 = rest.parse().map_err(|_| {
                    HssfError::Format(format!("Invalid record definition key \"{key}\""))
                })?;
                schemas.insert(rid, HssfRecordSchema::parse(rid, val)?);
            } else {
                metadata.insert(key.to_string(), val.to_string());
            }
        }

        for req in MANDATORY_KEYS {
            if !metadata.contains_key(req) {
                return Err(HssfError::Format(format!(
                    "Missing mandatory header key \"{req}\""
                )));
            }
        }
        let time_units = RelTimeUnits::parse(&metadata["rel_time_units"])?;

        let canonical_reserved = [
            (record_ids::TIME_SYNC, CANONICAL_TIME_SYNC_SPEC),
            (record_ids::CRC_CHECKPOINT, CANONICAL_CHECKPOINT_SPEC),
            (record_ids::SUMMARY, CANONICAL_SUMMARY_SPEC),
        ];
        for (rid, canonical) in canonical_reserved {
            let Some(actual) = schemas.get(&rid) else {
                return Err(HssfError::Format(format!(
                    "Missing standard rec_{rid} definition"
                )));
            };
            if actual.raw_spec != canonical {
                return Err(HssfError::Format(format!(
                    "Non-canonical standard rec_{rid} definition"
                )));
            }
        }

        // Verify boot_id, file_seq, tz_offset_mins parse cleanly
        metadata["boot_id"]
            .parse::<u32>()
            .map_err(|_| HssfError::Format("Invalid integer boot_id".into()))?;
        metadata["file_seq"]
            .parse::<u32>()
            .map_err(|_| HssfError::Format("Invalid integer file_seq".into()))?;
        metadata["tz_offset_mins"]
            .parse::<i16>()
            .map_err(|_| HssfError::Format("Invalid integer tz_offset_mins".into()))?;

        let raw_text = std::str::from_utf8(&data[FIXED_HEADER_SIZE..text_end])
            .map_err(|_| HssfError::Format("Invalid UTF-8 in header text".into()))?
            .to_string();

        Ok(HssfHeader {
            version,
            data_offset,
            header_crc32: expected_crc,
            metadata,
            schemas,
            raw_text,
            time_units,
        })
    }

    pub fn try_read_tail_summary(data: &[u8], data_offset: usize) -> Option<HssfSummaryInfo> {
        if data.len() < data_offset + SUMMARY_WIRE_SIZE {
            return None;
        }
        let start = data.len() - SUMMARY_WIRE_SIZE;
        Self::parse_summary_at(data, start)
    }

    fn parse_summary_at(data: &[u8], start: usize) -> Option<HssfSummaryInfo> {
        if start + SUMMARY_WIRE_SIZE > data.len() {
            return None;
        }
        if data[start] != record_ids::SUMMARY {
            return None;
        }
        let payload = &data[start + 1..start + SUMMARY_WIRE_SIZE];
        if &payload[40..44] != b"FSSH" {
            return None;
        }
        let ts = i64::from_le_bytes(payload[0..8].try_into().ok()?);
        let utc_ts = i64::from_le_bytes(payload[8..16].try_into().ok()?);
        let first_utc_ts = i64::from_le_bytes(payload[16..24].try_into().ok()?);
        let record_count = u32::from_le_bytes(payload[24..28].try_into().ok()?);
        let reason_raw = &payload[28..36];
        let exp_crc = u32::from_le_bytes(payload[36..40].try_into().ok()?);
        let calc_crc = crc32_update(0, &data[start..start + 1 + 36]);
        if calc_crc != exp_crc {
            return None;
        }
        let end = reason_raw.iter().position(|&b| b == 0).unwrap_or(reason_raw.len());
        let close_reason = String::from_utf8_lossy(&reason_raw[..end]).into_owned();
        Some(HssfSummaryInfo {
            ts,
            utc_ts,
            first_utc_ts,
            record_count,
            close_reason,
            crc32: exp_crc,
        })
    }

    pub fn parse(data: &[u8]) -> Result<HssfParsedFile, HssfError> {
        Self::parse_with_options(data, ParseOptions::default(), "")
    }

    pub fn parse_with_options(
        data: &[u8],
        opts: ParseOptions,
        source_name: &str,
    ) -> Result<HssfParsedFile, HssfError> {
        let header = Self::parse_header(data)?;
        let doff = header.data_offset as usize;
        let tail_summary = Self::try_read_tail_summary(data, doff);

        let mut raw_records: Vec<(u8, HssfRecordSchema, usize, i64, Vec<u8>)> = Vec::new();
        let mut time_anchors: Vec<(i64, i64)> = Vec::new();
        let mut verified_checkpoints = 0usize;
        let mut failed_checkpoints = 0usize;
        let mut truncated = false;
        let mut last_valid_summary = tail_summary.clone();

        let mut pos = doff;
        let n = data.len();
        while pos < n {
            let rid = data[pos];
            if rid == 0x00 || rid == 0xFF {
                break;
            }
            let Some(schema) = header.schemas.get(&rid).cloned() else {
                return Err(HssfError::Format(format!(
                    "Unknown record ID {rid} at byte offset {pos}"
                )));
            };
            let wire_len = schema.wire_length();
            if pos + wire_len > n {
                truncated = true;
                break;
            }

            let payload = &data[pos + 1..pos + wire_len];
            let ts = i64::from_le_bytes(payload[0..8].try_into().unwrap());

            if rid == record_ids::TIME_SYNC {
                let unix_utc = i64::from_le_bytes(payload[8..16].try_into().unwrap());
                if unix_utc != 0 {
                    time_anchors.push((ts, unix_utc));
                }
            } else if rid == record_ids::CRC_CHECKPOINT && opts.verify_checkpoints {
                let marker = &payload[8..11];
                let block_bytes = u32::from_le_bytes(payload[11..15].try_into().unwrap()) as usize;
                let exp_crc = u32::from_le_bytes(payload[15..19].try_into().unwrap());
                if marker != b"CRC" || block_bytes == 0 || pos < doff + block_bytes {
                    failed_checkpoints += 1;
                } else {
                    let calc_crc = crc32_update(0, &data[pos - block_bytes..pos]);
                    if calc_crc == exp_crc {
                        verified_checkpoints += 1;
                    } else {
                        failed_checkpoints += 1;
                    }
                }
            } else if rid == record_ids::SUMMARY {
                match Self::parse_summary_at(data, pos) {
                    Some(sum) => last_valid_summary = Some(sum),
                    None => failed_checkpoints += 1,
                }
            }

            raw_records.push((rid, schema, pos, ts, payload.to_vec()));
            pos += wire_len;
        }

        let fallback_offset: Option<i64> = if let Some(ref s) = last_valid_summary
            && s.utc_ts != 0
        {
            Some(s.utc_ts.wrapping_sub(s.ts))
        } else {
            time_anchors
                .first()
                .map(|&(ts0, utc0)| utc0.wrapping_sub(ts0))
        };

        let mut records = Vec::with_capacity(raw_records.len());
        let mut anchor_idx: isize = -1;
        let mut cur_offset = fallback_offset;

        for (rid, schema, rec_off, ts, payload_bytes) in raw_records {
            if rid == record_ids::TIME_SYNC {
                let unix_utc = i64::from_le_bytes(payload_bytes[8..16].try_into().unwrap());
                if unix_utc != 0 {
                    anchor_idx += 1;
                    cur_offset = Some(unix_utc.wrapping_sub(ts));
                }
            }

            let utc_ts = if opts.interpolate_utc && time_anchors.len() >= 2 {
                if anchor_idx < 0 {
                    let (ts0, utc0) = time_anchors[0];
                    Some(ts.wrapping_add(utc0.wrapping_sub(ts0)))
                } else if (anchor_idx as usize) + 1 < time_anchors.len() {
                    let (ts0, utc0) = time_anchors[anchor_idx as usize];
                    let (ts1, utc1) = time_anchors[(anchor_idx as usize) + 1];
                    if ts1 > ts0 {
                        let frac = ((ts - ts0) as f64) / ((ts1 - ts0) as f64);
                        Some((utc0 as f64 + frac * ((utc1 - utc0) as f64)).round() as i64)
                    } else {
                        Some(ts.wrapping_add(utc0.wrapping_sub(ts0)))
                    }
                } else {
                    let &(ts0, utc0) = time_anchors.last().unwrap();
                    Some(ts.wrapping_add(utc0.wrapping_sub(ts0)))
                }
            } else {
                cur_offset.map(|off| ts.wrapping_add(off))
            };

            let utc_us = utc_ts.map(|u| header.time_units.to_micros(u));
            records.push(HssfRecord {
                id: rid,
                schema,
                offset: rec_off,
                ts,
                utc_ts,
                utc_us,
                payload: payload_bytes,
            });
        }

        Ok(HssfParsedFile {
            header,
            records,
            summary: last_valid_summary,
            ends_with_summary: tail_summary.is_some() && !truncated,
            verified_checkpoints,
            failed_checkpoints,
            truncated,
            source_name: source_name.to_string(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct HssfUserSchemaDef {
    pub id: u8,
    pub payload_length: u16,
    pub body_spec: String,
}

impl HssfUserSchemaDef {
    pub fn new(id: u8, payload_length: u16, body_spec: impl Into<String>) -> Self {
        Self {
            id,
            payload_length,
            body_spec: body_spec.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HssfWriterConfig {
    pub device_id: String,
    pub boot_id: u32,
    pub file_seq: u32,
    pub fw_ver: String,
    pub device_description: String,
    pub rel_time_units: String,
    pub tz_offset_mins: i16,
    pub user_schemas: Vec<HssfUserSchemaDef>,
    pub block_buffer_capacity: usize,
}

pub struct HssfWriter {
    block_cap: usize,
    out: Vec<u8>,
    block: Vec<u8>,
    data_offset: u32,
    record_count: u32,
    first_ts: i64,
    last_ts: i64,
    has_first_ts: bool,
    closed: bool,
    schemas: BTreeMap<u8, HssfRecordSchema>,
}

impl HssfWriter {
    pub fn new(cfg: HssfWriterConfig) -> Result<Self, HssfError> {
        RelTimeUnits::parse(&cfg.rel_time_units)?;
        let block_cap = cfg.block_buffer_capacity.max(128);
        let mut schemas = BTreeMap::new();
        schemas.insert(
            record_ids::TIME_SYNC,
            HssfRecordSchema::parse(record_ids::TIME_SYNC, CANONICAL_TIME_SYNC_SPEC)?,
        );
        schemas.insert(
            record_ids::CRC_CHECKPOINT,
            HssfRecordSchema::parse(record_ids::CRC_CHECKPOINT, CANONICAL_CHECKPOINT_SPEC)?,
        );
        schemas.insert(
            record_ids::SUMMARY,
            HssfRecordSchema::parse(record_ids::SUMMARY, CANONICAL_SUMMARY_SPEC)?,
        );

        let mut lines = vec![
            format!("device_id={}", cfg.device_id),
            format!("boot_id={}", cfg.boot_id),
            format!("file_seq={}", cfg.file_seq),
            format!("fw_ver={}", cfg.fw_ver),
            format!("device_description={}", cfg.device_description),
            format!("rel_time_units={}", cfg.rel_time_units),
            format!("tz_offset_mins={}", cfg.tz_offset_mins),
            format!("rec_1={CANONICAL_TIME_SYNC_SPEC}"),
            format!("rec_2={CANONICAL_CHECKPOINT_SPEC}"),
            format!("rec_3={CANONICAL_SUMMARY_SPEC}"),
        ];

        for s in &cfg.user_schemas {
            if !(record_ids::USER_MIN..=record_ids::USER_MAX).contains(&s.id) {
                return Err(HssfError::ValueError(format!(
                    "User schema ID {} must be in 16..254",
                    s.id
                )));
            }
            let full_spec = format!("{};{}", s.payload_length, s.body_spec);
            let parsed = HssfRecordSchema::parse(s.id, &full_spec)?;
            schemas.insert(s.id, parsed);
            lines.push(format!("rec_{}={full_spec}", s.id));
        }

        let mut flex_bytes = String::new();
        for l in &lines {
            if l.len() > MAX_LINE_LENGTH || l.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                return Err(HssfError::Format(format!("Invalid header line: {l:?}")));
            }
            flex_bytes.push_str(l);
            flex_bytes.push('\n');
        }
        let flex_raw = flex_bytes.as_bytes();
        let raw_end = FIXED_HEADER_SIZE + flex_raw.len();
        let pad_len = (8 - (raw_end & 7)) & 7;
        let data_offset = (raw_end + pad_len) as u32;

        let mut fixed_prefix = [0u8; 12];
        fixed_prefix[0..4].copy_from_slice(b"HSSF");
        fixed_prefix[4] = 1;
        fixed_prefix[5] = b'L';
        fixed_prefix[6] = 0;
        fixed_prefix[7] = 0;
        fixed_prefix[8..12].copy_from_slice(&data_offset.to_le_bytes());

        let pad_bytes = [0u8; 8];
        let mut crc = crc32_update(0, &fixed_prefix);
        crc = crc32_update(crc, flex_raw);
        if pad_len > 0 {
            crc = crc32_update(crc, &pad_bytes[..pad_len]);
        }

        let mut out = Vec::with_capacity((data_offset as usize) + block_cap);
        out.extend_from_slice(&fixed_prefix);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(flex_raw);
        out.extend_from_slice(&pad_bytes[..pad_len]);

        Ok(Self {
            block_cap,
            out,
            block: Vec::with_capacity(block_cap),
            data_offset,
            record_count: 0,
            first_ts: 0,
            last_ts: 0,
            has_first_ts: false,
            closed: false,
            schemas,
        })
    }

    pub fn data_offset(&self) -> u32 {
        self.data_offset
    }

    pub fn record_count(&self) -> u32 {
        self.record_count
    }

    pub fn append_payload(&mut self, record_id: u8, payload: &[u8]) -> Result<(), HssfError> {
        if self.closed {
            return Err(HssfError::ValueError(
                "HssfWriter is already closed".into(),
            ));
        }
        if record_id == 0 || record_id == 0xFF || payload.len() < 8 {
            return Err(HssfError::ValueError(format!(
                "Invalid HSSF record id={record_id} or payload len={}",
                payload.len()
            )));
        }
        let wire_len = 1 + payload.len();
        if wire_len + CHECKPOINT_WIRE_SIZE > self.block_cap {
            return Err(HssfError::ValueError(format!(
                "Record wire length {wire_len} exceeds block buffer {}",
                self.block_cap
            )));
        }

        let ts = i64::from_le_bytes(payload[0..8].try_into().unwrap());
        if self.block.len() + wire_len + CHECKPOINT_WIRE_SIZE > self.block_cap {
            self.flush(ts);
        }

        self.block.push(record_id);
        self.block.extend_from_slice(payload);

        if !self.has_first_ts {
            self.first_ts = ts;
            self.has_first_ts = true;
        }
        if ts > self.last_ts || self.record_count == 0 {
            self.last_ts = ts;
        }
        self.record_count += 1;
        Ok(())
    }

    pub fn append_record(
        &mut self,
        record_id: u8,
        fields: &[(&str, HssfValue)],
    ) -> Result<(), HssfError> {
        let Some(schema) = self.schemas.get(&record_id).cloned() else {
            return Err(HssfError::ValueError(format!(
                "Unknown record schema id={record_id}"
            )));
        };
        let payload = schema.encode(fields)?;
        self.append_payload(record_id, &payload)
    }

    pub fn append_time_sync(&mut self, ts: i64, unix_utc: i64, src: &str) -> Result<(), HssfError> {
        let mut payload = [0u8; 32];
        payload[0..8].copy_from_slice(&ts.to_le_bytes());
        payload[8..16].copy_from_slice(&unix_utc.to_le_bytes());
        let src_bytes = src.as_bytes();
        let take = src_bytes.len().min(16);
        payload[16..16 + take].copy_from_slice(&src_bytes[..take]);
        self.append_payload(record_ids::TIME_SYNC, &payload)
    }

    pub fn flush(&mut self, ts: i64) {
        if self.block.is_empty() {
            return;
        }
        let eff_ts = if self.has_first_ts && ts < self.last_ts {
            self.last_ts
        } else {
            ts
        };
        let blk_bytes = self.block.len() as u32;
        let blk_crc = crc32_update(0, &self.block);

        self.out.extend_from_slice(&self.block);
        self.out.push(record_ids::CRC_CHECKPOINT);
        self.out.extend_from_slice(&eff_ts.to_le_bytes());
        self.out.extend_from_slice(b"CRC");
        self.out.extend_from_slice(&blk_bytes.to_le_bytes());
        self.out.extend_from_slice(&blk_crc.to_le_bytes());

        self.block.clear();
        self.record_count += 1;
        self.last_ts = eff_ts;
    }

    pub fn to_flushed_bytes(&mut self, ts: i64) -> Vec<u8> {
        self.flush(ts);
        self.out.clone()
    }

    pub fn append_summary(&mut self, ts: i64, utc_ts: i64, reason: &str) -> Result<(), HssfError> {
        if self.closed {
            return Err(HssfError::ValueError(
                "HssfWriter is already closed".into(),
            ));
        }
        let eff_ts = if self.has_first_ts && ts < self.last_ts {
            self.last_ts
        } else {
            ts
        };
        self.flush(eff_ts);

        let first_utc = if utc_ts != 0 && self.has_first_ts {
            utc_ts.wrapping_sub(eff_ts).wrapping_add(self.first_ts)
        } else {
            utc_ts
        };
        let mut reason_bytes = [0u8; 8];
        let raw = reason.as_bytes();
        let take = raw.len().min(8);
        reason_bytes[..take].copy_from_slice(&raw[..take]);

        let mut prefix = [0u8; 37];
        prefix[0] = record_ids::SUMMARY;
        prefix[1..9].copy_from_slice(&eff_ts.to_le_bytes());
        prefix[9..17].copy_from_slice(&utc_ts.to_le_bytes());
        prefix[17..25].copy_from_slice(&first_utc.to_le_bytes());
        prefix[25..29].copy_from_slice(&self.record_count.to_le_bytes());
        prefix[29..37].copy_from_slice(&reason_bytes);

        let sum_crc = crc32_update(0, &prefix);
        self.out.extend_from_slice(&prefix);
        self.out.extend_from_slice(&sum_crc.to_le_bytes());
        self.out.extend_from_slice(b"FSSH");
        self.record_count += 1;
        self.last_ts = eff_ts;
        Ok(())
    }

    pub fn close(&mut self, ts: i64, utc_ts: i64, reason: &str) -> Result<Vec<u8>, HssfError> {
        if !self.closed {
            self.append_summary(ts, utc_ts, reason)?;
            self.closed = true;
        }
        Ok(self.out.clone())
    }
}

pub fn load_file(path: impl AsRef<Path>, opts: ParseOptions) -> Result<HssfParsedFile, HssfError> {
    let p = path.as_ref();
    let bytes = fs::read(p)?;
    let source = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    HssfReader::parse_with_options(&bytes, opts, source)
}

pub fn load_directory(
    dir: impl AsRef<Path>,
    opts: ParseOptions,
) -> Result<Vec<HssfParsedFile>, HssfError> {
    let mut paths: Vec<_> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("hssf"))
        .collect();
    paths.sort();
    paths.into_iter().map(|p| load_file(p, opts)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watch_schemas() -> Vec<HssfUserSchemaDef> {
        vec![
            HssfUserSchemaDef::new(16, 12, "sht41;ts:i64;temp_c_x100:i16;rh_pct_x100:u16"),
            HssfUserSchemaDef::new(17, 12, "bmi270_steps;ts:i64;steps:u16;activity:u8;dur_s:u8"),
            HssfUserSchemaDef::new(
                18,
                12,
                "npm1300_power;ts:i64;vbat_mv:u16;soc_pct:u8;usb_present:bool",
            ),
        ]
    }

    #[test]
    fn roundtrip_all_types_negative_ts_and_checkpoints() {
        let mut schemas = watch_schemas();
        schemas.push(HssfUserSchemaDef::new(
            20,
            35,
            "mixed;ts:i64;a:i8;b:u32;c:f32;d:f64;flag:bool;ch:char;arr:u16[2];tag:char[4]",
        ));
        let mut writer = HssfWriter::new(HssfWriterConfig {
            device_id: "56F7DE79C0307371".into(),
            boot_id: 116,
            file_seq: 0,
            fw_ver: "4263c3c".into(),
            device_description: "SmartWatch rev13".into(),
            rel_time_units: "ms".into(),
            tz_offset_mins: 0,
            user_schemas: schemas,
            block_buffer_capacity: 160,
        })
        .unwrap();

        writer
            .append_time_sync(1000, 1_795_900_001_000, "BLE")
            .unwrap();
        writer
            .append_record(
                16,
                &[
                    ("ts", HssfValue::I64(-500)),
                    ("temp_c_x100", HssfValue::I16(-250)),
                    ("rh_pct_x100", HssfValue::U16(5432)),
                ],
            )
            .unwrap();
        writer
            .append_record(
                20,
                &[
                    ("ts", HssfValue::I64(2500)),
                    ("a", HssfValue::I8(-42)),
                    ("b", HssfValue::U32(0xDEAD_BEEF)),
                    ("c", HssfValue::F32(1.5)),
                    ("d", HssfValue::F64(-3.25)),
                    ("flag", HssfValue::Bool(true)),
                    ("ch", HssfValue::Char('Z')),
                    (
                        "arr",
                        HssfValue::Array(vec![HssfValue::U16(100), HssfValue::U16(65000)]),
                    ),
                    ("tag", HssfValue::Str("OK".into())),
                ],
            )
            .unwrap();

        for i in 0..15u16 {
            writer
                .append_record(
                    18,
                    &[
                        ("ts", HssfValue::I64(10_000 + (i as i64) * 60_000)),
                        ("vbat_mv", HssfValue::U16(4100 - i)),
                        ("soc_pct", HssfValue::U8(95 - ((i / 3) as u8))),
                        ("usb_present", HssfValue::Bool(i == 0)),
                    ],
                )
                .unwrap();
        }
        let raw = writer.close(900_000, 1_795_900_900_000, "CLEAN").unwrap();
        assert_eq!(raw.len(), 1054);
        assert_eq!(crc32_update(0, &raw), 0x73AD_49C7);

        let parsed = HssfReader::parse(&raw).unwrap();
        assert!(parsed.all_crcs_valid());
        assert!(parsed.is_cleanly_closed());
        assert!(!parsed.truncated);
        assert!(parsed.verified_checkpoints >= 2);
        assert_eq!(parsed.header.boot_id(), 116);
        assert_eq!(parsed.header.device_id(), "56F7DE79C0307371");
        assert_eq!(parsed.summary.as_ref().unwrap().close_reason, "CLEAN");

        let sht = parsed.records_by_name("sht41")[0];
        assert_eq!(sht.ts, -500);
        assert_eq!(sht.utc_us, Some(1_795_899_999_500_000));
        let sht_fields = sht.decode_fields().unwrap();
        assert_eq!(sht_fields["temp_c_x100"], HssfValue::I16(-250));
        assert_eq!(sht_fields["rh_pct_x100"], HssfValue::U16(5432));

        let mix = parsed.records_by_id(20)[0].decode_fields().unwrap();
        assert_eq!(mix["a"], HssfValue::I8(-42));
        assert_eq!(mix["b"], HssfValue::U32(0xDEAD_BEEF));
        assert_eq!(mix["c"], HssfValue::F32(1.5));
        assert_eq!(mix["d"], HssfValue::F64(-3.25));
        assert_eq!(mix["flag"], HssfValue::Bool(true));
        assert_eq!(mix["ch"], HssfValue::Char('Z'));
        assert_eq!(
            mix["arr"],
            HssfValue::Array(vec![HssfValue::U16(100), HssfValue::U16(65000)])
        );
        assert_eq!(mix["tag"], HssfValue::Str("OK".into()));
    }

    #[test]
    fn multi_anchor_utc_interpolation() {
        let mut writer = HssfWriter::new(HssfWriterConfig {
            device_id: "DEV".into(),
            boot_id: 1,
            file_seq: 0,
            fw_ver: "1.0".into(),
            device_description: "Test".into(),
            rel_time_units: "ms".into(),
            tz_offset_mins: 0,
            user_schemas: watch_schemas(),
            block_buffer_capacity: 2048,
        })
        .unwrap();

        writer.append_time_sync(0, 1_000_000, "BLE").unwrap();
        writer
            .append_record(
                16,
                &[
                    ("ts", HssfValue::I64(5000)),
                    ("temp_c_x100", HssfValue::I16(2500)),
                    ("rh_pct_x100", HssfValue::U16(5000)),
                ],
            )
            .unwrap();
        writer.append_time_sync(10_000, 1_009_900, "BLE").unwrap();
        let raw = writer.to_flushed_bytes(10_000);

        let step = HssfReader::parse_with_options(
            &raw,
            ParseOptions {
                verify_checkpoints: true,
                interpolate_utc: false,
            },
            "",
        )
        .unwrap();
        let interp = HssfReader::parse_with_options(
            &raw,
            ParseOptions {
                verify_checkpoints: true,
                interpolate_utc: true,
            },
            "",
        )
        .unwrap();

        assert_eq!(step.records_by_id(16)[0].utc_ts, Some(1_005_000));
        assert_eq!(interp.records_by_id(16)[0].utc_ts, Some(1_004_950));
    }

    #[test]
    fn corruption_and_truncation_detection() {
        let mut writer = HssfWriter::new(HssfWriterConfig {
            device_id: "DEV".into(),
            boot_id: 2,
            file_seq: 0,
            fw_ver: "1.0".into(),
            device_description: "Test".into(),
            rel_time_units: "ms".into(),
            tz_offset_mins: 0,
            user_schemas: watch_schemas(),
            block_buffer_capacity: 2048,
        })
        .unwrap();
        writer
            .append_record(
                16,
                &[
                    ("ts", HssfValue::I64(1000)),
                    ("temp_c_x100", HssfValue::I16(2400)),
                    ("rh_pct_x100", HssfValue::U16(4500)),
                ],
            )
            .unwrap();
        let data_offset = writer.data_offset() as usize;
        let raw = writer.close(2000, 0, "TEST").unwrap();

        let mut bad_hdr = raw.clone();
        bad_hdr[20] ^= 0x01;
        assert!(matches!(
            HssfReader::parse(&bad_hdr),
            Err(HssfError::CrcMismatch { .. })
        ));

        let mut bad_body = raw.clone();
        bad_body[data_offset + 5] ^= 0xFF;
        let parsed_bad = HssfReader::parse(&bad_body).unwrap();
        assert!(!parsed_bad.all_crcs_valid());
        assert_eq!(parsed_bad.failed_checkpoints, 1);

        let trunc = HssfReader::parse(&raw[..raw.len() - 5]).unwrap();
        assert!(trunc.truncated);
        assert!(!trunc.is_cleanly_closed());
        assert_eq!(trunc.records_by_id(16).len(), 1);
    }

    #[test]
    fn multiple_summaries_in_single_segment() {
        let mut writer = HssfWriter::new(HssfWriterConfig {
            device_id: "DEV".into(),
            boot_id: 10,
            file_seq: 0,
            fw_ver: "1.0".into(),
            device_description: "Test".into(),
            rel_time_units: "ms".into(),
            tz_offset_mins: 0,
            user_schemas: watch_schemas(),
            block_buffer_capacity: 2048,
        })
        .unwrap();
        writer
            .append_record(
                16,
                &[
                    ("ts", HssfValue::I64(1000)),
                    ("temp_c_x100", HssfValue::I16(2500)),
                    ("rh_pct_x100", HssfValue::U16(5000)),
                ],
            )
            .unwrap();
        writer
            .append_summary(1500, 1_795_900_001_500, "CHKPT")
            .unwrap();
        writer
            .append_record(
                16,
                &[
                    ("ts", HssfValue::I64(2000)),
                    ("temp_c_x100", HssfValue::I16(2520)),
                    ("rh_pct_x100", HssfValue::U16(5010)),
                ],
            )
            .unwrap();

        let mid = HssfReader::parse(&writer.to_flushed_bytes(2000)).unwrap();
        assert!(mid.all_crcs_valid());
        assert!(!mid.ends_with_summary);
        assert_eq!(mid.summary.as_ref().unwrap().close_reason, "CHKPT");

        let final_bytes = writer.close(3000, 1_795_900_003_000, "REBOOT").unwrap();
        let final_parsed = HssfReader::parse(&final_bytes).unwrap();
        assert!(final_parsed.all_crcs_valid());
        assert!(final_parsed.ends_with_summary);
        assert_eq!(final_parsed.summary.as_ref().unwrap().close_reason, "REBOOT");
        assert_eq!(final_parsed.records_by_id(record_ids::SUMMARY).len(), 2);
    }
}
