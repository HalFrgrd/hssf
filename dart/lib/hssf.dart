import 'dart:convert';
import 'dart:typed_data';

/// Standard reserved HSSF v1 record IDs.
abstract final class HssfRecordIds {
  static const int timeSync = 1;
  static const int crcCheckpoint = 2;
  static const int summary = 3;
  static const int userMin = 16;
  static const int userMax = 254;
}

class HssfFormatException implements Exception {
  final String message;
  const HssfFormatException(this.message);

  @override
  String toString() => 'HssfFormatException: $message';
}

/// CRC-32/ISO-HDLC (poly 0x04C11DB7, reflected 0xEDB88320, init/xorout 0xFFFFFFFF).
abstract final class HssfCrc32 {
  static final Uint32List _table = _buildTable();

  static Uint32List _buildTable() {
    final table = Uint32List(256);
    for (int i = 0; i < 256; i++) {
      int c = i;
      for (int b = 0; b < 8; b++) {
        c = (c & 1) != 0 ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[i] = c;
    }
    return table;
  }

  static int update(int crc, Uint8List data, [int start = 0, int? end]) {
    final stop = end ?? data.length;
    int c = (~crc) & 0xFFFFFFFF;
    for (int i = start; i < stop; i++) {
      c = _table[(c ^ data[i]) & 0xFF] ^ (c >>> 8);
    }
    return (~c) & 0xFFFFFFFF;
  }
}

enum HssfScalarType {
  u8(1),
  i8(1),
  u16(2),
  i16(2),
  u32(4),
  i32(4),
  u64(8),
  i64(8),
  f32(4),
  f64(8),
  boolean(1),
  char(1);

  final int byteSize;
  const HssfScalarType(this.byteSize);

  String get specName => this == HssfScalarType.boolean ? 'bool' : name;

  static HssfScalarType parse(String raw) {
    return switch (raw) {
      'u8' => HssfScalarType.u8,
      'i8' => HssfScalarType.i8,
      'u16' => HssfScalarType.u16,
      'i16' => HssfScalarType.i16,
      'u32' => HssfScalarType.u32,
      'i32' => HssfScalarType.i32,
      'u64' => HssfScalarType.u64,
      'i64' => HssfScalarType.i64,
      'f32' => HssfScalarType.f32,
      'f64' => HssfScalarType.f64,
      'bool' => HssfScalarType.boolean,
      'char' => HssfScalarType.char,
      _ => throw HssfFormatException('Unknown scalar type "$raw"'),
    };
  }
}

class HssfFieldDef {
  final String name;
  final HssfScalarType scalar;
  final int? arrayLength;
  final int offset;

  const HssfFieldDef({
    required this.name,
    required this.scalar,
    required this.offset,
    this.arrayLength,
  });

  bool get isArray => arrayLength != null;
  int get byteLength => scalar.byteSize * (arrayLength ?? 1);

  String get typeSpec =>
      arrayLength != null ? '${scalar.specName}[$arrayLength]' : scalar.specName;

  Object decode(ByteData bd, Uint8List rawPayload) {
    if (arrayLength == null) {
      return _readScalar(bd, offset, scalar);
    }
    final count = arrayLength!;
    if (scalar == HssfScalarType.char) {
      int end = offset + count;
      int actualEnd = offset;
      while (actualEnd < end && rawPayload[actualEnd] != 0) {
        actualEnd++;
      }
      return utf8.decode(
        rawPayload.sublist(offset, actualEnd),
        allowMalformed: true,
      );
    }
    if (scalar == HssfScalarType.u8) {
      return Uint8List.fromList(rawPayload.sublist(offset, offset + count));
    }
    final out = <Object>[];
    for (int i = 0; i < count; i++) {
      out.add(_readScalar(bd, offset + i * scalar.byteSize, scalar));
    }
    return out;
  }

  static Object _readScalar(ByteData bd, int off, HssfScalarType t) {
    return switch (t) {
      HssfScalarType.u8 => bd.getUint8(off),
      HssfScalarType.i8 => bd.getInt8(off),
      HssfScalarType.u16 => bd.getUint16(off, Endian.little),
      HssfScalarType.i16 => bd.getInt16(off, Endian.little),
      HssfScalarType.u32 => bd.getUint32(off, Endian.little),
      HssfScalarType.i32 => bd.getInt32(off, Endian.little),
      HssfScalarType.u64 => bd.getUint64(off, Endian.little),
      HssfScalarType.i64 => bd.getInt64(off, Endian.little),
      HssfScalarType.f32 => bd.getFloat32(off, Endian.little),
      HssfScalarType.f64 => bd.getFloat64(off, Endian.little),
      HssfScalarType.boolean => bd.getUint8(off) != 0,
      HssfScalarType.char => String.fromCharCode(bd.getUint8(off)),
    };
  }
}

class HssfRecordSchema {
  final int id;
  final int payloadLength;
  final String name;
  final List<HssfFieldDef> fields;
  final String rawSpec;

  const HssfRecordSchema({
    required this.id,
    required this.payloadLength,
    required this.name,
    required this.fields,
    required this.rawSpec,
  });

  int get wireLength => 1 + payloadLength;

  /// Format without `<payloadLength>;`, e.g. `sht41;ts:i64;temp_c_x100:i16;rh_pct_x100:u16`.
  String get bodySpec {
    final sb = StringBuffer(name);
    for (final f in fields) {
      sb.write(';${f.name}:${f.typeSpec}');
    }
    return sb.toString();
  }

  static final RegExp _identRe = RegExp(r'^[a-zA-Z0-9_]+$');
  static final RegExp _arrayRe = RegExp(r'^([a-zA-Z0-9_]+)\[(\d+)\]$');

  static HssfRecordSchema parse(int id, String specValue) {
    if (id < 1 || id > HssfRecordIds.userMax) {
      throw HssfFormatException('Record ID $id out of valid range 1..254');
    }
    final parts = specValue.split(';');
    if (parts.length < 3) {
      throw HssfFormatException('Invalid rec_$id definition: "$specValue"');
    }
    final declaredLen = int.tryParse(parts[0]);
    if (declaredLen == null || declaredLen < 8 || declaredLen > 65535) {
      throw HssfFormatException('Invalid payload length in rec_$id: "${parts[0]}"');
    }
    final recName = parts[1];
    if (!_identRe.hasMatch(recName)) {
      throw HssfFormatException('Invalid record name "$recName" in rec_$id');
    }

    final fields = <HssfFieldDef>[];
    int runningOffset = 0;
    for (int i = 2; i < parts.length; i++) {
      final token = parts[i];
      final colon = token.indexOf(':');
      if (colon <= 0 || colon == token.length - 1) {
        throw HssfFormatException('Invalid field "$token" in rec_$id');
      }
      final fname = token.substring(0, colon);
      final ftypeRaw = token.substring(colon + 1);
      if (!_identRe.hasMatch(fname)) {
        throw HssfFormatException('Invalid field identifier "$fname" in rec_$id');
      }

      HssfScalarType scalar;
      int? arrLen;
      final m = _arrayRe.firstMatch(ftypeRaw);
      if (m != null) {
        scalar = HssfScalarType.parse(m.group(1)!);
        arrLen = int.parse(m.group(2)!);
        if (arrLen <= 0) {
          throw HssfFormatException('Invalid array length in "$token"');
        }
      } else {
        scalar = HssfScalarType.parse(ftypeRaw);
      }

      final def = HssfFieldDef(
        name: fname,
        scalar: scalar,
        arrayLength: arrLen,
        offset: runningOffset,
      );
      fields.add(def);
      runningOffset += def.byteLength;
    }

    if (fields.isEmpty ||
        fields.first.name != 'ts' ||
        fields.first.scalar != HssfScalarType.i64 ||
        fields.first.isArray) {
      throw HssfFormatException('rec_$id must start with ts:i64');
    }
    if (runningOffset != declaredLen) {
      throw HssfFormatException(
        'rec_$id ($recName) declared $declaredLen bytes, but fields sum to $runningOffset bytes',
      );
    }

    return HssfRecordSchema(
      id: id,
      payloadLength: declaredLen,
      name: recName,
      fields: List.unmodifiable(fields),
      rawSpec: specValue,
    );
  }
}

class HssfHeader {
  final int version;
  final int dataOffset;
  final int headerCrc32;
  final Map<String, String> metadata;
  final Map<int, HssfRecordSchema> schemas;
  final String rawText;

  const HssfHeader({
    required this.version,
    required this.dataOffset,
    required this.headerCrc32,
    required this.metadata,
    required this.schemas,
    required this.rawText,
  });

  String get deviceId => metadata['device_id'] ?? '';
  int get bootId => int.tryParse(metadata['boot_id'] ?? '') ?? 0;
  int get fileSeq => int.tryParse(metadata['file_seq'] ?? '') ?? 0;
  String get fwVer => metadata['fw_ver'] ?? '';
  String get deviceDescription => metadata['device_description'] ?? '';
  String get relTimeUnits => metadata['rel_time_units'] ?? 'ms';
  int get tzOffsetMins => int.tryParse(metadata['tz_offset_mins'] ?? '') ?? 0;

  double get unitToMillisFactor => switch (relTimeUnits) {
        's' => 1000.0,
        'ms' => 1.0,
        'us' => 0.001,
        'ns' => 0.000001,
        _ => 1.0,
      };
}

class HssfSummaryInfo {
  final int ts;
  final int utcTs;
  final int firstUtcTs;
  final int recordCount;
  final String closeReason;
  final int crc32;

  const HssfSummaryInfo({
    required this.ts,
    required this.utcTs,
    required this.firstUtcTs,
    required this.recordCount,
    required this.closeReason,
    required this.crc32,
  });
}

class HssfRecord {
  final int id;
  final HssfRecordSchema schema;
  final int offset;
  final int ts;
  final int? utcTs;
  final Uint8List payload;

  const HssfRecord({
    required this.id,
    required this.schema,
    required this.offset,
    required this.ts,
    required this.utcTs,
    required this.payload,
  });

  ByteData get payloadData =>
      ByteData.sublistView(payload, 0, payload.length);

  Map<String, Object> decodeFields() {
    final bd = payloadData;
    final map = <String, Object>{};
    for (final f in schema.fields) {
      map[f.name] = f.decode(bd, payload);
    }
    return map;
  }
}

class HssfParsedFile {
  final HssfHeader header;
  final List<HssfRecord> records;
  final HssfSummaryInfo? summary;
  final bool endsWithSummary;
  final int verifiedCheckpoints;
  final int failedCheckpoints;
  final bool truncated;

  const HssfParsedFile({
    required this.header,
    required this.records,
    required this.summary,
    required this.endsWithSummary,
    required this.verifiedCheckpoints,
    required this.failedCheckpoints,
    required this.truncated,
  });

  bool get allCrcsValid => failedCheckpoints == 0;
  bool get isCleanlyClosed => endsWithSummary;
}

abstract final class HssfReader {
  static const int fixedHeaderSize = 16;
  static const int maxLineLength = 512;
  static const int summaryWireSize = 45; // 1 + 44

  static const Set<String> _mandatoryKeys = {
    'device_id',
    'boot_id',
    'file_seq',
    'fw_ver',
    'device_description',
    'rel_time_units',
    'tz_offset_mins',
  };

  static const Map<int, String> _canonicalReservedSpecs = {
    HssfRecordIds.timeSync: '32;time_sync;ts:i64;unix_utc:i64;src:char[16]',
    HssfRecordIds.crcCheckpoint:
        '19;crc_checkpoint;ts:i64;marker:char[3];block_bytes:u32;crc32:u32',
    HssfRecordIds.summary:
        '44;summary;ts:i64;utc_ts:i64;first_utc_ts:i64;record_count:u32;close_reason:char[8];crc32:u32;marker:char[4]',
  };

  /// Parses and validates only the HSSF v1 fixed + flexible header.
  static HssfHeader parseHeader(Uint8List bytes) {
    if (bytes.length < fixedHeaderSize) {
      throw const HssfFormatException('File shorter than 16-byte fixed header');
    }
    if (bytes[0] != 0x48 ||
        bytes[1] != 0x53 ||
        bytes[2] != 0x53 ||
        bytes[3] != 0x46) {
      throw const HssfFormatException('Invalid magic (expected "HSSF")');
    }
    final version = bytes[4];
    if (version != 1) {
      throw HssfFormatException('Unsupported HSSF version $version');
    }
    if (bytes[5] != 0x4C) {
      throw HssfFormatException(
        'Unsupported endianness "${String.fromCharCode(bytes[5])}" (expected "L")',
      );
    }
    if (bytes[6] != 0 || bytes[7] != 0) {
      throw const HssfFormatException('Non-zero reserved fixed header bytes');
    }

    final bd = ByteData.sublistView(bytes, 0, fixedHeaderSize);
    final dataOffset = bd.getUint32(8, Endian.little);
    final expectedCrc = bd.getUint32(12, Endian.little);

    if (dataOffset < fixedHeaderSize ||
        (dataOffset & 7) != 0 ||
        dataOffset > bytes.length) {
      throw HssfFormatException(
        'Invalid data_offset=$dataOffset (file=${bytes.length} B)',
      );
    }

    int crc = HssfCrc32.update(0, bytes, 0, 12);
    crc = HssfCrc32.update(crc, bytes, fixedHeaderSize, dataOffset);
    if (crc != expectedCrc) {
      throw HssfFormatException(
        'Header CRC32 mismatch: computed 0x${crc.toRadixString(16)}, '
        'expected 0x${expectedCrc.toRadixString(16)}',
      );
    }

    int textEnd = dataOffset;
    bool inPad = false;
    int lineStart = fixedHeaderSize;
    final lines = <String>[];

    for (int i = fixedHeaderSize; i < dataOffset; i++) {
      final b = bytes[i];
      if (inPad) {
        if (b != 0) {
          throw const HssfFormatException('Non-zero byte inside header 8B padding');
        }
        continue;
      }
      if (b == 0) {
        if (i != lineStart || (dataOffset - i) > 7) {
          throw const HssfFormatException('Unexpected NUL byte in flexible header');
        }
        textEnd = i;
        inPad = true;
        continue;
      }
      if (b == 0x0D) {
        throw const HssfFormatException('CR (0x0D) is not permitted in header');
      }
      if (b == 0x0A) {
        final lineLen = i - lineStart;
        if (lineLen > maxLineLength) {
          throw HssfFormatException('Header line exceeds $maxLineLength bytes');
        }
        lines.add(utf8.decode(bytes.sublist(lineStart, i)));
        lineStart = i + 1;
      } else if ((i - lineStart + 1) >= maxLineLength) {
        throw HssfFormatException('Header line exceeds $maxLineLength bytes');
      }
    }

    if (!inPad && lineStart != dataOffset) {
      throw const HssfFormatException('Unterminated header line before data_offset');
    }

    final metadata = <String, String>{};
    final schemas = <int, HssfRecordSchema>{};
    final keyIdentRe = RegExp(r'^[a-zA-Z0-9_]+$');

    for (final line in lines) {
      if (line.isEmpty) continue;
      final eq = line.indexOf('=');
      if (eq <= 0) {
        throw HssfFormatException('Header line missing "=": "$line"');
      }
      final key = line.substring(0, eq);
      final val = line.substring(eq + 1);
      if (!keyIdentRe.hasMatch(key)) {
        throw HssfFormatException('Invalid header key "$key"');
      }
      if (key.startsWith('rec_')) {
        final id = int.tryParse(key.substring(4));
        if (id == null) {
          throw HssfFormatException('Invalid record definition key "$key"');
        }
        schemas[id] = HssfRecordSchema.parse(id, val);
      } else {
        metadata[key] = val;
      }
    }

    for (final req in _mandatoryKeys) {
      if (!metadata.containsKey(req)) {
        throw HssfFormatException('Missing mandatory header key "$req"');
      }
    }

    for (final entry in _canonicalReservedSpecs.entries) {
      final actual = schemas[entry.key];
      if (actual == null || actual.rawSpec != entry.value) {
        throw HssfFormatException(
          'Missing or non-canonical standard rec_${entry.key} definition',
        );
      }
    }

    return HssfHeader(
      version: version,
      dataOffset: dataOffset,
      headerCrc32: expectedCrc,
      metadata: Map.unmodifiable(metadata),
      schemas: Map.unmodifiable(schemas),
      rawText: utf8.decode(bytes.sublist(fixedHeaderSize, textEnd)),
    );
  }

  /// O(1) tail inspection for a sealed `rec_3=summary` (`"FSSH"`) record at EOF.
  static HssfSummaryInfo? tryReadTailSummary(
    Uint8List bytes, {
    int dataOffset = fixedHeaderSize,
  }) {
    if (bytes.length < dataOffset + summaryWireSize) return null;
    final start = bytes.length - summaryWireSize;
    if (bytes[start] != HssfRecordIds.summary) return null;
    if (bytes[bytes.length - 4] != 0x46 || // 'F'
        bytes[bytes.length - 3] != 0x53 || // 'S'
        bytes[bytes.length - 2] != 0x53 || // 'S'
        bytes[bytes.length - 1] != 0x48) {
      // 'H'
      return null;
    }
    final bd = ByteData.sublistView(bytes, start + 1, bytes.length);
    final expCrc = bd.getUint32(36, Endian.little);
    final actualCrc = HssfCrc32.update(0, bytes, start, start + 1 + 36);
    if (actualCrc != expCrc) return null;

    int reasonEnd = start + 1 + 28 + 8;
    int rStop = start + 1 + 28;
    while (rStop < reasonEnd && bytes[rStop] != 0) {
      rStop++;
    }

    return HssfSummaryInfo(
      ts: bd.getInt64(0, Endian.little),
      utcTs: bd.getInt64(8, Endian.little),
      firstUtcTs: bd.getInt64(16, Endian.little),
      recordCount: bd.getUint32(24, Endian.little),
      closeReason: utf8.decode(
        bytes.sublist(start + 1 + 28, rStop),
        allowMalformed: true,
      ),
      crc32: expCrc,
    );
  }

  /// Parses an entire `.hssf` byte buffer, verifying header, block CRC checkpoints, and summary.
  static HssfParsedFile parse(
    Uint8List bytes, {
    bool verifyCheckpoints = true,
  }) {
    final header = parseHeader(bytes);
    final tailSummary = tryReadTailSummary(bytes, dataOffset: header.dataOffset);

    bool hasUtc = false;
    int utcOffset = 0;

    if (tailSummary != null && tailSummary.utcTs != 0) {
      hasUtc = true;
      utcOffset = tailSummary.utcTs - tailSummary.ts;
    } else {
      // Pre-scan for the first time_sync record so records before the first time_sync
      // also receive UTC mapping per DESIGN.md ("Records before the first time_sync
      // use the first time_sync rel_ts to utc mapping").
      int scanPos = header.dataOffset;
      while (scanPos < bytes.length) {
        final rid = bytes[scanPos];
        if (rid == 0 || rid == 0xFF) break;
        final sch = header.schemas[rid];
        if (sch == null || scanPos + 1 + sch.payloadLength > bytes.length) {
          break;
        }
        if (rid == HssfRecordIds.timeSync) {
          final sbd = ByteData.sublistView(
            bytes,
            scanPos + 1,
            scanPos + 1 + sch.payloadLength,
          );
          final ts = sbd.getInt64(0, Endian.little);
          final unixUtc = sbd.getInt64(8, Endian.little);
          if (unixUtc != 0) {
            hasUtc = true;
            utcOffset = unixUtc - ts;
            break;
          }
        }
        scanPos += 1 + sch.payloadLength;
      }
    }

    final records = <HssfRecord>[];
    int verifiedCheckpoints = 0;
    int failedCheckpoints = 0;
    bool truncated = false;
    HssfSummaryInfo? lastValidSummary = tailSummary;

    int pos = header.dataOffset;
    while (pos < bytes.length) {
      final id = bytes[pos];
      if (id == 0x00 || id == 0xFF) {
        break;
      }
      final schema = header.schemas[id];
      if (schema == null) {
        throw HssfFormatException(
          'Unknown record ID $id at byte offset $pos',
        );
      }
      final wireLen = 1 + schema.payloadLength;
      if (pos + wireLen > bytes.length) {
        truncated = true;
        break;
      }

      final payload = Uint8List.sublistView(bytes, pos + 1, pos + wireLen);
      final pbd = ByteData.sublistView(payload);
      final ts = pbd.getInt64(0, Endian.little);

      if (id == HssfRecordIds.timeSync) {
        final unixUtc = pbd.getInt64(8, Endian.little);
        if (unixUtc != 0) {
          hasUtc = true;
          utcOffset = unixUtc - ts;
        }
      } else if (id == HssfRecordIds.crcCheckpoint && verifyCheckpoints) {
        final isMarkerOk = payload[8] == 0x43 && // 'C'
            payload[9] == 0x52 && // 'R'
            payload[10] == 0x43; // 'C'
        final blockBytes = pbd.getUint32(11, Endian.little);
        final expCrc = pbd.getUint32(15, Endian.little);
        if (!isMarkerOk ||
            blockBytes == 0 ||
            pos < header.dataOffset + blockBytes) {
          failedCheckpoints++;
        } else {
          final calcCrc = HssfCrc32.update(0, bytes, pos - blockBytes, pos);
          if (calcCrc == expCrc) {
            verifiedCheckpoints++;
          } else {
            failedCheckpoints++;
          }
        }
      } else if (id == HssfRecordIds.summary) {
        final isFssh = payload[40] == 0x46 &&
            payload[41] == 0x53 &&
            payload[42] == 0x53 &&
            payload[43] == 0x48;
        final expCrc = pbd.getUint32(36, Endian.little);
        final calcCrc = HssfCrc32.update(0, bytes, pos, pos + 1 + 36);
        if (!isFssh || calcCrc != expCrc) {
          failedCheckpoints++;
        } else {
          int rStop = 28;
          while (rStop < 36 && payload[rStop] != 0) {
            rStop++;
          }
          lastValidSummary = HssfSummaryInfo(
            ts: ts,
            utcTs: pbd.getInt64(8, Endian.little),
            firstUtcTs: pbd.getInt64(16, Endian.little),
            recordCount: pbd.getUint32(24, Endian.little),
            closeReason: utf8.decode(
              payload.sublist(28, rStop),
              allowMalformed: true,
            ),
            crc32: expCrc,
          );
        }
      }

      records.add(
        HssfRecord(
          id: id,
          schema: schema,
          offset: pos,
          ts: ts,
          utcTs: hasUtc ? (ts + utcOffset) : null,
          payload: payload,
        ),
      );

      pos += wireLen;
    }

    return HssfParsedFile(
      header: header,
      records: records,
      summary: lastValidSummary,
      endsWithSummary: tailSummary != null && !truncated,
      verifiedCheckpoints: verifiedCheckpoints,
      failedCheckpoints: failedCheckpoints,
      truncated: truncated,
    );
  }
}

class HssfUserSchemaDef {
  final int id;
  final int payloadLength;
  final String bodySpec;

  const HssfUserSchemaDef({
    required this.id,
    required this.payloadLength,
    required this.bodySpec,
  });
}

/// Spec-compliant HSSF v1 binary stream/file writer with automatic ~2 KB CRC checkpoints.
class HssfWriter {
  static const int _checkpointWireSize = 20; // 1 + 19
  static const int _summaryWireSize = 45; // 1 + 44

  final BytesBuilder _out = BytesBuilder(copy: false);
  final Uint8List _blockBuf;
  int _blockUsed = 0;
  int _dataOffset = 0;
  int _recordCount = 0;
  int _firstTs = 0;
  int _lastTs = 0;
  bool _hasFirstTs = false;
  bool _closed = false;

  int get dataOffset => _dataOffset;
  int get recordCount => _recordCount;
  int get length => _out.length + _blockUsed;

  HssfWriter({
    required String deviceId,
    required int bootId,
    required int fileSeq,
    required String fwVer,
    required String deviceDescription,
    required String relTimeUnits,
    required int tzOffsetMins,
    required List<HssfUserSchemaDef> userSchemas,
    int blockBufferCapacity = 2048,
  }) : _blockBuf = Uint8List(blockBufferCapacity < 128 ? 128 : blockBufferCapacity) {
    final flexSb = StringBuffer()
      ..writeln('device_id=$deviceId')
      ..writeln('boot_id=$bootId')
      ..writeln('file_seq=$fileSeq')
      ..writeln('fw_ver=$fwVer')
      ..writeln('device_description=$deviceDescription')
      ..writeln('rel_time_units=$relTimeUnits')
      ..writeln('tz_offset_mins=$tzOffsetMins')
      ..writeln('rec_1=32;time_sync;ts:i64;unix_utc:i64;src:char[16]')
      ..writeln(
          'rec_2=19;crc_checkpoint;ts:i64;marker:char[3];block_bytes:u32;crc32:u32')
      ..writeln(
          'rec_3=44;summary;ts:i64;utc_ts:i64;first_utc_ts:i64;record_count:u32;close_reason:char[8];crc32:u32;marker:char[4]');

    for (final s in userSchemas) {
      if (s.id < HssfRecordIds.userMin || s.id > HssfRecordIds.userMax) {
        throw ArgumentError('User schema ID ${s.id} must be in 16..254');
      }
      // Validate schema syntax up front
      HssfRecordSchema.parse(s.id, '${s.payloadLength};${s.bodySpec}');
      flexSb.writeln('rec_${s.id}=${s.payloadLength};${s.bodySpec}');
    }

    final flexBytes = Uint8List.fromList(utf8.encode(flexSb.toString()));
    final rawEnd = HssfReader.fixedHeaderSize + flexBytes.length;
    final padLen = (8 - (rawEnd & 7)) & 7;
    _dataOffset = rawEnd + padLen;
    final padBytes = Uint8List(padLen);

    final fixed = Uint8List(HssfReader.fixedHeaderSize);
    fixed[0] = 0x48; // 'H'
    fixed[1] = 0x53; // 'S'
    fixed[2] = 0x53; // 'S'
    fixed[3] = 0x46; // 'F'
    fixed[4] = 1;
    fixed[5] = 0x4C; // 'L'
    final fbd = ByteData.sublistView(fixed);
    fbd.setUint32(8, _dataOffset, Endian.little);

    int crc = HssfCrc32.update(0, fixed, 0, 12);
    crc = HssfCrc32.update(crc, flexBytes);
    if (padLen > 0) {
      crc = HssfCrc32.update(crc, padBytes);
    }
    fbd.setUint32(12, crc, Endian.little);

    _out.add(fixed);
    _out.add(flexBytes);
    if (padLen > 0) {
      _out.add(padBytes);
    }
  }

  void appendPayload(int id, Uint8List payload) {
    if (_closed) {
      throw StateError('HssfWriter is already closed');
    }
    if (id <= 0 || id == 0xFF || payload.length < 8) {
      throw ArgumentError('Invalid HSSF record id=$id or payload length=${payload.length}');
    }
    final wireLen = 1 + payload.length;
    if (wireLen + _checkpointWireSize > _blockBuf.length) {
      throw ArgumentError('Record wire length $wireLen exceeds block buffer');
    }

    final bd = ByteData.sublistView(payload);
    final ts = bd.getInt64(0, Endian.little);

    if (_blockUsed + wireLen + _checkpointWireSize > _blockBuf.length) {
      flush(ts);
    }

    _blockBuf[_blockUsed] = id;
    _blockBuf.setRange(_blockUsed + 1, _blockUsed + wireLen, payload);
    _blockUsed += wireLen;

    if (!_hasFirstTs) {
      _firstTs = ts;
      _hasFirstTs = true;
    }
    if (ts > _lastTs || _recordCount == 0) {
      _lastTs = ts;
    }
    _recordCount++;
  }

  void appendTimeSync({
    required int ts,
    required int unixUtc,
    required String src,
  }) {
    final p = Uint8List(32);
    final bd = ByteData.sublistView(p);
    bd.setInt64(0, ts, Endian.little);
    bd.setInt64(8, unixUtc, Endian.little);
    _writePaddedAscii(p, 16, 16, src);
    appendPayload(HssfRecordIds.timeSync, p);
  }

  void flush(int ts) {
    if (_blockUsed == 0) return;
    final effTs = (_hasFirstTs && ts < _lastTs) ? _lastTs : ts;
    final blkCrc = HssfCrc32.update(0, _blockBuf, 0, _blockUsed);

    final cpOff = _blockUsed;
    _blockBuf[cpOff] = HssfRecordIds.crcCheckpoint;
    final bd = ByteData.sublistView(
      _blockBuf,
      cpOff + 1,
      cpOff + _checkpointWireSize,
    );
    bd.setInt64(0, effTs, Endian.little);
    _blockBuf[cpOff + 9] = 0x43; // 'C'
    _blockBuf[cpOff + 10] = 0x52; // 'R'
    _blockBuf[cpOff + 11] = 0x43; // 'C'
    bd.setUint32(11, _blockUsed, Endian.little);
    bd.setUint32(15, blkCrc, Endian.little);

    _out.add(Uint8List.fromList(_blockBuf.sublist(0, cpOff + _checkpointWireSize)));
    _blockUsed = 0;
    _recordCount++;
    _lastTs = effTs;
  }

  /// Appends a `rec_3=summary` (`FSSH`) checkpoint record without closing the
  /// writer, allowing subsequent records and later summaries to be appended.
  void appendSummary({
    required int ts,
    required int utcTs,
    required String reason,
  }) {
    if (_closed) {
      throw StateError('HssfWriter is already closed');
    }
    final effTs = (_hasFirstTs && ts < _lastTs) ? _lastTs : ts;
    flush(effTs);

    final wire = Uint8List(_summaryWireSize);
    wire[0] = HssfRecordIds.summary;
    final bd = ByteData.sublistView(wire, 1, _summaryWireSize);
    final firstUtc =
        (utcTs != 0 && _hasFirstTs) ? (utcTs - effTs + _firstTs) : utcTs;
    bd.setInt64(0, effTs, Endian.little);
    bd.setInt64(8, utcTs, Endian.little);
    bd.setInt64(16, firstUtc, Endian.little);
    bd.setUint32(24, _recordCount, Endian.little);
    _writePaddedAscii(wire, 1 + 28, 8, reason);
    wire[41] = 0x46; // 'F'
    wire[42] = 0x53; // 'S'
    wire[43] = 0x53; // 'S'
    wire[44] = 0x48; // 'H'

    final sumCrc = HssfCrc32.update(0, wire, 0, 1 + 36);
    bd.setUint32(36, sumCrc, Endian.little);

    _out.add(wire);
    _recordCount++;
    _lastTs = effTs;
  }

  Uint8List close({
    required int ts,
    required int utcTs,
    required String reason,
  }) {
    if (_closed) {
      return _out.toBytes();
    }
    appendSummary(ts: ts, utcTs: utcTs, reason: reason);
    _closed = true;
    return _out.toBytes();
  }

  /// Returns flushed bytes plus any unclosed buffered records (flushing a checkpoint first).
  Uint8List toFlushedBytes(int ts) {
    flush(ts);
    return _out.toBytes();
  }

  static void _writePaddedAscii(
    Uint8List dst,
    int offset,
    int capacity,
    String text,
  ) {
    final encoded = utf8.encode(text);
    final copyLen = encoded.length < capacity ? encoded.length : capacity;
    for (int i = 0; i < capacity; i++) {
      dst[offset + i] = i < copyLen ? encoded[i] : 0;
    }
  }
}
