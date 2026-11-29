import 'dart:io';
import 'dart:typed_data';
import '../lib/hssf.dart';

void main(List<String> args) {
  _testRoundTripAndLateTimeSync();
  _testPowerLossTruncationAndErasedFlash();
  _testMultipleSummaries();
  if (args.isNotEmpty) {
    // Optional cross-language C <-> Dart file verification path
    final cBytes = File(args[0]).readAsBytesSync();
    final parsed = HssfReader.parse(cBytes);
    assert(parsed.allCrcsValid, 'C-generated HSSF file failed CRC in Dart!');
    assert(!parsed.truncated, 'C-generated HSSF file unexpectedly truncated!');
    assert(parsed.isCleanlyClosed, 'C-generated HSSF file missing FSSH summary!');

    if (args.length >= 2) {
      // Also emit a Dart-generated HSSF file for C hssf_reader verification
      final w = HssfWriter(
        deviceId: 'DART_CROSS_CHECK',
        bootId: 77,
        fileSeq: 0,
        fwVer: 'dart_1.0',
        deviceDescription: 'Dart HSSF Writer Cross Test',
        relTimeUnits: 'ms',
        tzOffsetMins: 60,
        userSchemas: const [
          HssfUserSchemaDef(
            id: 16,
            payloadLength: 12,
            bodySpec: 'sht41;ts:i64;temp_c_x100:i16;rh_pct_x100:u16',
          ),
        ],
      );
      const baseUtc = 1795800000000;
      w.appendTimeSync(ts: 1000, unixUtc: baseUtc + 1000, src: 'BLE');
      for (int i = 0; i < 50; i++) {
        final p = Uint8List(12);
        final bd = ByteData.sublistView(p);
        bd.setInt64(0, 2000 + i * 1000, Endian.little);
        bd.setInt16(8, 2150 + i, Endian.little);
        bd.setUint16(10, 4800 + i, Endian.little);
        w.appendPayload(16, p);
      }
      final outBytes = w.close(
        ts: 52000,
        utcTs: baseUtc + 52000,
        reason: 'ROTATE',
      );
      File(args[1]).writeAsBytesSync(outBytes);
    }
    stdout.writeln(
      '[PASS] Cross-language C <-> Dart HSSF interop (${parsed.records.length} records, '
      '${parsed.verifiedCheckpoints} CRC checkpoints verified)',
    );
  }
  stdout.writeln('All Dart HSSF v1 tests passed!');
}

void _testRoundTripAndLateTimeSync() {
  final w = HssfWriter(
    deviceId: 'A1B2C3D4E5F60718',
    bootId: 42,
    fileSeq: 0,
    fwVer: 'rev13_abc123',
    deviceDescription: 'SmartWatch rev13',
    relTimeUnits: 'ms',
    tzOffsetMins: 60,
    blockBufferCapacity: 256,
    userSchemas: const [
      HssfUserSchemaDef(
        id: 16,
        payloadLength: 12,
        bodySpec: 'sht41;ts:i64;temp_c_x100:i16;rh_pct_x100:u16',
      ),
      HssfUserSchemaDef(
        id: 17,
        payloadLength: 12,
        bodySpec: 'bmi270_steps;ts:i64;steps:u16;activity:u8;dur_s:u8',
      ),
      HssfUserSchemaDef(
        id: 18,
        payloadLength: 12,
        bodySpec: 'npm1300_power;ts:i64;vbat_mv:u16;soc_pct:u8;usb_present:bool',
      ),
    ],
  );

  // Write early records BEFORE BLE time sync
  final pSht = Uint8List(12);
  ByteData.sublistView(pSht)
    ..setInt64(0, 1000, Endian.little)
    ..setInt16(8, -245, Endian.little)
    ..setUint16(10, 6250, Endian.little);
  w.appendPayload(16, pSht);

  // Late BLE time sync at ts = 5000 ms
  const baseUtc = 1795850000000;
  w.appendTimeSync(ts: 5000, unixUtc: baseUtc + 5000, src: 'BLE');

  // Force multiple 256B block flushes
  for (int i = 0; i < 40; i++) {
    final pPwr = Uint8List(12);
    ByteData.sublistView(pPwr)
      ..setInt64(0, 6000 + i * 1000, Endian.little)
      ..setUint16(8, 3980 - i, Endian.little)
      ..setUint8(10, 88)
      ..setUint8(11, i % 2);
    w.appendPayload(18, pPwr);
  }

  final bytes = w.close(
    ts: 50000,
    utcTs: baseUtc + 50000,
    reason: 'REBOOT',
  );

  final parsed = HssfReader.parse(bytes);
  assert(parsed.header.bootId == 42);
  assert(parsed.header.tzOffsetMins == 60);
  assert(parsed.allCrcsValid);
  assert(parsed.verifiedCheckpoints >= 2);
  assert(parsed.isCleanlyClosed);
  assert(parsed.summary!.closeReason == 'REBOOT');
  assert(parsed.summary!.firstUtcTs == baseUtc + 1000);

  // First record (before time_sync) resolved its exact UTC timestamp!
  final first = parsed.records.first;
  assert(first.id == 16 && first.utcTs == baseUtc + 1000);
  final fields = first.decodeFields();
  assert(fields['temp_c_x100'] == -245);
  assert(fields['rh_pct_x100'] == 6250);
  stdout.writeln('[PASS] _testRoundTripAndLateTimeSync');
}

void _testPowerLossTruncationAndErasedFlash() {
  final w = HssfWriter(
    deviceId: 'DEV01',
    bootId: 3,
    fileSeq: 0,
    fwVer: '0.1',
    deviceDescription: 'Watch',
    relTimeUnits: 'ms',
    tzOffsetMins: 0,
    userSchemas: const [
      HssfUserSchemaDef(
        id: 16,
        payloadLength: 12,
        bodySpec: 'sht41;ts:i64;temp_c_x100:i16;rh_pct_x100:u16',
      ),
    ],
  );
  const baseUtc = 1795850000000;
  w.appendTimeSync(ts: 500, unixUtc: baseUtc + 500, src: 'RTC');
  final p = Uint8List(12);
  ByteData.sublistView(p)
    ..setInt64(0, 1500, Endian.little)
    ..setInt16(8, 2200, Endian.little)
    ..setUint16(10, 5000, Endian.little);
  w.appendPayload(16, p);

  final flushed = w.toFlushedBytes(1500);

  // 1. Trailing 0xFF erased-flash padding -> clean EOF, not truncated
  final withFf = Uint8List(flushed.length + 4)..setAll(0, flushed);
  withFf.fillRange(flushed.length, withFf.length, 0xFF);
  final p1 = HssfReader.parse(withFf);
  assert(!p1.truncated && p1.allCrcsValid && !p1.isCleanlyClosed);
  assert(p1.records.first.utcTs == baseUtc + 500);

  // 2. Partial mid-record power loss (5 bytes) -> truncated = true, prior records intact
  final partial = Uint8List.fromList([...flushed, 16, 1, 2, 3, 4]);
  final p2 = HssfReader.parse(partial);
  assert(p2.truncated && p2.allCrcsValid);
  assert(p2.records.where((r) => r.id == 16).length == 1);
  stdout.writeln('[PASS] _testPowerLossTruncationAndErasedFlash');
}

void _testMultipleSummaries() {
  final w = HssfWriter(
    deviceId: 'MULTI_SUM',
    bootId: 12,
    fileSeq: 0,
    fwVer: '1.0',
    deviceDescription: 'Watch',
    relTimeUnits: 'ms',
    tzOffsetMins: 0,
    userSchemas: const [
      HssfUserSchemaDef(
        id: 16,
        payloadLength: 12,
        bodySpec: 'sht41;ts:i64;temp_c_x100:i16;rh_pct_x100:u16',
      ),
    ],
  );
  const baseUtc = 1795850000000;
  final p1 = Uint8List(12);
  ByteData.sublistView(p1)
    ..setInt64(0, 1000, Endian.little)
    ..setInt16(8, 2200, Endian.little)
    ..setUint16(10, 5000, Endian.little);
  w.appendPayload(16, p1);
  w.appendSummary(ts: 1500, utcTs: baseUtc + 1500, reason: 'CHKPT');

  // Continuing to append after a CHKPT summary leaves endsWithSummary == false
  final p2 = Uint8List(12);
  ByteData.sublistView(p2)
    ..setInt64(0, 2000, Endian.little)
    ..setInt16(8, 2250, Endian.little)
    ..setUint16(10, 5050, Endian.little);
  w.appendPayload(16, p2);
  final mid = HssfReader.parse(w.toFlushedBytes(2000));
  assert(mid.allCrcsValid && !mid.endsWithSummary && !mid.isCleanlyClosed);
  assert(mid.summary != null && mid.summary!.closeReason == 'CHKPT');

  // Final close appends a second summary at EOF
  final closed = HssfReader.parse(
    w.close(ts: 3000, utcTs: baseUtc + 3000, reason: 'REBOOT'),
  );
  assert(closed.allCrcsValid && closed.endsWithSummary && closed.isCleanlyClosed);
  assert(closed.summary != null && closed.summary!.closeReason == 'REBOOT');
  assert(closed.records.where((r) => r.id == HssfRecordIds.summary).length == 2);
  stdout.writeln('[PASS] _testMultipleSummaries');
}
