import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from hssf import (
    HssfFormatError,
    HssfReader,
    HssfRecordIds,
    HssfUserSchemaDef,
    HssfWriter,
    load_directory,
    load_zip,
)


WATCH_SCHEMAS = [
    HssfUserSchemaDef(16, 12, "sht41;ts:i64;temp_c_x100:i16;rh_pct_x100:u16"),
    HssfUserSchemaDef(17, 12, "bmi270_steps;ts:i64;steps:u16;activity:u8;dur_s:u8"),
    HssfUserSchemaDef(18, 12, "npm1300_power;ts:i64;vbat_mv:u16;soc_pct:u8;usb_present:bool"),
]


class TestHssfV1(unittest.TestCase):
    def test_roundtrip_all_types_negative_ts_and_checkpoints(self) -> None:
        schemas = [
            *WATCH_SCHEMAS,
            HssfUserSchemaDef(
                20,
                35,
                "mixed;ts:i64;a:i8;b:u32;c:f32;d:f64;flag:bool;ch:char;arr:u16[2];tag:char[4]",
            ),
        ]
        writer = HssfWriter(
            device_id="56F7DE79C0307371",
            boot_id=116,
            file_seq=0,
            fw_ver="4263c3c",
            device_description="SmartWatch rev13",
            rel_time_units="ms",
            tz_offset_mins=0,
            user_schemas=schemas,
            block_buffer_capacity=160,  # force multiple CRC checkpoints
        )
        writer.append_time_sync(ts=1000, unix_utc=1795900001000, src="BLE")
        writer.append_record(16, ts=-500, temp_c_x100=-250, rh_pct_x100=5432)
        writer.append_record(
            20,
            ts=2500,
            a=-42,
            b=0xDEADBEEF,
            c=1.5,
            d=-3.25,
            flag=True,
            ch="Z",
            arr=[100, 65000],
            tag="OK",
        )
        for i in range(15):
            writer.append_record(
                18,
                ts=10000 + i * 60000,
                vbat_mv=4100 - i,
                soc_pct=95 - (i // 3),
                usb_present=(i == 0),
            )
        raw = writer.close(ts=900000, utc_ts=1795900900000, reason="CLEAN")

        parsed = HssfReader.parse(raw)
        self.assertTrue(parsed.all_crcs_valid)
        self.assertTrue(parsed.is_cleanly_closed)
        self.assertFalse(parsed.truncated)
        self.assertGreaterEqual(parsed.verified_checkpoints, 2)
        self.assertEqual(parsed.header.boot_id, 116)
        self.assertEqual(parsed.header.device_id, "56F7DE79C0307371")
        self.assertIsNotNone(parsed.summary)
        self.assertEqual(parsed.summary.close_reason, "CLEAN")

        sht = parsed.records_by_name("sht41")[0]
        self.assertEqual(sht.ts, -500)
        self.assertEqual(sht.decode_fields(), {"ts": -500, "temp_c_x100": -250, "rh_pct_x100": 5432})

        mix = parsed.records_by_id(20)[0].decode_fields()
        self.assertEqual(mix["a"], -42)
        self.assertEqual(mix["b"], 0xDEADBEEF)
        self.assertAlmostEqual(mix["c"], 1.5, places=6)
        self.assertAlmostEqual(mix["d"], -3.25, places=12)
        self.assertTrue(mix["flag"])
        self.assertEqual(mix["ch"], "Z")
        self.assertEqual(mix["arr"], [100, 65000])
        self.assertEqual(mix["tag"], "OK")

    def test_multi_anchor_utc_interpolation(self) -> None:
        writer = HssfWriter(
            device_id="DEV",
            boot_id=1,
            file_seq=0,
            fw_ver="1.0",
            device_description="Test",
            rel_time_units="ms",
            tz_offset_mins=0,
            user_schemas=WATCH_SCHEMAS,
        )
        # Anchor 1: ts=0 -> utc=1000000
        # Anchor 2: ts=10000 -> utc=1009900 (watch ran 100 ms fast over 10s!)
        writer.append_time_sync(ts=0, unix_utc=1000000, src="BLE")
        writer.append_record(16, ts=5000, temp_c_x100=2500, rh_pct_x100=5000)
        writer.append_time_sync(ts=10000, unix_utc=1009900, src="BLE")
        raw = writer.to_flushed_bytes(10000)

        step_parsed = HssfReader.parse(raw, interpolate_utc=False)
        interp_parsed = HssfReader.parse(raw, interpolate_utc=True)
        self.assertEqual(step_parsed.records_by_id(16)[0].utc_ts, 1005000)
        self.assertEqual(interp_parsed.records_by_id(16)[0].utc_ts, 1004950)

    def test_corrupt_header_and_corrupt_checkpoint_and_truncation(self) -> None:
        writer = HssfWriter(
            device_id="DEV",
            boot_id=2,
            file_seq=0,
            fw_ver="1.0",
            device_description="Test",
            rel_time_units="ms",
            tz_offset_mins=0,
            user_schemas=WATCH_SCHEMAS,
        )
        writer.append_record(16, ts=1000, temp_c_x100=2400, rh_pct_x100=4500)
        raw = bytearray(writer.close(ts=2000, utc_ts=0, reason="TEST"))

        # Corrupt header byte -> raises HssfFormatError
        bad_hdr = bytearray(raw)
        bad_hdr[20] ^= 0x01
        with self.assertRaises(HssfFormatError):
            HssfReader.parse(bad_hdr)

        # Corrupt payload byte -> checkpoint fails
        bad_body = bytearray(raw)
        bad_body[writer.data_offset + 5] ^= 0xFF
        parsed_bad = HssfReader.parse(bad_body)
        self.assertFalse(parsed_bad.all_crcs_valid)
        self.assertEqual(parsed_bad.failed_checkpoints, 1)

        # Truncate mid-summary -> truncated=True, earlier records still readable
        trunc = HssfReader.parse(raw[:-5])
        self.assertTrue(trunc.truncated)
        self.assertFalse(trunc.is_cleanly_closed)
        self.assertEqual(len(trunc.records_by_id(16)), 1)

    def test_load_directory_and_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            for boot in (1, 2):
                w = HssfWriter(
                    device_id="DEV",
                    boot_id=boot,
                    file_seq=0,
                    fw_ver="1.0",
                    device_description="Test",
                    rel_time_units="ms",
                    tz_offset_mins=0,
                    user_schemas=WATCH_SCHEMAS,
                )
                w.append_record(16, ts=1000 * boot, temp_c_x100=2500 + boot * 10, rh_pct_x100=5000)
                (tdir / f"b{boot:05d}_000.hssf").write_bytes(
                    w.close(ts=2000 * boot, utc_ts=1795900000000 + boot * 1000, reason="CLEAN")
                )

            dir_loaded = load_directory(tdir)
            self.assertEqual([f.header.boot_id for f in dir_loaded], [1, 2])

            zpath = tdir / "export.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                for f in sorted(tdir.glob("*.hssf")):
                    zf.write(f, arcname=f.name)

            zip_loaded = load_zip(zpath)
            self.assertEqual([f.header.boot_id for f in zip_loaded], [1, 2])
            self.assertTrue(all(f.all_crcs_valid for f in zip_loaded))

    def test_multiple_summaries_in_single_segment(self) -> None:
        w = HssfWriter(
            device_id="DEV",
            boot_id=10,
            file_seq=0,
            fw_ver="1.0",
            device_description="Test",
            rel_time_units="ms",
            tz_offset_mins=0,
            user_schemas=WATCH_SCHEMAS,
        )
        w.append_record(16, ts=1000, temp_c_x100=2500, rh_pct_x100=5000)
        w.append_summary(ts=1500, utc_ts=1795900001500, reason="CHKPT")

        # After a checkpoint summary, appending more records makes ends_with_summary False
        w.append_record(16, ts=2000, temp_c_x100=2520, rh_pct_x100=5010)
        mid = HssfReader.parse(w.to_flushed_bytes(2000))
        self.assertTrue(mid.all_crcs_valid)
        self.assertFalse(mid.ends_with_summary)
        self.assertIsNotNone(mid.summary)
        self.assertEqual(mid.summary.close_reason, "CHKPT")

        # Appending a final summary seals the file cleanly with the latest summary
        final_bytes = w.close(ts=3000, utc_ts=1795900003000, reason="REBOOT")
        final = HssfReader.parse(final_bytes)
        self.assertTrue(final.all_crcs_valid)
        self.assertTrue(final.ends_with_summary)
        self.assertIsNotNone(final.summary)
        self.assertEqual(final.summary.close_reason, "REBOOT")
        self.assertEqual(len(final.records_by_id(HssfRecordIds.SUMMARY)), 2)


if __name__ == "__main__":
    unittest.main()
