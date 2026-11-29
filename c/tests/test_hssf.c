/*
 * Unit Tests for Minimalist HSSF C99 Single-Header Implementation
 */
#define HSSF_IMPLEMENTATION
#include "../hssf.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

struct HSSF_PACKED rec_steps {
	uint64_t ts;
	uint16_t count;
};

struct HSSF_PACKED rec_sht41 {
	uint64_t ts;
	int16_t  temp_c_x100;
	uint16_t rh_x100;
};

struct mem_file {
	uint8_t buf[65536];
	size_t  len;
};

static int mem_write(void *ctx, const void *data, size_t len)
{
	struct mem_file *m = (struct mem_file *)ctx;
	if (m->len + len > sizeof(m->buf)) {
		return -1;
	}
	memcpy(m->buf + m->len, data, len);
	m->len += len;
	return 0;
}

static int mem_read(void *ctx, uint32_t offset, void *out, size_t len, size_t *actual)
{
	const struct mem_file *m = (const struct mem_file *)ctx;
	if (offset >= m->len) {
		*actual = 0U;
		return 0;
	}
	size_t avail = m->len - offset;
	size_t n = (len < avail) ? len : avail;
	memcpy(out, m->buf + offset, n);
	*actual = n;
	return 0;
}

static void test_roundtrip_late_timesync_and_summary(void)
{
	struct mem_file mf = { .len = 0 };
	uint8_t wbuf[1024];

	const struct hssf_rec_def defs[] = {
		{ 16, sizeof(struct rec_steps), "bmi270_steps_per_min;ts:u64;count:u16" },
		{ 200, sizeof(struct rec_sht41), "sht41;ts:u64;temp_celsius_by100:i16;rel_hum_by100:u16" },
	};

	struct hssf_writer_cfg cfg = {
		.device_id = "F556DFA68E73",
		.boot_id = 114,
		.file_seq = 0,
		.fw_ver = "rev13_deadbeef",
		.device_description = "Hasio Rev13 A (hw=1.0)",
		.rel_time_units = "ms",
		.tz_offset_mins = 60,
		.records = defs,
		.record_count = 2,
		.buf = wbuf,
		.buf_cap = sizeof(wbuf),
		.write_fn = mem_write,
		.ctx = &mf,
	};

	struct hssf_writer w;
	assert(hssf_writer_open(&w, &cfg) == HSSF_OK);
	assert((w.data_offset % 8U) == 0U);

	/* 1. Boot without UTC known yet */
	struct rec_steps s1 = { .ts = 1000, .count = 12 };
	struct rec_sht41 e1 = { .ts = 2000, .temp_c_x100 = 2145, .rh_x100 = 4850 };
	assert(hssf_writer_append(&w, 16, &s1, sizeof(s1)) == HSSF_OK);
	assert(hssf_writer_append(&w, 200, &e1, sizeof(e1)) == HSSF_OK);

	/* 2. Acquire BLE time sync later at ts = 5000 ms */
	const int64_t base_utc = 1795800000000LL;
	assert(hssf_writer_time_sync(&w, 5000, base_utc + 5000, "BLE_4F05") == HSSF_OK);

	/* 3. Write another sensor record + close with summary ("FSSH") */
	struct rec_sht41 e2 = { .ts = 6000, .temp_c_x100 = -325, .rh_x100 = 8100 };
	assert(hssf_writer_append(&w, 200, &e2, sizeof(e2)) == HSSF_OK);
	assert(hssf_writer_close(&w, 7000, base_utc + 7000, "ROTATE") == HSSF_OK);

	/* 4. Read back: 1-pass UTC timestamps resolved from EOF summary */
	uint8_t rbuf[1024];
	struct hssf_reader r;
	assert(hssf_reader_open(&r, mem_read, &mf, (uint32_t)mf.len, rbuf, sizeof(rbuf)) == HSSF_OK);
	assert(r.has_utc == true);

	struct hssf_record rec;
	uint32_t seen = 0U;
	while (hssf_reader_next(&r, &rec, rbuf, sizeof(rbuf)) == HSSF_OK) {
		assert(rec.has_utc == true);
		assert(rec.utc_ts == base_utc + (int64_t)rec.ts);
		if (seen == 0U) {
			struct rec_steps out_s;
			memcpy(&out_s, rec.payload, sizeof(out_s));
			assert(rec.id == 16 && out_s.count == 12);
		} else if (seen == 1U) {
			struct rec_sht41 out_e;
			memcpy(&out_e, rec.payload, sizeof(out_e));
			assert(rec.id == 200 && out_e.temp_c_x100 == 2145 && out_e.rh_x100 == 4850);
		} else if (seen == 5U) {
			struct hssf_summary sum;
			memcpy(&sum, rec.payload, sizeof(sum));
			assert(rec.id == HSSF_REC_SUMMARY);
			assert(sum.first_utc_ts == base_utc + 1000);
			assert(sum.record_count == 5U);
		}
		seen++;
	}
	assert(seen == 6U);
	assert(!r.truncated);
	printf("[PASS] test_roundtrip_late_timesync_and_summary (file=%zu B, header=%u B)\n",
	       mf.len, r.data_offset);
}

static void test_power_loss_erased_flash_and_tail_seek(void)
{
	struct mem_file mf = { .len = 0 };
	uint8_t wbuf[512];

	const struct hssf_rec_def defs[] = {
		{ 17, sizeof(struct rec_sht41), "sht41;ts:u64;temp_celsius_by100:i16;rel_hum_by100:u16" },
	};
	struct hssf_writer_cfg cfg = {
		.device_id = "WATCH01",
		.boot_id = 1,
		.file_seq = 3,
		.fw_ver = "0.1.0",
		.device_description = "Test",
		.rel_time_units = "s",
		.tz_offset_mins = 0,
		.records = defs,
		.record_count = 1,
		.buf = wbuf,
		.buf_cap = sizeof(wbuf),
		.write_fn = mem_write,
		.ctx = &mf,
	};

	struct hssf_writer w;
	assert(hssf_writer_open(&w, &cfg) == HSSF_OK);

	for (uint32_t i = 0; i < 200; i++) {
		struct rec_sht41 e = { .ts = 100 + i, .temp_c_x100 = (int16_t)(2000 + i), .rh_x100 = 5000 };
		assert(hssf_writer_append(&w, 17, &e, sizeof(e)) == HSSF_OK);
	}
	assert(hssf_writer_flush(&w, 300) == HSSF_OK);

	uint8_t rbuf[1024];
	struct hssf_reader r;
	assert(hssf_reader_open(&r, mem_read, &mf, (uint32_t)mf.len, rbuf, sizeof(rbuf)) == HSSF_OK);
	assert(hssf_reader_seek_tail(&r, 900U, rbuf, sizeof(rbuf)) == HSSF_OK);
	assert(r.pos > r.data_offset && r.pos < r.file_size);

	struct hssf_record rec;
	uint64_t last_ts = 0;
	while (hssf_reader_next(&r, &rec, rbuf, sizeof(rbuf)) == HSSF_OK) {
		if (rec.id == 17) {
			last_ts = rec.ts;
		}
	}
	assert(last_ts == 299U);

	/* 1. Single 0xFF erased-flash byte at end of sector -> clean EOF, NOT truncated! */
	mf.buf[mf.len++] = 0xFFU;
	assert(hssf_reader_open(&r, mem_read, &mf, (uint32_t)mf.len, rbuf, sizeof(rbuf)) == HSSF_OK);
	uint32_t cnt = 0U;
	while (hssf_reader_next(&r, &rec, rbuf, sizeof(rbuf)) == HSSF_OK) {
		if (rec.id == 17) cnt++;
	}
	assert(cnt == 200U && !r.truncated);
	mf.len--;

	/* 2. Mid-record power loss (5 partial bytes) -> yields 200 valid records + truncated=true */
	uint8_t partial[5] = { 17, 1, 2, 3, 4 };
	memcpy(mf.buf + mf.len, partial, sizeof(partial));
	mf.len += sizeof(partial);

	assert(hssf_reader_open(&r, mem_read, &mf, (uint32_t)mf.len, rbuf, sizeof(rbuf)) == HSSF_OK);
	cnt = 0U;
	while (hssf_reader_next(&r, &rec, rbuf, sizeof(rbuf)) == HSSF_OK) {
		if (rec.id == 17) cnt++;
	}
	assert(cnt == 200U && r.truncated);
	printf("[PASS] test_power_loss_erased_flash_and_tail_seek\n");
}

static void test_unbounded_15kb_header_with_256b_buffer(void)
{
	struct mem_file mf = { .len = 0 };
	uint8_t tiny_wbuf[256]; /* Tiny 256 B buffer writing a ~14 KB header! */

	struct hssf_rec_def defs[239];
	char schemas[239][80];

	for (size_t i = 0; i < 239; i++) {
		uint8_t id = (uint8_t)(16U + i);
		snprintf(schemas[i], sizeof(schemas[i]),
			 "sensor_type_%03zu;ts:u64;val_a:i16;val_b:u16", i);
		defs[i].id = id;
		defs[i].payload_len = sizeof(struct rec_sht41);
		defs[i].schema = schemas[i];
	}

	struct hssf_writer_cfg cfg = {
		.device_id = "MULTI_NODE_ARCHIVE",
		.boot_id = 42,
		.file_seq = 9,
		.fw_ver = "v2.0.0",
		.device_description = "Merged archive with all 239 user record types",
		.rel_time_units = "us",
		.tz_offset_mins = -300,
		.records = defs,
		.record_count = 239,
		.buf = tiny_wbuf,
		.buf_cap = sizeof(tiny_wbuf),
		.write_fn = mem_write,
		.ctx = &mf,
	};

	struct hssf_writer w;
	assert(hssf_writer_open(&w, &cfg) == HSSF_OK);
	assert(w.data_offset > 12000U && (w.data_offset % 8U) == 0U);

	struct rec_sht41 sample = { .ts = 999999ULL, .temp_c_x100 = 2345, .rh_x100 = 5500 };
	assert(hssf_writer_append(&w, 254, &sample, sizeof(sample)) == HSSF_OK);
	assert(hssf_writer_close(&w, 1000000ULL, 1795800000000000LL, "ARCHIVE") == HSSF_OK);

	/* Read back that >12 KB header using only a 128-byte scratch buffer! */
	uint8_t tiny_rbuf[128];
	struct hssf_reader r;
	assert(hssf_reader_open(&r, mem_read, &mf, (uint32_t)mf.len, tiny_rbuf, sizeof(tiny_rbuf)) == HSSF_OK);
	assert(r.data_offset == w.data_offset);

	struct hssf_record rec;
	assert(hssf_reader_next(&r, &rec, tiny_rbuf, sizeof(tiny_rbuf)) == HSSF_OK);
	assert(rec.id == 254 && rec.ts == 999999ULL && rec.has_utc);
	printf("[PASS] test_unbounded_15kb_header_with_256b_buffer (header=%u B, rbuf=128 B)\n",
	       r.data_offset);
}

int main(void)
{
	test_roundtrip_late_timesync_and_summary();
	test_power_loss_erased_flash_and_tail_seek();
	test_unbounded_15kb_header_with_256b_buffer();
	printf("All minimalist HSSF C99 tests passed!\n");
	return 0;
}
