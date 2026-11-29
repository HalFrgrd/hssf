/*
 * Cross-Verification Test: Write with hssf_minimal_writer.h, Read & Verify with hssf.h
 */
#define HSSF_MIN_WRITER_IMPLEMENTATION
#include "../hssf_minimal_writer.h"

#define HSSF_IMPLEMENTATION
#include "../hssf.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

struct HSSF_MIN_PACKED rec_sht41 {
	uint64_t ts;
	int16_t  temp_c_x100;
	uint16_t rh_x100;
};

struct mem_file {
	uint8_t buf[16384];
	size_t  len;
};

static int mem_write(void *ctx, const void *data, size_t len)
{
	struct mem_file *m = (struct mem_file *)ctx;
	assert(m->len + len <= sizeof(m->buf));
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

int main(void)
{
	struct mem_file mf = { .len = 0 };
	uint8_t wbuf[512];

	struct hssf_min_cfg cfg = {
		.device_id = "TINY_ENV_NODE_01",
		.boot_id = 7,
		.file_seq = 0,
		.fw_ver = "0.1.0",
		.device_description = "ATtiny / STM32L0 Env Node",
		.rel_time_units = "ms",
		.tz_offset_mins = 0,
		.user_schemas = "rec_17=12;sht41;ts:u64;temp_celsius_by100:i16;rel_hum_by100:u16\n",
		.buf = wbuf,
		.buf_cap = sizeof(wbuf),
		.write_fn = mem_write,
		.ctx = &mf,
	};

	struct hssf_min_writer mw;
	assert(hssf_min_open(&mw, &cfg) == 0);

	const int64_t base_utc = 1795800000000LL;
	struct rec_sht41 s0 = { .ts = 1000, .temp_c_x100 = 1985, .rh_x100 = 5120 };
	assert(hssf_min_append(&mw, 17, &s0, sizeof(s0)) == 0);
	assert(hssf_min_time_sync(&mw, 2000, base_utc + 2000, "BLE") == 0);

	struct rec_sht41 s1 = { .ts = 3000, .temp_c_x100 = 1990, .rh_x100 = 5110 };
	assert(hssf_min_append(&mw, 17, &s1, sizeof(s1)) == 0);
	assert(hssf_min_close(&mw, 4000, base_utc + 4000, "SLEEP") == 0);

	/* Verify full hssf.h reader parses every byte cleanly */
	uint8_t rbuf[256];
	struct hssf_reader r;
	assert(hssf_reader_open(&r, mem_read, &mf, (uint32_t)mf.len, rbuf, sizeof(rbuf)) == HSSF_OK);
	assert(r.has_utc == true);

	struct hssf_record rec;
	uint32_t count = 0U;
	while (hssf_reader_next(&r, &rec, rbuf, sizeof(rbuf)) == HSSF_OK) {
		assert(rec.has_utc && rec.utc_ts == base_utc + (int64_t)rec.ts);
		count++;
	}
	assert(count == 5U && !r.truncated); /* s0, time_sync, s1, crc_checkpoint, summary */
	printf("[PASS] test_minimal_writer cross-verified by hssf_reader (%zu B file)\n", mf.len);
	return 0;
}
