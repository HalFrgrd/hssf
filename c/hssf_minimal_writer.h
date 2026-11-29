/*
 * HSSF Minimal Writer — Ultra-compact single-header C99 writer (~1.2 KB ARM Thumb-2)
 * For tiny sensor MCUs that only produce .hssf streams/files and never parse them.
 *
 * Usage (in one .c file):
 *   #define HSSF_MIN_WRITER_IMPLEMENTATION
 *   #include "hssf_minimal_writer.h"
 */
#ifndef HSSF_MINIMAL_WRITER_H_
#define HSSF_MINIMAL_WRITER_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef HSSF_MIN_DEF
#ifdef HSSF_MIN_STATIC
#if defined(__GNUC__) || defined(__clang__)
#define HSSF_MIN_DEF static __attribute__((unused))
#else
#define HSSF_MIN_DEF static
#endif
#else
#define HSSF_MIN_DEF
#endif
#endif

#if defined(__GNUC__) || defined(__clang__)
#define HSSF_MIN_PACKED __attribute__((packed))
#else
#define HSSF_MIN_PACKED
#endif

#define HSSF_MIN_REC_TIME_SYNC      1U
#define HSSF_MIN_REC_CRC_CHECKPOINT 2U
#define HSSF_MIN_REC_SUMMARY        3U

typedef int (*hssf_min_write_fn)(void *ctx, const void *data, size_t len);

struct hssf_min_cfg {
	const char       *device_id;
	uint32_t          boot_id;
	uint32_t          file_seq;
	const char       *fw_ver;
	const char       *device_description;
	const char       *rel_time_units; /* "us", "ms", "s", or "ns" */
	int16_t           tz_offset_mins;
	/* Newline-terminated rec_16..rec_254 lines in ROM, e.g.:
	 *   "rec_16=10;bmi270_steps_per_min;ts:i64;count:u16\n"
	 *   "rec_17=12;sht41;ts:i64;temp_celsius_by100:i16;rel_hum_by100:u16\n" */
	const char       *user_schemas;
	uint8_t          *buf;     /* Caller RAM coalescing buffer (>= 512 B recommended) */
	size_t            buf_cap;
	hssf_min_write_fn write_fn;
	void             *ctx;
};

struct hssf_min_writer {
	uint8_t          *buf;
	size_t            buf_cap;
	size_t            buf_used;
	hssf_min_write_fn write_fn;
	void             *ctx;
	uint32_t          record_count;
	int64_t           first_ts;
	int64_t           last_ts;
	bool              has_first_ts;
};

HSSF_MIN_DEF int hssf_min_open(struct hssf_min_writer *w, const struct hssf_min_cfg *cfg);
HSSF_MIN_DEF int hssf_min_append(struct hssf_min_writer *w, uint8_t id, const void *payload, uint16_t len);
HSSF_MIN_DEF int hssf_min_time_sync(struct hssf_min_writer *w, int64_t ts, int64_t unix_utc, const char *src);
HSSF_MIN_DEF int hssf_min_flush(struct hssf_min_writer *w, int64_t ts);
HSSF_MIN_DEF int hssf_min_close(struct hssf_min_writer *w, int64_t ts, int64_t utc_ts, const char *reason);

#ifdef __cplusplus
}
#endif

#endif /* HSSF_MINIMAL_WRITER_H_ */

/* =========================================================================
 * Implementation
 * ========================================================================= */
#ifdef HSSF_MIN_WRITER_IMPLEMENTATION
#ifndef HSSF_MIN_WRITER_IMPL_INCLUDED_
#define HSSF_MIN_WRITER_IMPL_INCLUDED_

#include <stdio.h>
#include <string.h>

struct HSSF_MIN_PACKED hssf_min__time_sync {
	int64_t  ts;
	int64_t  unix_utc;
	char     src[16];
};

struct HSSF_MIN_PACKED hssf_min__crc_cp {
	int64_t  ts;
	char     marker[3];
	uint32_t block_bytes;
	uint32_t crc32;
};

struct HSSF_MIN_PACKED hssf_min__summary {
	int64_t  ts;
	int64_t  utc_ts;
	int64_t  first_utc_ts;
	uint32_t record_count;
	char     close_reason[8];
	uint32_t crc32;
	char     marker[4];
};

#define HSSF_MIN__CP_WIRE  (1U + sizeof(struct hssf_min__crc_cp))
#define HSSF_MIN__SUM_WIRE (1U + sizeof(struct hssf_min__summary))

static uint32_t hssf_min__crc32(uint32_t crc, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t c = ~crc;

	for (size_t i = 0; i < len; i++) {
		c ^= p[i];
		for (int b = 0; b < 8; b++) {
			c = (c >> 1) ^ (0xEDB88320U & (-(c & 1U)));
		}
	}
	return ~c;
}

static void hssf_min__pad_str(char *dst, size_t cap, const char *src)
{
	memset(dst, 0, cap);
	if (src) {
		size_t n = strlen(src);
		memcpy(dst, src, (n < cap) ? n : cap);
	}
}

HSSF_MIN_DEF int hssf_min_open(struct hssf_min_writer *w, const struct hssf_min_cfg *cfg)
{
	if (!w || !cfg || !cfg->buf || !cfg->write_fn || cfg->buf_cap < 512U) {
		return -1;
	}
	memset(w, 0, sizeof(*w));
	w->buf = cfg->buf;
	w->buf_cap = cfg->buf_cap;
	w->write_fn = cfg->write_fn;
	w->ctx = cfg->ctx;

	int pre_n = snprintf(
		(char *)(w->buf + 16U), w->buf_cap - 16U,
		"device_id=%s\nboot_id=%u\nfile_seq=%u\nfw_ver=%s\n"
		"device_description=%s\nrel_time_units=%s\ntz_offset_mins=%d\n"
		"rec_1=32;time_sync;ts:i64;unix_utc:i64;src:char[16]\n"
		"rec_2=19;crc_checkpoint;ts:i64;marker:char[3];block_bytes:u32;crc32:u32\n"
		"rec_3=44;summary;ts:i64;utc_ts:i64;first_utc_ts:i64;record_count:u32;close_reason:char[8];crc32:u32;marker:char[4]\n",
		cfg->device_id, (unsigned)cfg->boot_id, (unsigned)cfg->file_seq,
		cfg->fw_ver, cfg->device_description, cfg->rel_time_units,
		(int)cfg->tz_offset_mins);
	if (pre_n <= 0 || (size_t)pre_n >= w->buf_cap - 16U) {
		return -2;
	}

	size_t usr_len = cfg->user_schemas ? strlen(cfg->user_schemas) : 0U;
	uint32_t raw_end = 16U + (uint32_t)pre_n + (uint32_t)usr_len;
	uint32_t data_off = (raw_end + 7U) & ~7U;
	uint8_t pad[8] = { 0 };
	size_t pad_len = data_off - raw_end;

	memcpy(w->buf, "HSSF\x01L\x00\x00", 8);
	memcpy(w->buf + 8U, &data_off, 4); /* Little-endian MCU */

	uint32_t crc = hssf_min__crc32(0U, w->buf, 12U);
	crc = hssf_min__crc32(crc, w->buf + 16U, (size_t)pre_n);
	if (usr_len > 0U) {
		crc = hssf_min__crc32(crc, cfg->user_schemas, usr_len);
	}
	crc = hssf_min__crc32(crc, pad, pad_len);
	memcpy(w->buf + 12U, &crc, 4);

	if (w->write_fn(w->ctx, w->buf, 16U + (size_t)pre_n) != 0 ||
	    (usr_len > 0U && w->write_fn(w->ctx, cfg->user_schemas, usr_len) != 0) ||
	    (pad_len > 0U && w->write_fn(w->ctx, pad, pad_len) != 0)) {
		return -3;
	}
	return 0;
}

HSSF_MIN_DEF int hssf_min_flush(struct hssf_min_writer *w, int64_t ts)
{
	if (!w || w->buf_used == 0U) {
		return 0;
	}
	if (w->has_first_ts && ts < w->last_ts) {
		ts = w->last_ts;
	}
	struct hssf_min__crc_cp cp = {
		.ts = ts,
		.marker = { 'C', 'R', 'C' },
		.block_bytes = (uint32_t)w->buf_used,
		.crc32 = hssf_min__crc32(0U, w->buf, w->buf_used),
	};
	w->buf[w->buf_used] = HSSF_MIN_REC_CRC_CHECKPOINT;
	memcpy(w->buf + w->buf_used + 1U, &cp, sizeof(cp));

	if (w->write_fn(w->ctx, w->buf, w->buf_used + HSSF_MIN__CP_WIRE) != 0) {
		return -3;
	}
	w->buf_used = 0U;
	w->record_count++;
	w->last_ts = ts;
	return 0;
}

HSSF_MIN_DEF int hssf_min_append(struct hssf_min_writer *w, uint8_t id, const void *payload, uint16_t len)
{
	size_t wire = 1U + len;
	if (!w || !payload || len < 8U || id == 0U || id == 0xFFU || wire + HSSF_MIN__CP_WIRE > w->buf_cap) {
		return -1;
	}
	int64_t ts;
	memcpy(&ts, payload, sizeof(ts));

	if (w->buf_used + wire + HSSF_MIN__CP_WIRE > w->buf_cap) {
		int rc = hssf_min_flush(w, ts);
		if (rc != 0) {
			return rc;
		}
	}
	w->buf[w->buf_used] = id;
	memcpy(w->buf + w->buf_used + 1U, payload, len);
	w->buf_used += wire;

	if (!w->has_first_ts) {
		w->first_ts = ts;
		w->has_first_ts = true;
	}
	w->last_ts = ts;
	w->record_count++;
	return 0;
}

HSSF_MIN_DEF int hssf_min_time_sync(struct hssf_min_writer *w, int64_t ts, int64_t unix_utc, const char *src)
{
	struct hssf_min__time_sync p = { .ts = ts, .unix_utc = unix_utc };
	hssf_min__pad_str(p.src, sizeof(p.src), src);
	return hssf_min_append(w, HSSF_MIN_REC_TIME_SYNC, &p, sizeof(p));
}

HSSF_MIN_DEF int hssf_min_close(struct hssf_min_writer *w, int64_t ts, int64_t utc_ts, const char *reason)
{
	if (!w) {
		return -1;
	}
	if (w->has_first_ts && ts < w->last_ts) {
		ts = w->last_ts;
	}
	int rc = hssf_min_flush(w, ts);
	if (rc != 0) {
		return rc;
	}

	uint8_t wire[HSSF_MIN__SUM_WIRE] = { HSSF_MIN_REC_SUMMARY };
	struct hssf_min__summary s = {
		.ts = ts,
		.utc_ts = utc_ts,
		.first_utc_ts = (utc_ts != 0 && w->has_first_ts)
					? (utc_ts - ts + w->first_ts)
					: utc_ts,
		.record_count = w->record_count,
		.marker = { 'F', 'S', 'S', 'H' },
	};
	hssf_min__pad_str(s.close_reason, sizeof(s.close_reason), reason);
	memcpy(wire + 1U, &s, sizeof(s));
	s.crc32 = hssf_min__crc32(0U, wire, 1U + offsetof(struct hssf_min__summary, crc32));
	memcpy(wire + 1U, &s, sizeof(s));

	if (w->write_fn(w->ctx, wire, sizeof(wire)) != 0) {
		return -3;
	}
	w->record_count++;
	w->last_ts = ts;
	return 0;
}

#endif /* HSSF_MIN_WRITER_IMPL_INCLUDED_ */
#endif /* HSSF_MIN_WRITER_IMPLEMENTATION */
