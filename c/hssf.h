/*
 * HSSF (Hasio Simple Sensor Format) — Single-Header C99 Library (stb-style)
 *
 * Usage:
 *   In normal files:
 *     #include "hssf.h"
 *
 *   In EXACTLY ONE .c/.cpp file (before including hssf.h):
 *     #define HSSF_IMPLEMENTATION
 *     #include "hssf.h"
 *
 *   Optional: define HSSF_STATIC before including to make all symbols static
 *   (enables automatic dead-code stripping on writer-only bare-metal MCUs).
 */
#ifndef HSSF_H_
#define HSSF_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef HSSF_DEF
#ifdef HSSF_STATIC
#if defined(__GNUC__) || defined(__clang__)
#define HSSF_DEF static __attribute__((unused))
#else
#define HSSF_DEF static
#endif
#else
#define HSSF_DEF
#endif
#endif

#define HSSF_VERSION           1U
#define HSSF_FIXED_HDR_SIZE    16U
#define HSSF_MAX_LINE_LEN      512U
#define HSSF_USER_ID_MIN       16U
#define HSSF_USER_ID_MAX       254U

/* Standard reserved record IDs */
#define HSSF_REC_TIME_SYNC      1U
#define HSSF_REC_CRC_CHECKPOINT 2U
#define HSSF_REC_SUMMARY        3U

enum hssf_err {
	HSSF_OK              =  0,
	HSSF_EOF             =  1,
	HSSF_ERR_ARG         = -1,
	HSSF_ERR_BUF_SMALL   = -2,
	HSSF_ERR_IO          = -3,
	HSSF_ERR_FORMAT      = -4,
	HSSF_ERR_CRC         = -5,
	HSSF_ERR_UNKNOWN_REC = -6,
};

#if defined(__GNUC__) || defined(__clang__)
#define HSSF_PACKED __attribute__((packed))
#else
#define HSSF_PACKED
#endif

struct HSSF_PACKED hssf_time_sync {
	int64_t  ts;
	int64_t  unix_utc;
	char     src[16];
};

struct HSSF_PACKED hssf_crc_checkpoint {
	int64_t  ts;
	char     marker[3]; /* "CRC" */
	uint32_t block_bytes;
	uint32_t crc32;
};

struct HSSF_PACKED hssf_summary {
	int64_t  ts;
	int64_t  utc_ts;
	int64_t  first_utc_ts;
	uint32_t record_count;
	char     close_reason[8];
	uint32_t crc32;
	char     marker[4]; /* "FSSH" */
};

typedef int (*hssf_write_fn)(void *ctx, const void *data, size_t len);
typedef int (*hssf_read_fn)(void *ctx, uint32_t offset, void *out, size_t len, size_t *actual);

struct hssf_rec_def {
	uint8_t     id;          /* 16..254 */
	uint16_t    payload_len; /* sizeof(packed C struct) */
	const char *schema;      /* e.g. "sht41;ts:i64;temp_celsius_by100:i16;rel_hum_by100:u16" */
};

struct hssf_writer_cfg {
	const char                *device_id;
	uint32_t                   boot_id;
	uint32_t                   file_seq;
	const char                *fw_ver;
	const char                *device_description;
	const char                *rel_time_units; /* "us", "ms", "s", or "ns" */
	int16_t                    tz_offset_mins;
	const struct hssf_rec_def *records;
	size_t                     record_count;
	uint8_t                   *buf;
	size_t                     buf_cap;
	hssf_write_fn              write_fn;
	void                      *ctx;
};

struct hssf_writer {
	uint8_t      *buf;
	size_t        buf_cap;
	size_t        buf_used;
	hssf_write_fn write_fn;
	void         *ctx;
	uint32_t      data_offset;
	uint32_t      record_count;
	int64_t       first_ts;
	int64_t       last_ts;
	bool          has_first_ts;
};

struct hssf_reader {
	hssf_read_fn read_fn;
	void        *ctx;
	uint32_t     file_size;
	uint32_t     data_offset;
	uint32_t     pos;
	uint16_t     payload_len[256]; /* O(1) lookup by u8 record ID; 0 = undefined */
	bool         has_utc;
	int64_t      utc_offset;       /* unix_utc - ts */
	bool         truncated;
};

struct hssf_record {
	uint8_t     id;
	uint16_t    len;
	int64_t     ts;
	bool        has_utc;
	int64_t     utc_ts;
	uint32_t    offset;
	const void *payload;
};

/* Writer API */
HSSF_DEF int hssf_writer_open(struct hssf_writer *w, const struct hssf_writer_cfg *cfg);
HSSF_DEF int hssf_writer_append(struct hssf_writer *w, uint8_t id, const void *payload, uint16_t len);
HSSF_DEF int hssf_writer_time_sync(struct hssf_writer *w, int64_t ts, int64_t unix_utc, const char *src);
HSSF_DEF int hssf_writer_flush(struct hssf_writer *w, int64_t ts);
HSSF_DEF int hssf_writer_close(struct hssf_writer *w, int64_t ts, int64_t utc_ts, const char *reason);

/* Reader API */
HSSF_DEF int hssf_reader_open(struct hssf_reader *r, hssf_read_fn read_fn, void *ctx,
			      uint32_t file_size, uint8_t *buf, size_t buf_cap);
HSSF_DEF int hssf_reader_next(struct hssf_reader *r, struct hssf_record *out, uint8_t *buf, size_t buf_cap);
HSSF_DEF int hssf_reader_seek_tail(struct hssf_reader *r, uint32_t lookback, uint8_t *buf, size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* HSSF_H_ */

/* =========================================================================
 * Implementation
 * ========================================================================= */
#ifdef HSSF_IMPLEMENTATION
#ifndef HSSF_IMPLEMENTATION_INCLUDED_
#define HSSF_IMPLEMENTATION_INCLUDED_

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HSSF_CP_WIRE_SIZE  (1U + sizeof(struct hssf_crc_checkpoint))
#define HSSF_SUM_WIRE_SIZE (1U + sizeof(struct hssf_summary))

static uint32_t hssf__crc32_update(uint32_t crc, const void *data, size_t len)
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

static inline void hssf__put_u32_le(uint8_t *d, uint32_t v)
{
	d[0] = (uint8_t)v;
	d[1] = (uint8_t)(v >> 8);
	d[2] = (uint8_t)(v >> 16);
	d[3] = (uint8_t)(v >> 24);
}

static inline uint32_t hssf__get_u32_le(const uint8_t *s)
{
	return (uint32_t)s[0] | ((uint32_t)s[1] << 8) |
	       ((uint32_t)s[2] << 16) | ((uint32_t)s[3] << 24);
}

static inline int64_t hssf__get_i64_le(const uint8_t *s)
{
	uint64_t u = (uint64_t)hssf__get_u32_le(s) | ((uint64_t)hssf__get_u32_le(s + 4) << 32);
	int64_t v;
	memcpy(&v, &u, sizeof(v));
	return v;
}

static void hssf__copy_padded(char *dst, size_t cap, const char *src)
{
	memset(dst, 0, cap);
	if (src != NULL) {
		size_t n = strlen(src);
		memcpy(dst, src, (n < cap) ? n : cap);
	}
}

/* ============================ Writer ============================ */

struct hssf__hdr_sink {
	struct hssf_writer *w;
	uint32_t            bytes;
	uint32_t            crc;
};

static int hssf__sink_bytes(struct hssf__hdr_sink *s, const void *data, size_t len)
{
	s->bytes += (uint32_t)len;
	s->crc = hssf__crc32_update(s->crc, data, len);
	if (s->w != NULL) {
		struct hssf_writer *w = s->w;
		if (w->buf_used + len > w->buf_cap) {
			if (w->write_fn(w->ctx, w->buf, w->buf_used) != 0) {
				return HSSF_ERR_IO;
			}
			w->buf_used = 0U;
		}
		if (len > w->buf_cap) {
			if (w->write_fn(w->ctx, data, len) != 0) {
				return HSSF_ERR_IO;
			}
		} else {
			memcpy(w->buf + w->buf_used, data, len);
			w->buf_used += len;
		}
	}
	return HSSF_OK;
}

static int hssf__sink_line(struct hssf__hdr_sink *s, const char *fmt, ...)
{
	char line[HSSF_MAX_LINE_LEN + 1U];
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);

	if (n <= 0 || n > (int)HSSF_MAX_LINE_LEN) {
		return HSSF_ERR_FORMAT;
	}
	return hssf__sink_bytes(s, line, (size_t)n);
}

static int hssf__emit_flex_header(struct hssf__hdr_sink *s, const struct hssf_writer_cfg *cfg)
{
	int rc;
	if ((rc = hssf__sink_line(s, "device_id=%s\n", cfg->device_id)) != 0 ||
	    (rc = hssf__sink_line(s, "boot_id=%u\n", (unsigned)cfg->boot_id)) != 0 ||
	    (rc = hssf__sink_line(s, "file_seq=%u\n", (unsigned)cfg->file_seq)) != 0 ||
	    (rc = hssf__sink_line(s, "fw_ver=%s\n", cfg->fw_ver)) != 0 ||
	    (rc = hssf__sink_line(s, "device_description=%s\n", cfg->device_description)) != 0 ||
	    (rc = hssf__sink_line(s, "rel_time_units=%s\n", cfg->rel_time_units)) != 0 ||
	    (rc = hssf__sink_line(s, "tz_offset_mins=%d\n", (int)cfg->tz_offset_mins)) != 0 ||
	    (rc = hssf__sink_line(s, "rec_1=32;time_sync;ts:i64;unix_utc:i64;src:char[16]\n")) != 0 ||
	    (rc = hssf__sink_line(s, "rec_2=19;crc_checkpoint;ts:i64;marker:char[3];block_bytes:u32;crc32:u32\n")) != 0 ||
	    (rc = hssf__sink_line(s, "rec_3=44;summary;ts:i64;utc_ts:i64;first_utc_ts:i64;record_count:u32;close_reason:char[8];crc32:u32;marker:char[4]\n")) != 0) {
		return rc;
	}

	for (size_t i = 0; i < cfg->record_count; i++) {
		const struct hssf_rec_def *d = &cfg->records[i];
		if (d->id < HSSF_USER_ID_MIN || d->id > HSSF_USER_ID_MAX || d->payload_len < 8U || !d->schema) {
			return HSSF_ERR_FORMAT;
		}
		if ((rc = hssf__sink_line(s, "rec_%u=%u;%s\n", (unsigned)d->id, (unsigned)d->payload_len, d->schema)) != 0) {
			return rc;
		}
	}

	uint8_t pad[8] = { 0 };
	uint32_t pad_len = (8U - ((HSSF_FIXED_HDR_SIZE + s->bytes) & 7U)) & 7U;
	return (pad_len > 0U) ? hssf__sink_bytes(s, pad, pad_len) : HSSF_OK;
}

HSSF_DEF int hssf_writer_open(struct hssf_writer *w, const struct hssf_writer_cfg *cfg)
{
	if (!w || !cfg || !cfg->buf || !cfg->write_fn || !cfg->device_id ||
	    !cfg->fw_ver || !cfg->device_description || !cfg->rel_time_units ||
	    cfg->buf_cap < 64U) {
		return HSSF_ERR_ARG;
	}

	memset(w, 0, sizeof(*w));
	w->buf = cfg->buf;
	w->buf_cap = cfg->buf_cap;
	w->write_fn = cfg->write_fn;
	w->ctx = cfg->ctx;

	struct hssf__hdr_sink measure = { 0 };
	int rc = hssf__emit_flex_header(&measure, cfg);
	if (rc != HSSF_OK) {
		return rc;
	}

	uint32_t data_off = HSSF_FIXED_HDR_SIZE + measure.bytes;
	uint8_t fixed[HSSF_FIXED_HDR_SIZE] = { 'H', 'S', 'S', 'F', HSSF_VERSION, 'L', 0U, 0U };
	hssf__put_u32_le(fixed + 8, data_off);

	struct hssf__hdr_sink crc_pass = { .crc = hssf__crc32_update(0U, fixed, 12U) };
	if ((rc = hssf__emit_flex_header(&crc_pass, cfg)) != HSSF_OK) {
		return rc;
	}
	hssf__put_u32_le(fixed + 12, crc_pass.crc);

	memcpy(w->buf, fixed, sizeof(fixed));
	w->buf_used = sizeof(fixed);

	struct hssf__hdr_sink emit = { .w = w };
	if ((rc = hssf__emit_flex_header(&emit, cfg)) != HSSF_OK) {
		return rc;
	}
	if (w->buf_used > 0U && w->write_fn(w->ctx, w->buf, w->buf_used) != 0) {
		return HSSF_ERR_IO;
	}
	w->buf_used = 0U;
	w->data_offset = data_off;
	return HSSF_OK;
}

HSSF_DEF int hssf_writer_flush(struct hssf_writer *w, int64_t ts)
{
	if (!w) {
		return HSSF_ERR_ARG;
	}
	if (w->buf_used == 0U) {
		return HSSF_OK;
	}
	if (w->has_first_ts && ts < w->last_ts) {
		ts = w->last_ts;
	}

	struct hssf_crc_checkpoint cp = {
		.ts = ts,
		.marker = { 'C', 'R', 'C' },
		.block_bytes = (uint32_t)w->buf_used,
		.crc32 = hssf__crc32_update(0U, w->buf, w->buf_used),
	};
	w->buf[w->buf_used] = HSSF_REC_CRC_CHECKPOINT;
	memcpy(w->buf + w->buf_used + 1U, &cp, sizeof(cp));

	if (w->write_fn(w->ctx, w->buf, w->buf_used + HSSF_CP_WIRE_SIZE) != 0) {
		return HSSF_ERR_IO;
	}
	w->buf_used = 0U;
	w->record_count++;
	w->last_ts = ts;
	return HSSF_OK;
}

HSSF_DEF int hssf_writer_append(struct hssf_writer *w, uint8_t id, const void *payload, uint16_t len)
{
	if (!w || !payload || len < 8U || id == 0U || id == 0xFFU) {
		return HSSF_ERR_ARG;
	}
	size_t wire_len = 1U + len;
	if (wire_len + HSSF_CP_WIRE_SIZE > w->buf_cap) {
		return HSSF_ERR_BUF_SMALL;
	}

	int64_t ts = hssf__get_i64_le((const uint8_t *)payload);
	if (w->buf_used + wire_len + HSSF_CP_WIRE_SIZE > w->buf_cap) {
		int rc = hssf_writer_flush(w, ts);
		if (rc != HSSF_OK) {
			return rc;
		}
	}

	w->buf[w->buf_used] = id;
	memcpy(w->buf + w->buf_used + 1U, payload, len);
	w->buf_used += wire_len;

	if (!w->has_first_ts) {
		w->first_ts = ts;
		w->has_first_ts = true;
	}
	w->last_ts = ts;
	w->record_count++;
	return HSSF_OK;
}

HSSF_DEF int hssf_writer_time_sync(struct hssf_writer *w, int64_t ts, int64_t unix_utc, const char *src)
{
	struct hssf_time_sync p;
	p.ts = ts;
	p.unix_utc = unix_utc;
	hssf__copy_padded(p.src, sizeof(p.src), src);
	return hssf_writer_append(w, HSSF_REC_TIME_SYNC, &p, sizeof(p));
}

HSSF_DEF int hssf_writer_close(struct hssf_writer *w, int64_t ts, int64_t utc_ts, const char *reason)
{
	if (!w) {
		return HSSF_ERR_ARG;
	}
	if (w->has_first_ts && ts < w->last_ts) {
		ts = w->last_ts;
	}
	int rc = hssf_writer_flush(w, ts);
	if (rc != HSSF_OK) {
		return rc;
	}

	uint8_t wire[HSSF_SUM_WIRE_SIZE];
	struct hssf_summary s = {
		.ts = ts,
		.utc_ts = utc_ts,
		.first_utc_ts = (utc_ts != 0 && w->has_first_ts)
					? (utc_ts - ts + w->first_ts)
					: utc_ts,
		.record_count = w->record_count,
		.crc32 = 0U,
		.marker = { 'F', 'S', 'S', 'H' },
	};
	hssf__copy_padded(s.close_reason, sizeof(s.close_reason), reason);

	wire[0] = HSSF_REC_SUMMARY;
	memcpy(wire + 1U, &s, sizeof(s));
	s.crc32 = hssf__crc32_update(0U, wire, 1U + offsetof(struct hssf_summary, crc32));
	memcpy(wire + 1U, &s, sizeof(s));

	if (w->write_fn(w->ctx, wire, sizeof(wire)) != 0) {
		return HSSF_ERR_IO;
	}
	w->record_count++;
	w->last_ts = ts;
	return HSSF_OK;
}

/* ============================ Reader ============================ */

static int hssf__read_exact(struct hssf_reader *r, uint32_t off, void *dst, size_t len)
{
	size_t act = 0U;
	if (r->read_fn(r->ctx, off, dst, len, &act) != 0) {
		return HSSF_ERR_IO;
	}
	return (act == len) ? HSSF_OK : HSSF_EOF;
}

HSSF_DEF int hssf_reader_open(struct hssf_reader *r, hssf_read_fn read_fn, void *ctx,
			      uint32_t file_size, uint8_t *buf, size_t buf_cap)
{
	if (!r || !read_fn || !buf || buf_cap < 16U || file_size < HSSF_FIXED_HDR_SIZE) {
		return HSSF_ERR_ARG;
	}
	memset(r, 0, sizeof(*r));
	r->read_fn = read_fn;
	r->ctx = ctx;
	r->file_size = file_size;

	uint8_t fixed[HSSF_FIXED_HDR_SIZE];
	if (hssf__read_exact(r, 0U, fixed, sizeof(fixed)) != HSSF_OK) {
		return HSSF_ERR_IO;
	}
	if (memcmp(fixed, "HSSF", 4) != 0 || fixed[4] != HSSF_VERSION ||
	    fixed[5] != 'L' || fixed[6] != 0U || fixed[7] != 0U) {
		return HSSF_ERR_FORMAT;
	}

	uint32_t data_off = hssf__get_u32_le(fixed + 8);
	uint32_t exp_crc  = hssf__get_u32_le(fixed + 12);
	if (data_off < HSSF_FIXED_HDR_SIZE || (data_off & 7U) != 0U || data_off > file_size) {
		return HSSF_ERR_FORMAT;
	}

	uint32_t crc = hssf__crc32_update(0U, fixed, 12U);
	char line[HSSF_MAX_LINE_LEN];
	size_t llen = 0U;
	bool in_pad = false;

	for (uint32_t off = HSSF_FIXED_HDR_SIZE; off < data_off; ) {
		size_t chunk = data_off - off;
		if (chunk > buf_cap) {
			chunk = buf_cap;
		}
		if (hssf__read_exact(r, off, buf, chunk) != HSSF_OK) {
			return HSSF_ERR_IO;
		}
		crc = hssf__crc32_update(crc, buf, chunk);

		for (size_t i = 0; i < chunk; i++) {
			uint8_t b = buf[i];
			if (in_pad) {
				if (b != 0U) return HSSF_ERR_FORMAT;
				continue;
			}
			if (b == 0U) {
				if (llen != 0U || (data_off - (off + (uint32_t)i)) > 7U) {
					return HSSF_ERR_FORMAT;
				}
				in_pad = true;
				continue;
			}
			if (b == 0x0DU) {
				return HSSF_ERR_FORMAT;
			}
			if (b == 0x0AU) {
				line[llen] = '\0';
				if (strncmp(line, "rec_", 4) == 0) {
					char *eq = strchr(line + 4, '=');
					if (!eq) return HSSF_ERR_FORMAT;
					unsigned long id = strtoul(line + 4, NULL, 10);
					unsigned long plen = strtoul(eq + 1, NULL, 10);
					if (id < 1UL || id > HSSF_USER_ID_MAX || plen < 8UL || plen > 65535UL) {
						return HSSF_ERR_FORMAT;
					}
					r->payload_len[id] = (uint16_t)plen;
				}
				llen = 0U;
			} else {
				if (llen + 1U >= HSSF_MAX_LINE_LEN) {
					return HSSF_ERR_FORMAT;
				}
				line[llen++] = (char)b;
			}
		}
		off += (uint32_t)chunk;
	}

	if (crc != exp_crc) {
		return HSSF_ERR_CRC;
	}
	if (!in_pad && llen != 0U) {
		return HSSF_ERR_FORMAT;
	}

	r->data_offset = data_off;
	r->pos = data_off;

	if (file_size >= data_off + HSSF_SUM_WIRE_SIZE) {
		uint8_t swire[HSSF_SUM_WIRE_SIZE];
		if (hssf__read_exact(r, file_size - (uint32_t)sizeof(swire), swire, sizeof(swire)) == HSSF_OK &&
		    swire[0] == HSSF_REC_SUMMARY &&
		    memcmp(swire + sizeof(swire) - 4U, "FSSH", 4) == 0) {
			struct hssf_summary s;
			memcpy(&s, swire + 1U, sizeof(s));
			if (hssf__crc32_update(0U, swire, 1U + offsetof(struct hssf_summary, crc32)) == s.crc32 &&
			    s.utc_ts != 0) {
				r->has_utc = true;
				r->utc_offset = s.utc_ts - s.ts;
			}
		}
	}
	return HSSF_OK;
}

HSSF_DEF int hssf_reader_next(struct hssf_reader *r, struct hssf_record *out, uint8_t *buf, size_t buf_cap)
{
	if (!r || !out || !buf) {
		return HSSF_ERR_ARG;
	}
	if (r->pos >= r->file_size) {
		return HSSF_EOF;
	}

	uint8_t id = 0U;
	if (hssf__read_exact(r, r->pos, &id, 1U) != HSSF_OK || id == 0x00U || id == 0xFFU) {
		r->pos = r->file_size;
		return HSSF_EOF;
	}

	uint16_t plen = r->payload_len[id];
	if (plen == 0U) {
		return HSSF_ERR_UNKNOWN_REC;
	}
	if (buf_cap < plen) {
		return HSSF_ERR_BUF_SMALL;
	}
	if (r->file_size - r->pos < 1U + (uint32_t)plen) {
		r->truncated = true;
		r->pos = r->file_size;
		return HSSF_EOF;
	}

	uint32_t off = r->pos;
	if (hssf__read_exact(r, off + 1U, buf, plen) != HSSF_OK) {
		return HSSF_ERR_IO;
	}
	r->pos += 1U + (uint32_t)plen;

	int64_t ts = hssf__get_i64_le(buf);
	if (id == HSSF_REC_TIME_SYNC) {
		struct hssf_time_sync sync;
		memcpy(&sync, buf, sizeof(sync));
		if (sync.unix_utc != 0) {
			r->has_utc = true;
			r->utc_offset = sync.unix_utc - sync.ts;
		}
	}

	out->id = id;
	out->len = plen;
	out->ts = ts;
	out->has_utc = r->has_utc;
	out->utc_ts = r->has_utc ? (ts + r->utc_offset) : 0;
	out->offset = off;
	out->payload = buf;
	return HSSF_OK;
}

HSSF_DEF int hssf_reader_seek_tail(struct hssf_reader *r, uint32_t lookback, uint8_t *buf, size_t buf_cap)
{
	if (!r || !buf || buf_cap < 64U) {
		return HSSF_ERR_ARG;
	}
	uint32_t data_len = r->file_size - r->data_offset;
	if (lookback >= data_len) {
		r->pos = r->data_offset;
		return HSSF_OK;
	}

	uint32_t win_off = r->file_size - lookback;
	size_t scan_len = (lookback < buf_cap) ? lookback : buf_cap;
	if (hssf__read_exact(r, win_off, buf, scan_len) != HSSF_OK) {
		return HSSF_ERR_IO;
	}

	for (size_t i = 0; i + HSSF_CP_WIRE_SIZE <= scan_len; i++) {
		if (buf[i] == HSSF_REC_CRC_CHECKPOINT && memcmp(buf + i + 9U, "CRC", 3) == 0) {
			uint32_t cp_pos = win_off + (uint32_t)i;
			uint32_t blk_bytes = hssf__get_u32_le(buf + i + 12U);
			uint32_t exp_crc   = hssf__get_u32_le(buf + i + 16U);

			if (blk_bytes > 0U && cp_pos >= r->data_offset + blk_bytes) {
				uint32_t blk_off = cp_pos - blk_bytes;
				uint32_t crc = 0U;
				bool ok = true;
				for (uint32_t off = blk_off; off < cp_pos; ) {
					uint8_t tmp[256];
					size_t n = (cp_pos - off < sizeof(tmp)) ? (cp_pos - off) : sizeof(tmp);
					if (hssf__read_exact(r, off, tmp, n) != HSSF_OK) {
						ok = false;
						break;
					}
					crc = hssf__crc32_update(crc, tmp, n);
					off += (uint32_t)n;
				}
				if (ok && crc == exp_crc) {
					r->pos = blk_off;
					return HSSF_OK;
				}
			}
		}
	}

	r->pos = r->data_offset;
	return HSSF_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* HSSF_IMPLEMENTATION_INCLUDED_ */
#endif /* HSSF_IMPLEMENTATION */
