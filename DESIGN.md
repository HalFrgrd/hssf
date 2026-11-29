# HSSF Goals
- A simple, efficient, easy to implement, and flexible data stream / file format for various telemetry data. Hopefully a writer would be ~200 lines of C.
- I want the microcontroller to easily be able to parse the stream if needed. (e.g. populating historical sensor data buffers)
- You could probably come across this file and build a parser without knowing this spec.
- we might not always know the absolute UTC time. Maybe we only know the time since boot.
- ideally append only so we can keep a small memory footprint.
- ascii header for discoverability and binary data records for size and speed
- record ids are 1 byte (`u8`): `1..15` reserved, `16..254` user records.
- for now lets assume that all records are fixed length.
- datatypes: `u8,u16,u32,u64,i8,i16,i32,i64,f32,f64,bool,char` and fixed len array types: e.g. `u8[16]`
	- bool is one byte, 0x00 is false, 0x01 is true.
	- `char[N]`: N bytes ASCII/UTF-8, right-padded with 0x00; no trailing 0x00 required when length == N
	- IEEE 754 floats
- one monotonic `ts` epoch per file: always start a new `.hssf` file on boot (or when rotating files) so relative time never resets inside a file.
- every record (both reserved and user records) must have `ts:u64` as its first field.
- all structs must be tightly packed with no padding.
- CRC-32/ISO-HDLC (poly 0x04C11DB7, init 0xFFFFFFFF, refin=true, refout=true, xorout 0xFFFFFFFF; matches zlib.crc32).
- For now lets just assume the everything is little endian. We can refuse to read a file if it is big endian.

# format

### fixed header
16 bytes total.
The fixed header uses the endianess described at byte 5.

- 4 magic bytes =`HSSF`
- 1 byte fixed header version = 1 to start with
- 1 byte endianness=L or B
- 2 bytes of reserved (all 0s)
- 4 bytes data_offset= exact byte position into this file where data starts (8 byte aligned).
- 4 bytes header_crc32= crc32 of `bytes[0..12]` + `bytes[16..data_offset]` (including `0x00` padding).


### flexible header
- ascii based, key value pairs. newline delimited `0x0A`.
- lines should not contain 0x00 or 0x0D (`\r`).
- max line length is 512 bytes.
- keys, record names, field names can only include `[a-zA-Z0-9_]`.
- we split on the first `=` of the line. Values can include `=`.
- the `#` below are just for comments in this specification document.
- mandatory metadata keys and reserved records:
   - `time_sync`, `crc_checkpoint`, and `summary` must be specified exactly as below
   - user record types >= 16 are examples
   - record definitions start with packed payload byte length: `rec_<id>=<payload_bytes>;<name>;ts:u64;...`
- Format:
	- device_id= some uuid to identify the device
	- boot_id=monotonic boot counter
	- file_seq= monotonic file number of this boot (starts at 0)
	- fw_ver=git hash or semantic ver string
	- device_description=
	- rel_time_units=(us, ms, s, or ns)
	- tz_offset_mins=signed integer minutes from UTC (e.g. 0, 60, -300)
	- `rec_1=32;time_sync;ts:u64;unix_utc:i64;src:char[16]` 
		- Notes:`unix_utc` must match `rel_time_units`
		- Records before the first `time_sync` use the first `time_sync` rel_ts to utc mapping.
	 	- Records after `time_sync[k]` can use it as the offset or can linearly interpolate between `time_sync[k]` and `time_sync[k+1]` to account for clock drift.
	- `rec_2=19;crc_checkpoint;ts:u64;marker:char[3];block_bytes:u32;crc32:u32`     # `marker` is `CRC`. `block_bytes` & `crc32` cover the preceding `[P - block_bytes .. P)` bytes of whole records (e.g. per ~2 KB RAM flush) for error recovery and O(1) tail-seeking.
	- `rec_3=44;summary;ts:u64;utc_ts:i64;first_utc_ts:i64;record_count:u32;close_reason:char[8];crc32:u32;marker:char[4]`      
	   - Notes: # `marker` is `FSSH`
	   - `utc_ts` and `first_utc_ts` are 0 if UTC is unknown (`utc_offset = utc_ts - ts`)
	   - `crc32` covers this summary record from `rec_id` (`0x03`) up to `crc32`.
	   - `record_count` counts all preceding records.
	- `rec_16=10;bmi270_steps_per_min;ts:u64;count:u16`      # example
	- `rec_17=12;sht41;ts:u64;temp_celsius_by100:i16;rel_hum_by100:u16`  # example
	- followed by other record definitions
	- padding to 8 byte alignment using 0x00 bytes.

Record ids < 16 are reserved. User records are 16..254.
Record id 0 (`0x00`) and erased-flash byte 255 (`0xFF`) are not valid records and mark EOF / padding.


## data

- binary stream of records. the format is record id followed by the payload.
- If UTC is known at file start, it's recommended that the first record is a `time_sync` (it could just be `ts = unix_utc` if we always know absolute time). If UTC is unknown at boot, just use local relative timestamps and append `time_sync` when the time anchor is acquired.
- There could be multiple `summary` records. It is always optional because an MCU could lose power at any moment, but when present at EOF it enables O(1) file indexing and single pass UTC timestamp resolution for every record.
- Syncing across MCU -> app gateway -> personal data system uses byte-exact `.hssf` segment mirroring via `(file_idx, byte_offset)` slices.
- power loss means means the EOF could happen mid record when reading back.

