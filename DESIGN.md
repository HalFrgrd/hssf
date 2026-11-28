# HSSF Goals
- A simple, efficient, easy to implement, and flexible data stream / file format for various telemetry data. Hopefully only ~200 lines of C.
- I want the microcontroller to easily be able to parse the stream if needed. (e.g. populating historical sensor data buffers)
- we might not always have an absolute time. perhaps just time since boot.
- ideally append only so we can keep a small memory footprint.
- binary for size and speed
- record ids are ULEB128: https://en.wikipedia.org/wiki/LEB128
- for now lets assume that all records are fixed length.
- datatypes: `u8,u16,u32,u64,i8,i16,i32,i64,f32,f64,bool,char` and fixed len array types: e.g. `u8[16]`
	- bool is one byte, 0x00 is false, 0x01 is true.
	- `char[N]`: N bytes ASCII/UTF-8, right-padded with 0x00; no trailing 0x00 required when length == N
	- IEEE 754 floats
- a device could make it easier for itself by writing a time_sync record at the start even if it doesnt know the anchor time and then acquire the anchor time later on and overwrite the initial time_sync. Then when we parse it, we can work out the absolute timestamps for all records in the first pass.
- all structs must be tightly packed with no padding.
- CRC-32/ISO-HDLC (poly 0x04C11DB7, init 0xFFFFFFFF, refin=true, refout=true, xorout 0xFFFFFFFF; matches zlib.crc32).
- This specification document can be improved for the initial implementation. the goal is that this is very easy to implement with few edge cases to handle.
- For now lets just assume the everything is little endian. We can refuse to read a file if it is big endian.

# format

### fixed header
16 bytes total.
The fixed header uses the endianess described at byte 5.


- 4 bytes magic byte=`HSSF`
- 1 byte fixed header version = 1 to start with
- 1 byte endianness=L or B
- 2 bytes of reserved (all 0s)
- 4 bytes data_offset= exact byte position into this file where data starts.
- 4 bytes crc32 of flexible header


### flexible header
- ascii based, key value pairs. newline delimited 0x0A.
- keys cant include `=` since it is used to split the lines.
- No null bytes or newlines allowed in the key names.
- The # are just for comments in this specification document.
- lets define some common ones that we can assume every file will have. Only crc_checkpoint and time_sync are required to be exactly as sepcified here. the other record types are just examples.
	- device_id=
	- device_description=
	- fmt_ver=the semantic version here
	- fw_ver=git hash or semantic ver string
	- rel_time_units=(us, ms, s, or ns)
	- tz=
	- `rec:1=time_sync;rel_ts:u64;unix_utc:i64;src:char[16]`      # `unix_utc` must match rel_ts units
	- `rec:2=crc_checkpoint;marker:char[3];block_bytes:u32;crc32:u32`     # marker should be `CRC` . This can be used for detecting errors and trying to recover.
	- `rec:3=summary;ts:u64;first_utc_ts:i64;close_reason:char[8];marker:char[4]`          # `marker` should be `FSSH`. `ts` is relative ts as of writing the summary. `first_utc_ts` is non 0 if 
	- `rec:16=bmi270_steps_per_min;ts:u64;count:u16`      # example
	- `rec:17=sht41;ts:u64;temp_celsius_by100:i16;rel_hum_by100:u16`  # example
	- other record definitions
	- padding to 8 byte alignment using 0x00 bytes.

Record ids < 16 are reserved. User records are >= 16.
Record id 0 should not be used. if there is any 0 padding at the end of the file, we don't want to interpret it as a record.


## data

- binary stream of records. the format is record id followed by the payload.
- It's recommended that the first record is a time_sync. It could just be: rel_ts = utc so there is no offset if we know the absolute time always.
- There could be multiple summary records. It is always optional because an MCU could lose power at any moment but can help in parsing / summarising it.



