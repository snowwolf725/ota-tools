//! Minimal .xz stream decoder for REPLACE_XZ blobs.
//!
//! lzma-rs only supports a bare LZMA2 filter, but payload generators
//! compress code partitions (abl, uefi, aop, ...) with a BCJ filter in
//! front of LZMA2, e.g. ARM-Thumb BCJ (filter id 8) + LZMA2. This
//! module parses the xz container itself, feeds the LZMA2 stream to
//! lzma-rs, then applies the inverse BCJ/delta filters.
//!
//! Supported filter chains: [BCJ|delta]* + LZMA2, where BCJ is one of
//! x86 (0x04), ARM (0x07), ARM-Thumb (0x08). The block check field is
//! skipped (the payload manifest already hashes the blob and the final
//! partition image).

use std::io::Write;

use crate::manifest::{err, Result};

const FILTER_DELTA: u64 = 0x03;
const FILTER_BCJ_X86: u64 = 0x04;
const FILTER_BCJ_ARM: u64 = 0x07;
const FILTER_BCJ_ARMTHUMB: u64 = 0x08;
const FILTER_LZMA2: u64 = 0x21;

fn check_size(check_type: u8) -> Result<usize> {
    Ok(match check_type {
        0x00 => 0,  // none
        0x01 => 4,  // CRC32
        0x04 => 8,  // CRC64
        0x0a => 32, // SHA-256
        other => return err(format!("xz error: unsupported check type {other}")),
    })
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.data.len() {
            return err("xz error: unexpected end of stream");
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    /// xz variable-length integer (7 bits per byte, little-endian groups).
    fn varint(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = self.u8()?;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 64 {
                return err("xz error: variable-length integer too long");
            }
        }
    }
}

struct Filter {
    id: u64,
    props: Vec<u8>,
}

/// Length of an LZMA2 stream starting at `data[0]`, by walking chunk
/// headers (the stream ends with a 0x00 control byte).
fn lzma2_stream_len(data: &[u8]) -> Result<usize> {
    let mut pos = 0;
    loop {
        let control = *data.get(pos).ok_or_else(|| {
            crate::manifest::Error("xz error: truncated LZMA2 stream".to_string())
        })?;
        pos += 1;
        match control {
            0x00 => return Ok(pos),
            0x01 | 0x02 => {
                // Uncompressed chunk: 2-byte big-endian size-1.
                if pos + 2 > data.len() {
                    return err("xz error: truncated LZMA2 chunk");
                }
                let size = ((data[pos] as usize) << 8 | data[pos + 1] as usize) + 1;
                pos += 2 + size;
            }
            0x80..=0xff => {
                // LZMA chunk: unpacked size (2 bytes, low bits), packed
                // size (2 bytes); props byte when reset indicator is 3.
                if pos + 4 > data.len() {
                    return err("xz error: truncated LZMA2 chunk");
                }
                let packed = ((data[pos + 2] as usize) << 8 | data[pos + 3] as usize) + 1;
                pos += 4;
                // Props byte present when reset indicator (bits 5-6) >= 2.
                if control >= 0xc0 {
                    pos += 1;
                }
                pos += packed;
            }
            other => return err(format!("xz error: invalid LZMA2 control byte {other:#x}")),
        }
        if pos > data.len() {
            return err("xz error: LZMA2 chunk overruns stream");
        }
    }
}

fn start_offset(props: &[u8]) -> u32 {
    if props.len() == 4 {
        u32::from_le_bytes([props[0], props[1], props[2], props[3]])
    } else {
        0
    }
}

/// Inverse ARM-Thumb BCJ: BL instructions had their target converted
/// from relative to absolute by the encoder.
fn bcj_armthumb_decode(buf: &mut [u8], now_pos: u32) {
    let mut i = 0;
    while i + 4 <= buf.len() {
        if buf[i + 1] & 0xf8 == 0xf0 && buf[i + 3] & 0xf8 == 0xf8 {
            let src = (((buf[i + 1] & 0x07) as u32) << 19)
                | ((buf[i] as u32) << 11)
                | (((buf[i + 3] & 0x07) as u32) << 8)
                | buf[i + 2] as u32;
            let dest = (src << 1).wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(4)) >> 1;
            buf[i + 1] = 0xf0 | ((dest >> 19) & 0x07) as u8;
            buf[i] = (dest >> 11) as u8;
            buf[i + 3] = 0xf8 | ((dest >> 8) & 0x07) as u8;
            buf[i + 2] = dest as u8;
            i += 4;
        } else {
            i += 2;
        }
    }
}

/// Inverse ARM BCJ (BL, opcode 0xEB in the top byte).
fn bcj_arm_decode(buf: &mut [u8], now_pos: u32) {
    let mut i = 0;
    while i + 4 <= buf.len() {
        if buf[i + 3] == 0xeb {
            let src = (u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], 0]) << 2)
                .wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(8))
                >> 2;
            buf[i] = src as u8;
            buf[i + 1] = (src >> 8) as u8;
            buf[i + 2] = (src >> 16) as u8;
        }
        i += 4;
    }
}

/// Inverse x86 BCJ (CALL/JMP rel32, opcodes 0xE8/0xE9), following the
/// prev_mask state machine from xz-utils / 7-Zip so that opcode bytes
/// inside a previously converted address are not converted again.
fn bcj_x86_decode(buf: &mut [u8], now_pos: u32) {
    const MASK_TO_ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const MASK_TO_BIT_NUM: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    if buf.len() <= 5 {
        return;
    }
    let limit = buf.len() - 5;
    let mut prev_mask: u32 = 0;
    let mut prev_pos: i64 = -5;
    let mut i = 0;
    while i <= limit {
        // Only convert when the top address byte looks like a plausible
        // rel32 sign extension; other E8/E9 bytes are data.
        if (buf[i] != 0xe8 && buf[i] != 0xe9) || (buf[i + 4] != 0x00 && buf[i + 4] != 0xff) {
            i += 1;
            continue;
        }
        let offset = i as i64 - prev_pos;
        prev_pos = i as i64;
        if offset > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (offset - 1)) & 7;
            if prev_mask != 0 {
                let b = buf[i + 4 - MASK_TO_BIT_NUM[prev_mask as usize] as usize];
                if b != 0x00 && b != 0xff {
                    prev_mask = (prev_mask << 1) | 1;
                    i += 1;
                    continue;
                }
            }
        }
        if MASK_TO_ALLOWED[prev_mask as usize] {
            let src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let mut dest = src.wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(5));
            if prev_mask != 0 {
                // The high byte(s) overlapped the previous instruction's
                // converted address; restore the sign extension.
                let mask = 0xffu32 << (24 - MASK_TO_BIT_NUM[prev_mask as usize] * 8);
                dest = (dest & !mask) | (0u32.wrapping_sub(dest & mask) & mask);
            }
            buf[i + 1..i + 5].copy_from_slice(&dest.to_le_bytes());
            i += 5;
        } else {
            prev_mask = (prev_mask << 1) | 1;
            i += 1;
        }
    }
}

fn delta_decode(buf: &mut [u8], dist: usize) {
    for i in dist..buf.len() {
        buf[i] = buf[i].wrapping_add(buf[i - dist]);
    }
}

/// Decode a whole .xz stream (possibly multi-block) into `writer`.
pub fn xz_decompress<W: Write>(blob: &[u8], writer: &mut W) -> Result<()> {
    let mut reader = Reader { data: blob, pos: 0 };
    let magic = reader.take(6)?;
    if magic != b"\xfd7zXZ\x00" {
        return err("xz error: bad stream magic");
    }
    let flags = reader.take(2)?;
    if flags[0] != 0 {
        return err("xz error: unsupported stream flags");
    }
    let check = check_size(flags[1] & 0x0f)?;
    reader.take(4)?; // stream header CRC32 (blob is hash-checked upstream)

    loop {
        let block_start = reader.pos;
        let header_size_byte = reader.u8()?;
        if header_size_byte == 0 {
            break; // index indicator: no more blocks
        }
        let header_total = (header_size_byte as usize + 1) * 4;
        let header = reader.take(header_total - 1)?;
        // header[..header_total-5] is flags/filters/padding, last 4 CRC32.
        let mut hr = Reader {
            data: &header[..header_total - 5],
            pos: 0,
        };
        let block_flags = hr.u8()?;
        let num_filters = (block_flags & 0x03) as usize + 1;
        if block_flags & 0x3c != 0 {
            return err("xz error: unsupported block flags");
        }
        let packed_size = if block_flags & 0x40 != 0 {
            Some(hr.varint()?)
        } else {
            None
        };
        let unpacked_size = if block_flags & 0x80 != 0 {
            Some(hr.varint()?)
        } else {
            None
        };
        let mut filters = Vec::new();
        for _ in 0..num_filters {
            let id = hr.varint()?;
            let props_len = hr.varint()? as usize;
            let props = hr.take(props_len)?.to_vec();
            filters.push(Filter { id, props });
        }

        let (last, pre_filters) = filters
            .split_last()
            .ok_or_else(|| crate::manifest::Error("xz error: no filters".to_string()))?;
        if last.id != FILTER_LZMA2 {
            return err(format!(
                "xz error: unsupported filter id {} (only BCJ/delta + LZMA2 chains)",
                last.id
            ));
        }
        for f in pre_filters {
            match f.id {
                FILTER_DELTA | FILTER_BCJ_X86 | FILTER_BCJ_ARM | FILTER_BCJ_ARMTHUMB => {}
                other => {
                    return err(format!(
                        "xz error: unsupported filter id {other} (only BCJ/delta + LZMA2 chains)"
                    ))
                }
            }
        }

        let data_start = reader.pos;
        // Always scan LZMA2 chunks for the exact stream length: the
        // header's compressed-size field may include block padding,
        // which must not be fed to the LZMA2 decoder.
        let _ = packed_size;
        let compressed_len = lzma2_stream_len(&blob[data_start..])?;
        let compressed = reader.take(compressed_len)?;
        let mut unpacked: Vec<u8> = Vec::new();
        if let Some(n) = unpacked_size {
            unpacked.reserve(n as usize);
        }
        {
            let mut input: &[u8] = compressed;
            let mut buffered = std::io::BufReader::new(&mut input);
            lzma_rs::lzma2_decompress(&mut buffered, &mut unpacked)
                .map_err(|e| crate::manifest::Error(format!("xz error: LZMA2 decode: {e}")))?;
        }
        // Inverse filters run in reverse order of the encoding chain.
        for f in pre_filters.iter().rev() {
            match f.id {
                FILTER_DELTA => {
                    let dist = f.props.first().map(|b| *b as usize + 1).unwrap_or(1);
                    delta_decode(&mut unpacked, dist);
                }
                FILTER_BCJ_X86 => bcj_x86_decode(&mut unpacked, start_offset(&f.props)),
                FILTER_BCJ_ARM => bcj_arm_decode(&mut unpacked, start_offset(&f.props)),
                FILTER_BCJ_ARMTHUMB => {
                    bcj_armthumb_decode(&mut unpacked, start_offset(&f.props))
                }
                _ => unreachable!(),
            }
        }
        writer.write_all(&unpacked).map_err(|e| crate::manifest::Error(e.to_string()))?;

        // Block padding to a 4-byte boundary, then the check field.
        let block_len = reader.pos - block_start;
        let padding = (4 - block_len % 4) % 4;
        reader.take(padding + check)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(xz: &[u8], expected: &[u8]) {
        let mut out = Vec::new();
        xz_decompress(xz, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn plain_lzma2() {
        roundtrip(
            include_bytes!("../tests/data/plain.xz"),
            include_bytes!("../tests/data/plain.bin"),
        );
    }

    #[test]
    fn armthumb_bcj() {
        roundtrip(
            include_bytes!("../tests/data/thumb.xz"),
            include_bytes!("../tests/data/thumb.bin"),
        );
    }

    #[test]
    fn armthumb_bcj_start_offset() {
        roundtrip(
            include_bytes!("../tests/data/thumb-start.xz"),
            include_bytes!("../tests/data/thumb.bin"),
        );
    }

    #[test]
    fn armthumb_bcj_multi_block() {
        roundtrip(
            include_bytes!("../tests/data/thumb-multi.xz"),
            include_bytes!("../tests/data/thumb.bin"),
        );
    }

    #[test]
    fn arm_bcj() {
        roundtrip(
            include_bytes!("../tests/data/arm.xz"),
            include_bytes!("../tests/data/arm.bin"),
        );
    }

    #[test]
    fn x86_bcj() {
        roundtrip(
            include_bytes!("../tests/data/x86.xz"),
            include_bytes!("../tests/data/x86.bin"),
        );
    }

    #[test]
    fn armthumb_bcj_with_header_sizes() {
        // Block header carries Compressed/Uncompressed Size fields,
        // as liblzma writes when the sizes are known up front.
        roundtrip(
            include_bytes!("../tests/data/thumb-sizes.xz"),
            include_bytes!("../tests/data/thumb.bin"),
        );
    }

    #[test]
    fn lzma2_scan_reset2_chunk_has_props() {
        // Control 0xC0 = LZMA chunk, reset indicator 2 (props byte
        // present), unpacked size high bits 0; then unpacked/packed
        // size fields, props, 3 packed bytes, end marker.
        let stream = [0xc0, 0x00, 0x0f, 0x00, 0x02, 0x5d, 1, 2, 3, 0x00, 0xff];
        assert_eq!(lzma2_stream_len(&stream).unwrap(), 10);
        // Control 0xA0 = reset indicator 1 (no props byte).
        let stream = [0xa0, 0x00, 0x0f, 0x00, 0x02, 1, 2, 3, 0x00];
        assert_eq!(lzma2_stream_len(&stream).unwrap(), 9);
    }

    #[test]
    fn delta_filter() {
        roundtrip(
            include_bytes!("../tests/data/delta.xz"),
            include_bytes!("../tests/data/plain.bin"),
        );
    }
}
