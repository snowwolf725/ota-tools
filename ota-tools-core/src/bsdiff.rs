//! bspatch: applies a bsdiff patch (external/bsdiff patch_reader.cc +
//! bspatch.cc), supporting both the legacy "BSDIFF40" format (bzip2 streams)
//! and the "BSDF2" format (per-stream bzip2 or brotli; type 0 = stored is
//! also accepted here, the C++ reader rejects it).
//!
//! Used for BSDIFF, SOURCE_BSDIFF and BROTLI_BSDIFF operations.

use crate::manifest::{err, Result};
use std::io::Read;

/// bsdiff's sign-magnitude little-endian int64 ("offtin").
fn parse_int64(buf: &[u8]) -> i64 {
    debug_assert_eq!(buf.len(), 8);
    let mut value = u64::from_le_bytes(buf.try_into().unwrap());
    let negative = value & (1u64 << 63) != 0;
    value &= !(1u64 << 63);
    if negative {
        -(value as i64)
    } else {
        value as i64
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Compressor {
    None,
    Bz2,
    Brotli,
}

fn decompress(kind: Compressor, data: &[u8]) -> Result<Vec<u8>> {
    match kind {
        Compressor::None => Ok(data.to_vec()),
        Compressor::Bz2 => {
            let mut decoder = bzip2::read::BzDecoder::new(data);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| crate::manifest::Error(format!("bzip2 decompress bsdiff stream: {e}")))?;
            Ok(out)
        }
        Compressor::Brotli => {
            let mut input: &[u8] = data;
            let mut out = Vec::new();
            brotli_decompressor::BrotliDecompress(&mut input, &mut out).map_err(|e| {
                crate::manifest::Error(format!("brotli decompress bsdiff stream: {e}"))
            })?;
            Ok(out)
        }
    }
}

/// Apply `patch` to `old`, returning the new contents.
/// The caller checks the length against the destination extents.
pub fn bspatch(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    // Header: 8 magic, 8 ctrl_len, 8 diff_len, 8 new_size, then the three
    // compressed streams (control, diff, extra).
    if patch.len() < 32 {
        return err(format!("too small to be a bspatch: {}", patch.len()));
    }
    let compressors = if &patch[..8] == b"BSDIFF40" {
        [Compressor::Bz2; 3]
    } else if &patch[..5] == b"BSDF2" {
        let mut kinds = [Compressor::None; 3];
        for (i, kind) in kinds.iter_mut().enumerate() {
            *kind = match patch[5 + i] {
                0 => Compressor::None,
                1 => Compressor::Bz2,
                2 => Compressor::Brotli,
                other => return err(format!("unsupported bsdiff compression type: {other}")),
            };
        }
        kinds
    } else {
        return err("not a bsdiff patch (bad magic)");
    };

    let ctrl_len = parse_int64(&patch[8..16]);
    let diff_len = parse_int64(&patch[16..24]);
    let new_size = parse_int64(&patch[24..32]);
    if ctrl_len < 0
        || diff_len < 0
        || new_size < 0
        || (patch.len() as i64) - 32 < ctrl_len
        || (patch.len() as i64) - 32 - ctrl_len < diff_len
    {
        return err(format!(
            "corrupt bsdiff patch: ctrl_len={ctrl_len} diff_len={diff_len} \
             new_size={new_size} patch_size={}",
            patch.len()
        ));
    }
    let ctrl_start = 32usize;
    let diff_start = ctrl_start + ctrl_len as usize;
    let extra_start = diff_start + diff_len as usize;
    let ctrl = decompress(compressors[0], &patch[ctrl_start..diff_start])?;
    let diff = decompress(compressors[1], &patch[diff_start..extra_start])?;
    let extra = decompress(compressors[2], &patch[extra_start..])?;

    let new_size = new_size as usize;
    let mut new = vec![0u8; new_size];
    let mut old_pos: i64 = 0;
    let mut new_pos: usize = 0;
    let mut ctrl_pos = 0usize;
    let mut diff_pos = 0usize;
    let mut extra_pos = 0usize;

    while new_pos < new_size {
        // Control triple (x, y, z): add x diff bytes to old[old_pos..],
        // copy y extra bytes, then seek old_pos by z.
        if ctrl_pos + 24 > ctrl.len() {
            return err("corrupt bsdiff patch: control stream exhausted");
        }
        let x = parse_int64(&ctrl[ctrl_pos..ctrl_pos + 8]);
        let y = parse_int64(&ctrl[ctrl_pos + 8..ctrl_pos + 16]);
        let z = parse_int64(&ctrl[ctrl_pos + 16..ctrl_pos + 24]);
        ctrl_pos += 24;
        if x < 0 || y < 0 {
            return err("corrupt bsdiff patch: negative control size");
        }
        let (x, y) = (x as usize, y as usize);

        if new_pos + x > new_size {
            return err("corrupt bsdiff patch: diff segment overruns new file");
        }
        if diff_pos + x > diff.len() {
            return err("corrupt bsdiff patch: diff stream exhausted");
        }
        for i in 0..x {
            let old_index = old_pos + i as i64;
            let old_byte = if old_index >= 0 && (old_index as usize) < old.len() {
                old[old_index as usize]
            } else {
                0
            };
            new[new_pos + i] = diff[diff_pos + i].wrapping_add(old_byte);
        }
        new_pos += x;
        diff_pos += x;
        old_pos += x as i64;

        if new_pos + y > new_size {
            return err("corrupt bsdiff patch: extra segment overruns new file");
        }
        if extra_pos + y > extra.len() {
            return err("corrupt bsdiff patch: extra stream exhausted");
        }
        new[new_pos..new_pos + y].copy_from_slice(&extra[extra_pos..extra_pos + y]);
        new_pos += y;
        extra_pos += y;
        old_pos += z;
    }
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn offtin(value: i64, out: &mut Vec<u8>) {
        let mut v = value.unsigned_abs();
        if value < 0 {
            v |= 1u64 << 63;
        }
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn bz2(data: &[u8]) -> Vec<u8> {
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn legacy_bsdiff40() {
        // old = "hello world", new = "hello WORLD!" built as:
        // diff-add 6 bytes ("hello " + 0), extra-copy 6 bytes ("WORLD!"),
        // seek 0.  Control triple (6, 6, 0).
        let old = b"hello world";
        let mut ctrl = Vec::new();
        offtin(6, &mut ctrl);
        offtin(6, &mut ctrl);
        offtin(0, &mut ctrl);
        let diff = vec![0u8; 6];
        let extra = b"WORLD!".to_vec();
        let (ctrl_c, diff_c, extra_c) = (bz2(&ctrl), bz2(&diff), bz2(&extra));
        let mut patch = Vec::new();
        patch.extend_from_slice(b"BSDIFF40");
        offtin(ctrl_c.len() as i64, &mut patch);
        offtin(diff_c.len() as i64, &mut patch);
        offtin(12, &mut patch);
        patch.extend_from_slice(&ctrl_c);
        patch.extend_from_slice(&diff_c);
        patch.extend_from_slice(&extra_c);
        assert_eq!(bspatch(old, &patch).unwrap(), b"hello WORLD!");
    }

    #[test]
    fn bad_magic_is_error() {
        assert!(bspatch(b"old", &[0u8; 40]).is_err());
    }
}
