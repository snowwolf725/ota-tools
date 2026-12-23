//! DirectExtentWriter / DirectExtentReader equivalents
//! (payload_consumer/extent_writer.cc, extent_reader.cc).

use crate::manifest::{Extent, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

pub fn blocks_in_extents(extents: &[Extent]) -> u64 {
    extents.iter().map(|e| e.num_blocks).sum()
}

pub fn extents_byte_len(extents: &[Extent], block_size: u64) -> Result<u64> {
    blocks_in_extents(extents)
        .checked_mul(block_size)
        .ok_or_else(|| crate::manifest::Error("extent size overflow".into()))
}

/// Sequential writer over a list of destination extents. Sparse-hole extents
/// (start_block == u64::MAX) are skipped physically, leaving a hole that
/// reads back as zeros, matching DirectExtentWriter.
pub struct ExtentWriter<'a> {
    file: &'a mut File,
    extents: &'a [Extent],
    block_size: u64,
    cur_extent: usize,
    extent_bytes_written: u64,
}

impl<'a> ExtentWriter<'a> {
    pub fn new(file: &'a mut File, extents: &'a [Extent], block_size: u64) -> Self {
        Self {
            file,
            extents,
            block_size,
            cur_extent: 0,
            extent_bytes_written: 0,
        }
    }

    pub fn write_all(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let extent = self
                .extents
                .get(self.cur_extent)
                .ok_or_else(|| crate::manifest::Error("write past end of dst_extents".into()))?;
            let extent_len = extent
                .num_blocks
                .checked_mul(self.block_size)
                .ok_or_else(|| crate::manifest::Error("extent size overflow".into()))?;
            let remaining = extent_len - self.extent_bytes_written;
            if remaining == 0 {
                // Zero-length extent: move on (the C++ writer CHECKs this
                // never happens mid-write; skipping is equivalent for
                // well-formed manifests).
                self.cur_extent += 1;
                self.extent_bytes_written = 0;
                continue;
            }
            let to_write = std::cmp::min(data.len() as u64, remaining) as usize;
            if !extent.is_sparse_hole() {
                let offset = extent
                    .start_block
                    .checked_mul(self.block_size)
                    .and_then(|o| o.checked_add(self.extent_bytes_written))
                    .ok_or_else(|| crate::manifest::Error("extent offset overflow".into()))?;
                self.file
                    .seek(SeekFrom::Start(offset))
                    .map_err(|e| crate::manifest::Error(format!("seek output: {e}")))?;
                self.file
                    .write_all(&data[..to_write])
                    .map_err(|e| crate::manifest::Error(format!("write output: {e}")))?;
            }
            data = &data[to_write..];
            self.extent_bytes_written += to_write as u64;
            if self.extent_bytes_written == extent_len {
                self.cur_extent += 1;
                self.extent_bytes_written = 0;
            }
        }
        Ok(())
    }
}

/// Lets decompressors (bzip2/xz) stream straight into an ExtentWriter.
impl Write for ExtentWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_all(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.0))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Sequential reader over a list of source extents. Sparse-hole extents read
/// as zeros (the C++ DirectExtentReader does not special-case them and would
/// fail the seek; reading zeros is the only sensible interpretation).
pub struct ExtentReader<'a> {
    file: &'a mut File,
    extents: &'a [Extent],
    block_size: u64,
    cur_extent: usize,
    extent_bytes_read: u64,
    pub total_size: u64,
    pub offset: u64,
}

impl<'a> ExtentReader<'a> {
    pub fn new(file: &'a mut File, extents: &'a [Extent], block_size: u64) -> Result<Self> {
        Ok(Self {
            total_size: extents_byte_len(extents, block_size)?,
            file,
            extents,
            block_size,
            cur_extent: 0,
            extent_bytes_read: 0,
            offset: 0,
        })
    }

    /// Read exactly `buf.len()` bytes, advancing across extents.
    /// Reading past the end of the extents is an error.
    pub fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let extent = self
                .extents
                .get(self.cur_extent)
                .ok_or_else(|| crate::manifest::Error("read past end of src_extents".into()))?;
            let extent_len = extent.num_blocks * self.block_size;
            let remaining = extent_len - self.extent_bytes_read;
            if remaining == 0 {
                self.cur_extent += 1;
                self.extent_bytes_read = 0;
                continue;
            }
            let to_read = std::cmp::min(buf.len() as u64, remaining) as usize;
            if extent.is_sparse_hole() {
                buf[..to_read].fill(0);
            } else {
                let offset = extent.start_block * self.block_size + self.extent_bytes_read;
                read_at_exact(self.file, offset, &mut buf[..to_read])?;
            }
            buf = &mut buf[to_read..];
            self.extent_bytes_read += to_read as u64;
            self.offset += to_read as u64;
            if self.extent_bytes_read == extent_len {
                self.cur_extent += 1;
                self.extent_bytes_read = 0;
            }
        }
        Ok(())
    }

    pub fn read_to_vec(&mut self) -> Result<Vec<u8>> {
        let mut out = vec![0u8; self.total_size as usize];
        self.read_exact(&mut out)?;
        Ok(out)
    }
}

/// pread()-style exact read. Short reads / EOF are an error, matching
/// utils::PReadAll + the callers' CHECK_EQ(bytes_read, requested).
pub fn read_at_exact(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| crate::manifest::Error(format!("seek at {offset}: {e}")))?;
    file.read_exact(buf)
        .map_err(|e| crate::manifest::Error(format!("read at {offset} ({} bytes): {e}", buf.len())))
}

/// Like read_at_exact, but bytes past EOF read as zero. Used for the verity
/// pass, where regions no operation wrote (e.g. the tail of a REPLACE_XZ
/// extent) are defined to be zero in the final image.
pub fn read_at_or_zero(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
    buf.fill(0);
    let file_len = file
        .metadata()
        .map_err(|e| crate::manifest::Error(format!("stat: {e}")))?
        .len();
    if offset >= file_len {
        return Ok(());
    }
    let available = std::cmp::min(buf.len() as u64, file_len - offset) as usize;
    read_at_exact(file, offset, &mut buf[..available])
}

pub fn write_at(file: &mut File, offset: u64, data: &[u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| crate::manifest::Error(format!("seek at {offset}: {e}")))?;
    file.write_all(data)
        .map_err(|e| crate::manifest::Error(format!("write at {offset}: {e}")))
}

