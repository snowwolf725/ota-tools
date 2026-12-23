//! Minimal hand-written protobuf (wire format) parser for the subset of
//! `update_metadata.proto` that ota_extractor needs. This avoids a protoc /
//! prost build step; unknown fields are skipped exactly like a generated
//! parser would skip them.
//!
//! Field numbers are taken from platform/system/update_engine
//! `update_metadata.proto` (DeltaArchiveManifest and friends).

use std::fmt;

#[derive(Debug, Clone)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error(msg.into()))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extent {
    pub start_block: u64,
    pub num_blocks: u64,
}

impl Extent {
    /// Sentinel start_block denoting a sparse hole (kSparseHole).
    pub const SPARSE_HOLE: u64 = u64::MAX;
    pub fn is_sparse_hole(&self) -> bool {
        self.start_block == Self::SPARSE_HOLE
    }
}

#[derive(Debug, Clone, Default)]
pub struct PartitionInfo {
    pub size: u64,
    pub hash: Vec<u8>,
}

/// InstallOperation.Type values from update_metadata.proto.
pub mod op_type {
    pub const REPLACE: i32 = 0;
    pub const REPLACE_BZ: i32 = 1;
    pub const MOVE: i32 = 2;
    pub const BSDIFF: i32 = 3;
    pub const SOURCE_COPY: i32 = 4;
    pub const SOURCE_BSDIFF: i32 = 5;
    pub const ZERO: i32 = 6;
    pub const DISCARD: i32 = 7;
    pub const REPLACE_XZ: i32 = 8;
    pub const PUFFDIFF: i32 = 9;
    pub const BROTLI_BSDIFF: i32 = 10;
    pub const ZUCCHINI: i32 = 11;
    pub const LZ4DIFF_BSDIFF: i32 = 12;
    pub const LZ4DIFF_PUFFDIFF: i32 = 13;

    pub fn name(t: i32) -> &'static str {
        match t {
            REPLACE => "REPLACE",
            REPLACE_BZ => "REPLACE_BZ",
            MOVE => "MOVE",
            BSDIFF => "BSDIFF",
            SOURCE_COPY => "SOURCE_COPY",
            SOURCE_BSDIFF => "SOURCE_BSDIFF",
            ZERO => "ZERO",
            DISCARD => "DISCARD",
            REPLACE_XZ => "REPLACE_XZ",
            PUFFDIFF => "PUFFDIFF",
            BROTLI_BSDIFF => "BROTLI_BSDIFF",
            ZUCCHINI => "ZUCCHINI",
            LZ4DIFF_BSDIFF => "LZ4DIFF_BSDIFF",
            LZ4DIFF_PUFFDIFF => "LZ4DIFF_PUFFDIFF",
            _ => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct InstallOperation {
    pub op_type: i32,
    pub data_offset: u64,
    pub data_length: u64,
    pub src_extents: Vec<Extent>,
    pub src_length: u64,
    pub dst_extents: Vec<Extent>,
    pub dst_length: u64,
    pub data_sha256_hash: Option<Vec<u8>>,
    pub src_sha256_hash: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct PartitionUpdate {
    pub partition_name: String,
    pub old_partition_info: Option<PartitionInfo>,
    pub new_partition_info: Option<PartitionInfo>,
    pub operations: Vec<InstallOperation>,
    pub hash_tree_data_extent: Option<Extent>,
    pub hash_tree_extent: Option<Extent>,
    pub hash_tree_algorithm: String,
    pub hash_tree_salt: Vec<u8>,
    pub fec_data_extent: Option<Extent>,
    pub fec_extent: Option<Extent>,
    /// proto2 default = 2
    pub fec_roots: u32,
}

impl Default for PartitionUpdate {
    fn default() -> Self {
        Self {
            partition_name: String::new(),
            old_partition_info: None,
            new_partition_info: None,
            operations: Vec::new(),
            hash_tree_data_extent: None,
            hash_tree_extent: None,
            hash_tree_algorithm: String::new(),
            hash_tree_salt: Vec::new(),
            fec_data_extent: None,
            fec_extent: None,
            fec_roots: 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeltaArchiveManifest {
    /// proto2 default = 4096
    pub block_size: u32,
    pub minor_version: u32,
    pub partitions: Vec<PartitionUpdate>,
}

impl Default for DeltaArchiveManifest {
    fn default() -> Self {
        Self {
            block_size: 4096,
            minor_version: 0,
            partitions: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Wire-format reader
// ---------------------------------------------------------------------------

#[allow(dead_code)]
enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed64(u64),
    Fixed32(u32),
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64> {
        let mut result: u64 = 0;
        for i in 0..10 {
            let byte = *self
                .buf
                .get(self.pos)
                .ok_or_else(|| Error("truncated varint in manifest".into()))?;
            self.pos += 1;
            if i == 9 && byte > 1 {
                return err("varint overflow in manifest");
            }
            result |= ((byte & 0x7f) as u64) << (i * 7);
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        err("varint too long in manifest")
    }

    fn next_field(&mut self) -> Result<Option<(u32, Value<'a>)>> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = (key >> 3) as u32;
        let wire = (key & 7) as u32;
        if field == 0 {
            return err("invalid protobuf field number 0");
        }
        let value = match wire {
            0 => Value::Varint(self.varint()?),
            1 => {
                let b = self.take(8)?;
                Value::Fixed64(u64::from_le_bytes(b.try_into().unwrap()))
            }
            2 => {
                let len = self.varint()? as usize;
                Value::Bytes(self.take(len)?)
            }
            5 => {
                let b = self.take(4)?;
                Value::Fixed32(u32::from_le_bytes(b.try_into().unwrap()))
            }
            // Groups (3, 4) are not used by update_metadata.proto.
            _ => return err(format!("unsupported protobuf wire type {wire}")),
        };
        Ok(Some((field, value)))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| Error("truncated length-delimited field in manifest".into()))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
}

fn as_varint(v: &Value) -> Result<u64> {
    match v {
        Value::Varint(n) => Ok(*n),
        _ => err("expected varint field in manifest"),
    }
}

fn as_bytes<'a>(v: &Value<'a>) -> Result<&'a [u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => err("expected length-delimited field in manifest"),
    }
}

fn as_string(v: &Value) -> Result<String> {
    let b = as_bytes(v)?;
    String::from_utf8(b.to_vec()).map_err(|_| Error("invalid UTF-8 string in manifest".into()))
}

fn parse_extent(buf: &[u8]) -> Result<Extent> {
    let mut extent = Extent::default();
    let mut r = Reader::new(buf);
    while let Some((field, value)) = r.next_field()? {
        match field {
            1 => extent.start_block = as_varint(&value)?,
            2 => extent.num_blocks = as_varint(&value)?,
            _ => {}
        }
    }
    Ok(extent)
}

fn parse_partition_info(buf: &[u8]) -> Result<PartitionInfo> {
    let mut info = PartitionInfo::default();
    let mut r = Reader::new(buf);
    while let Some((field, value)) = r.next_field()? {
        match field {
            1 => info.size = as_varint(&value)?,
            2 => info.hash = as_bytes(&value)?.to_vec(),
            _ => {}
        }
    }
    Ok(info)
}

fn parse_operation(buf: &[u8]) -> Result<InstallOperation> {
    let mut op = InstallOperation::default();
    let mut have_type = false;
    let mut r = Reader::new(buf);
    while let Some((field, value)) = r.next_field()? {
        match field {
            1 => {
                op.op_type = as_varint(&value)? as i32;
                have_type = true;
            }
            2 => op.data_offset = as_varint(&value)?,
            3 => op.data_length = as_varint(&value)?,
            4 => op.src_extents.push(parse_extent(as_bytes(&value)?)?),
            5 => op.src_length = as_varint(&value)?,
            6 => op.dst_extents.push(parse_extent(as_bytes(&value)?)?),
            7 => op.dst_length = as_varint(&value)?,
            8 => op.data_sha256_hash = Some(as_bytes(&value)?.to_vec()),
            9 => op.src_sha256_hash = Some(as_bytes(&value)?.to_vec()),
            _ => {}
        }
    }
    if !have_type {
        return err("InstallOperation missing required type field");
    }
    Ok(op)
}

fn parse_partition(buf: &[u8]) -> Result<PartitionUpdate> {
    let mut part = PartitionUpdate::default();
    let mut have_name = false;
    let mut r = Reader::new(buf);
    while let Some((field, value)) = r.next_field()? {
        match field {
            1 => {
                part.partition_name = as_string(&value)?;
                have_name = true;
            }
            6 => part.old_partition_info = Some(parse_partition_info(as_bytes(&value)?)?),
            7 => part.new_partition_info = Some(parse_partition_info(as_bytes(&value)?)?),
            8 => part.operations.push(parse_operation(as_bytes(&value)?)?),
            10 => part.hash_tree_data_extent = Some(parse_extent(as_bytes(&value)?)?),
            11 => part.hash_tree_extent = Some(parse_extent(as_bytes(&value)?)?),
            12 => part.hash_tree_algorithm = as_string(&value)?,
            13 => part.hash_tree_salt = as_bytes(&value)?.to_vec(),
            14 => part.fec_data_extent = Some(parse_extent(as_bytes(&value)?)?),
            15 => part.fec_extent = Some(parse_extent(as_bytes(&value)?)?),
            16 => part.fec_roots = as_varint(&value)? as u32,
            _ => {}
        }
    }
    if !have_name {
        return err("PartitionUpdate missing required partition_name field");
    }
    Ok(part)
}

pub fn parse_manifest(buf: &[u8]) -> Result<DeltaArchiveManifest> {
    let mut manifest = DeltaArchiveManifest::default();
    let mut r = Reader::new(buf);
    while let Some((field, value)) = r.next_field()? {
        match field {
            3 => manifest.block_size = as_varint(&value)? as u32,
            12 => manifest.minor_version = as_varint(&value)? as u32,
            13 => manifest.partitions.push(parse_partition(as_bytes(&value)?)?),
            _ => {}
        }
    }
    if manifest.block_size == 0 {
        return err("manifest block_size is 0");
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut n: u64, out: &mut Vec<u8>) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }
    fn field_varint(field: u32, n: u64, out: &mut Vec<u8>) {
        varint(((field as u64) << 3) | 0, out);
        varint(n, out);
    }
    fn field_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
        varint(((field as u64) << 3) | 2, out);
        varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    #[test]
    fn parse_synthetic_manifest() {
        // Extent { start_block: 3, num_blocks: 2 }
        let mut extent = Vec::new();
        field_varint(1, 3, &mut extent);
        field_varint(2, 2, &mut extent);
        // InstallOperation { type: REPLACE_XZ, data_offset: 10, data_length: 20,
        //                    dst_extents: [extent] }
        let mut op = Vec::new();
        field_varint(1, op_type::REPLACE_XZ as u64, &mut op);
        field_varint(2, 10, &mut op);
        field_varint(3, 20, &mut op);
        field_bytes(6, &extent, &mut op);
        // PartitionInfo { size: 8192, hash: [0xab; 32] }
        let mut info = Vec::new();
        field_varint(1, 8192, &mut info);
        field_bytes(2, &[0xab; 32], &mut info);
        // PartitionUpdate { partition_name: "boot", new_partition_info: info,
        //                   operations: [op] }
        let mut part = Vec::new();
        field_bytes(1, b"boot", &mut part);
        field_bytes(7, &info, &mut part);
        field_bytes(8, &op, &mut part);
        // DeltaArchiveManifest { block_size: 4096, minor_version: 0,
        //                        partitions: [part], unknown field 99 }
        let mut manifest = Vec::new();
        field_varint(3, 4096, &mut manifest);
        field_bytes(13, &part, &mut manifest);
        field_varint(99, 12345, &mut manifest);

        let parsed = parse_manifest(&manifest).unwrap();
        assert_eq!(parsed.block_size, 4096);
        assert_eq!(parsed.partitions.len(), 1);
        let p = &parsed.partitions[0];
        assert_eq!(p.partition_name, "boot");
        assert_eq!(p.fec_roots, 2);
        assert_eq!(p.new_partition_info.as_ref().unwrap().size, 8192);
        assert_eq!(p.operations[0].op_type, op_type::REPLACE_XZ);
        assert_eq!(p.operations[0].dst_extents[0].start_block, 3);
        assert_eq!(p.operations[0].dst_extents[0].num_blocks, 2);
    }

    #[test]
    fn truncated_manifest_is_error() {
        assert!(parse_manifest(&[0x1a, 0x05, 0x01]).is_err());
    }
}
