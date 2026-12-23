//! VerityWriterAndroid equivalent: dm-verity hash tree
//! (system/extras/verity/hash_tree_builder.cpp) plus FEC Reed-Solomon parity
//! (system/extras/libfec, FEC_PARAMS: GF(2^8), poly 0x11d, first root 0,
//! primitive element 1, `fec_roots` roots, no padding).
//!
//! ota_extractor.cc's WriteVerity() runs this after all operations, before
//! truncating the image and checking its SHA-256.

use crate::extent::{read_at_or_zero, write_at};
use crate::manifest::{err, PartitionUpdate, Result};
use sha1::Digest as _;
use std::fs::File;

#[derive(Clone, Copy, PartialEq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Blake2b256,
}

impl HashAlg {
    fn from_name(name: &str) -> Result<Self> {
        // HashTreeBuilder::HashFunction, case-insensitive.
        match name.to_ascii_lowercase().as_str() {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha384" => Ok(Self::Sha384),
            "sha512" => Ok(Self::Sha512),
            "blake2b-256" => Ok(Self::Blake2b256),
            _ => err(format!("verity hash algorithm not supported: {name}")),
        }
    }

    fn digest_size(&self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 | Self::Blake2b256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Hash size rounded up to the next power of two (hash_size_).
    fn padded_size(&self) -> usize {
        self.digest_size().next_power_of_two()
    }

    /// HashBlock: digest(salt || block), zero-padded to padded_size.
    fn hash_block(&self, salt: &[u8], block: &[u8], out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.padded_size());
        out.fill(0);
        match self {
            Self::Sha1 => {
                let mut h = sha1::Sha1::new();
                h.update(salt);
                h.update(block);
                out[..20].copy_from_slice(&h.finalize());
            }
            Self::Sha256 => {
                let mut h = sha2::Sha256::new();
                h.update(salt);
                h.update(block);
                out[..32].copy_from_slice(&h.finalize());
            }
            Self::Sha384 => {
                let mut h = sha2::Sha384::new();
                h.update(salt);
                h.update(block);
                out[..48].copy_from_slice(&h.finalize());
            }
            Self::Sha512 => {
                let mut h = sha2::Sha512::new();
                h.update(salt);
                h.update(block);
                out[..64].copy_from_slice(&h.finalize());
            }
            Self::Blake2b256 => {
                use blake2::Digest as _;
                let mut h = blake2::Blake2b::<blake2::digest::consts::U32>::new();
                h.update(salt);
                h.update(block);
                out[..32].copy_from_slice(&h.finalize());
            }
        }
    }
}

fn div_round_up(x: u64, y: u64) -> u64 {
    x / y + u64::from(x % y > 0)
}

/// verity_tree_blocks(data_size, block_size, hash_size, level = 0):
/// number of hash blocks needed to cover data_size at one level.
fn level_blocks(data_size: u64, block_size: u64, hash_size: u64) -> u64 {
    let hashes_per_block = block_size / hash_size;
    div_round_up(div_round_up(data_size, block_size), hashes_per_block)
}

/// HashTreeBuilder::CalculateSize.
fn hash_tree_size(data_size: u64, block_size: u64, hash_size: u64) -> u64 {
    let mut verity_blocks = 0u64;
    let mut level_data_size = data_size;
    loop {
        let blocks = level_blocks(level_data_size, block_size, hash_size);
        verity_blocks += blocks;
        if blocks <= 1 {
            break;
        }
        level_data_size = blocks * block_size;
    }
    verity_blocks * block_size
}

/// Build the full hash tree for `data` (already read from the image) and
/// return it in on-disk order: levels written top-down, i.e. the single
/// top-level block first, base level last (WriteHashTree reads reversely).
fn build_hash_tree(
    alg: HashAlg,
    salt: &[u8],
    block_size: usize,
    data: &[u8],
) -> Result<Vec<u8>> {
    if data.len() % block_size != 0 {
        return err(format!(
            "verity data size {} is not a multiple of block size {block_size}",
            data.len()
        ));
    }
    let hash_size = alg.padded_size();
    let mut levels: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut hash_buf = vec![0u8; hash_size];
    for block in data.chunks_exact(block_size) {
        alg.hash_block(salt, block, &mut hash_buf);
        current.extend_from_slice(&hash_buf);
    }
    loop {
        // AppendPaddings: pad the level to a whole number of blocks.
        let remainder = current.len() % block_size;
        if remainder != 0 {
            current.resize(current.len() + block_size - remainder, 0);
        }
        let is_top = current.len() <= block_size;
        levels.push(current);
        if is_top {
            break;
        }
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(
            level_blocks(prev.len() as u64, block_size as u64, hash_size as u64) as usize
                * block_size,
        );
        for block in prev.chunks_exact(block_size) {
            alg.hash_block(salt, block, &mut hash_buf);
            next.extend_from_slice(&hash_buf);
        }
        current = next;
    }
    let mut out = Vec::new();
    for level in levels.iter().rev() {
        out.extend_from_slice(level);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Reed-Solomon over GF(2^8), poly 0x11d, generator roots alpha^0..alpha^(r-1)
// (Karn init_rs_char(8, 0x11d, fcr=0, prim=1, roots, pad=0)).
// ---------------------------------------------------------------------------

struct Galois {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Galois {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
        }
    }
}

/// Systematic RS parity for `data` with `roots` parity bytes:
/// remainder of data(x) * x^roots divided by the generator polynomial
/// prod_{i=0}^{roots-1} (x - alpha^i). Same output as encode_rs_char with
/// FEC_PARAMS(roots) (this is also the QR-code RS code: fcr=0, prim=1).
pub fn rs_parity(data: &[u8], roots: usize) -> Vec<u8> {
    let gf = Galois::new();
    // Generator polynomial coefficients, highest degree first, leading 1.
    let mut gen = vec![1u8];
    for i in 0..roots {
        let root = gf.exp[i]; // alpha^(fcr + i*prim), fcr=0, prim=1
        let mut next = vec![0u8; gen.len() + 1];
        for (j, &coef) in gen.iter().enumerate() {
            next[j] ^= coef;
            next[j + 1] ^= gf.mul(coef, root);
        }
        gen = next;
    }
    // Polynomial long division of data followed by `roots` zero bytes.
    let mut remainder = vec![0u8; roots];
    for &byte in data {
        let factor = byte ^ remainder[0];
        remainder.rotate_left(1);
        remainder[roots - 1] = 0;
        if factor != 0 {
            for i in 0..roots {
                remainder[i] ^= gf.mul(gen[i + 1], factor);
            }
        }
    }
    remainder
}

const FEC_RSM: u64 = 255;

/// fec_ecc_interleave(offset, rsn, rounds).
fn fec_interleave(offset: u64, rs_n: u64, rounds: u64, block_size: u64) -> u64 {
    (offset / rs_n) + (offset % rs_n) * rounds * block_size
}

/// VerityWriterAndroid::EncodeFEC (non-verify mode).
#[allow(clippy::too_many_arguments)]
fn encode_fec(
    file: &mut File,
    data_offset: u64,
    data_size: u64,
    fec_offset: u64,
    fec_size: u64,
    fec_roots: u64,
    block_size: u64,
) -> Result<()> {
    if data_size % block_size != 0 {
        return err("FEC data size is not a multiple of block size");
    }
    if fec_roots == 0 || fec_roots >= FEC_RSM {
        return err(format!("invalid fec_roots: {fec_roots}"));
    }
    let rs_n = FEC_RSM - fec_roots;
    let rounds = div_round_up(data_size / block_size, rs_n);
    if rounds * fec_roots * block_size != fec_size {
        return err(format!(
            "FEC size mismatch: rounds {rounds} * roots {fec_roots} * block_size \
             {block_size} != fec_size {fec_size}"
        ));
    }
    let bs = block_size as usize;
    let mut buffer = vec![0u8; bs];
    // rs_blocks[k * rs_n + j]: byte k of the j-th interleaved block.
    let mut rs_blocks = vec![0u8; bs * rs_n as usize];
    let mut fec = vec![0u8; bs * fec_roots as usize];
    let mut write_offset = fec_offset;
    for round in 0..rounds {
        for j in 0..rs_n {
            let offset = fec_interleave(round * rs_n * block_size + j, rs_n, rounds, block_size);
            if offset >= data_size {
                buffer.fill(0);
            } else {
                read_at_or_zero(file, data_offset + offset, &mut buffer)?;
            }
            for k in 0..bs {
                rs_blocks[k * rs_n as usize + j as usize] = buffer[k];
            }
        }
        for j in 0..bs {
            let parity = rs_parity(
                &rs_blocks[j * rs_n as usize..(j + 1) * rs_n as usize],
                fec_roots as usize,
            );
            fec[j * fec_roots as usize..(j + 1) * fec_roots as usize].copy_from_slice(&parity);
        }
        write_at(file, write_offset, &fec)?;
        write_offset += fec.len() as u64;
    }
    Ok(())
}

/// WriteVerity() from ota_extractor.cc + InstallPlan::Partition::
/// ParseVerityConfig() validation.
pub fn write_verity(partition: &PartitionUpdate, file: &mut File, block_size: u64) -> Result<()> {
    let hash_tree_blocks = partition.hash_tree_extent.map_or(0, |e| e.num_blocks);
    let fec_blocks = partition.fec_extent.map_or(0, |e| e.num_blocks);
    if hash_tree_blocks == 0 && fec_blocks == 0 {
        return Ok(());
    }

    // ParseVerityConfig: fields are only populated when the corresponding
    // extent is present in the manifest.
    let (mut ht_data_offset, mut ht_data_size, mut ht_offset, mut ht_size) = (0, 0, 0, 0);
    if let Some(extent) = partition.hash_tree_extent {
        let data_extent = partition.hash_tree_data_extent.unwrap_or_default();
        ht_data_offset = data_extent.start_block * block_size;
        ht_data_size = data_extent.num_blocks * block_size;
        ht_offset = extent.start_block * block_size;
        ht_size = extent.num_blocks * block_size;
        if ht_offset < ht_data_offset + ht_data_size {
            return err(format!(
                "invalid hash tree extents: hash tree data ends at {}, \
                 but hash tree starts at {ht_offset}",
                ht_data_offset + ht_data_size
            ));
        }
    }
    let (mut fec_data_offset, mut fec_data_size, mut fec_offset, mut fec_size) = (0, 0, 0, 0);
    if let Some(extent) = partition.fec_extent {
        let data_extent = partition.fec_data_extent.unwrap_or_default();
        fec_data_offset = data_extent.start_block * block_size;
        fec_data_size = data_extent.num_blocks * block_size;
        fec_offset = extent.start_block * block_size;
        fec_size = extent.num_blocks * block_size;
        if fec_offset < fec_data_offset + fec_data_size {
            return err(format!(
                "invalid FEC extents: FEC data ends at {}, \
                 but FEC starts at {fec_offset}",
                fec_data_offset + fec_data_size
            ));
        }
    }

    // Hash tree first: FEC data extent normally covers data + hash tree,
    // so the tree must be on disk before FEC parity is computed over it.
    if ht_size != 0 {
        let alg = HashAlg::from_name(&partition.hash_tree_algorithm)?;
        let calculated = hash_tree_size(ht_data_size, block_size, alg.padded_size() as u64);
        if calculated != ht_size {
            return err(format!(
                "verity hash tree size does not match: stored {ht_size}, \
                 calculated {calculated}"
            ));
        }
        let mut data = vec![0u8; ht_data_size as usize];
        read_at_or_zero(file, ht_data_offset, &mut data)?;
        let tree = build_hash_tree(alg, &partition.hash_tree_salt, block_size as usize, &data)?;
        write_at(file, ht_offset, &tree)?;
    }
    if fec_size != 0 {
        encode_fec(
            file,
            fec_data_offset,
            fec_data_size,
            fec_offset,
            fec_size,
            partition.fec_roots as u64,
            block_size,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rs_parity_matches_qr_code_example() {
        // Well-known QR-code RS example (same code: GF(0x11d), fcr=0):
        // 16 data codewords, 10 parity codewords.
        let data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17];
        let parity = rs_parity(&data, 10);
        assert_eq!(parity, vec![196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
    }

    #[test]
    fn hash_tree_size_and_layout() {
        // 128 data blocks of 4096, sha256: base level 128 hashes = 1 block,
        // so the tree is exactly that one block.
        assert_eq!(hash_tree_size(128 * 4096, 4096, 32), 4096);
        // 129 blocks: base level 2 blocks + top level 1 block.
        assert_eq!(hash_tree_size(129 * 4096, 4096, 32), 3 * 4096);

        let data = vec![0u8; 4096];
        let tree = build_hash_tree(HashAlg::Sha256, &[0xab; 32], 4096, &data).unwrap();
        assert_eq!(tree.len(), 4096);
        let mut expected = [0u8; 32];
        HashAlg::Sha256.hash_block(&[0xab; 32], &data, &mut expected);
        assert_eq!(&tree[..32], &expected);
        assert!(tree[32..].iter().all(|&b| b == 0));
    }
}
