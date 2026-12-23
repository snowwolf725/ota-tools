//! Rust rewrite of AOSP `system/update_engine/aosp/ota_extractor.cc`:
//! extract partition images from an Android OTA `payload.bin`.
//!
//! Command-line flags intentionally keep the original gflags names and
//! semantics:
//!   --payload <path>        Path to payload.bin (required)
//!   --input_dir <dir>       Source images, only for incremental OTAs
//!   --output_dir <dir>      Directory to put output images
//!   --payload_offset <n>    Offset of payload.bin inside the file
//!                           (e.g. when --payload points at an OTA .zip)
//!   --partitions a,b,c      Only extract these partitions (default: all)
//!   --single_thread         Limit extraction to a single thread
//!
//! See README.md for supported operations and deliberate deviations from
//! the C++ original.

use ota_tools::extent::{extents_byte_len, read_at_exact, ExtentReader, ExtentWriter};
use ota_tools::manifest::{
    err, op_type, DeltaArchiveManifest, InstallOperation, PartitionUpdate, Result,
};
use ota_tools::{bsdiff, manifest, verity, xz};
use sha2::Digest as _;
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DELTA_MAGIC: &[u8; 4] = b"CrAU";
/// kMinSupportedMajorPayloadVersion == kMaxSupportedMajorPayloadVersion == 2
const SUPPORTED_MAJOR_VERSION: u64 = 2;
/// magic(4) + version(8) + manifest_size(8) + metadata_signature_size(4)
const HEADER_SIZE: u64 = 24;

#[derive(Default, Debug)]
struct Flags {
    payload: String,
    input_dir: String,
    output_dir: String,
    payload_offset: i64,
    partitions: String,
    single_thread: bool,
}

const USAGE: &str = "\
A tool to extract device images from Android OTA packages

Usage: ota_extractor --payload <payload.bin> [options]

  --payload <path>       Path to payload.bin (required)
  --input_dir <dir>      Directory to read input images. Only required for
                         incremental OTAs
  --output_dir <dir>     Directory to put output images
  --payload_offset <n>   Offset to start of payload.bin. Useful if payload
                         path actually points to a .zip file containing
                         payload.bin
  --partitions <a,b,c>   Comma separated list of partitions to extract,
                         leave empty for extracting all partitions
  --single_thread        Limit extraction to a single thread
  --help                 Show this help
";

fn parse_flags(args: &[String]) -> std::result::Result<Flags, String> {
    let mut flags = Flags::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        // gflags accepts -flag, --flag, -flag=value and --flag=value.
        let stripped = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'));
        let Some(stripped) = stripped else {
            // Positional arguments are left over by gflags and ignored by
            // the original main().
            continue;
        };
        if stripped.is_empty() {
            continue; // "--" terminator; rest would be positional
        }
        let (name, inline_value) = match stripped.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (stripped, None),
        };
        let mut take_value = |flags_name: &str| -> std::result::Result<String, String> {
            if let Some(v) = &inline_value {
                return Ok(v.clone());
            }
            let v = args
                .get(i)
                .ok_or_else(|| format!("flag --{flags_name} requires a value"))?
                .clone();
            i += 1;
            Ok(v)
        };
        match name {
            "help" | "helpshort" | "h" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "payload" => flags.payload = take_value(name)?,
            "input_dir" => flags.input_dir = take_value(name)?,
            "output_dir" => flags.output_dir = take_value(name)?,
            "partitions" => flags.partitions = take_value(name)?,
            "payload_offset" => {
                let v = take_value(name)?;
                flags.payload_offset = v
                    .parse()
                    .map_err(|_| format!("invalid --payload_offset value: {v}"))?;
            }
            "single_thread" => {
                flags.single_thread = match inline_value.as_deref() {
                    None => true,
                    Some("true") | Some("1") | Some("t") | Some("y") | Some("yes") => true,
                    Some("false") | Some("0") | Some("f") | Some("n") | Some("no") => false,
                    Some(other) => {
                        return Err(format!("invalid --single_thread value: {other}"));
                    }
                };
            }
            "nosingle_thread" => flags.single_thread = false,
            other => return Err(format!("unknown flag: --{other}\n\n{USAGE}")),
        }
    }
    Ok(flags)
}

struct PayloadMetadata {
    manifest_size: u64,
    metadata_signature_size: u64,
}

impl PayloadMetadata {
    fn metadata_size(&self) -> u64 {
        HEADER_SIZE + self.manifest_size
    }
}

/// PayloadMetadata::ParsePayloadHeader.
fn parse_payload_header(header: &[u8]) -> Result<PayloadMetadata> {
    if (header.len() as u64) < HEADER_SIZE {
        return err("insufficient data for payload header");
    }
    if &header[..4] != DELTA_MAGIC {
        return err(format!(
            "bad payload format -- invalid delta magic: {:02x}{:02x}{:02x}{:02x} \
             expected: {:02x}{:02x}{:02x}{:02x}",
            header[0], header[1], header[2], header[3],
            DELTA_MAGIC[0], DELTA_MAGIC[1], DELTA_MAGIC[2], DELTA_MAGIC[3]
        ));
    }
    let version = u64::from_be_bytes(header[4..12].try_into().unwrap());
    if version != SUPPORTED_MAJOR_VERSION {
        return err(format!(
            "bad payload format -- unsupported payload version: {version}"
        ));
    }
    let manifest_size = u64::from_be_bytes(header[12..20].try_into().unwrap());
    let metadata_signature_size =
        u32::from_be_bytes(header[20..24].try_into().unwrap()) as u64;
    // Overflow checks mirroring the C++ (metadata_size_ + signature size).
    HEADER_SIZE
        .checked_add(manifest_size)
        .and_then(|s| s.checked_add(metadata_signature_size))
        .ok_or_else(|| manifest::Error("overflow detected on manifest size".into()))?;
    Ok(PayloadMetadata {
        manifest_size,
        metadata_signature_size,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(data).to_vec()
}

fn sha256_of_file(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path)
        .map_err(|e| manifest::Error(format!("open {}: {e}", path.display())))?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| manifest::Error(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_vec())
}

/// ReadAndHashExtents: SHA-256 over the source extents' contents.
fn hash_extents(file: &mut File, op: &InstallOperation, block_size: u64) -> Result<Vec<u8>> {
    let mut reader = ExtentReader::new(file, &op.src_extents, block_size)?;
    let mut hasher = sha2::Sha256::new();
    let mut remaining = reader.total_size;
    let mut buf = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let chunk = std::cmp::min(remaining, buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..chunk])?;
        hasher.update(&buf[..chunk]);
        remaining -= chunk as u64;
    }
    Ok(hasher.finalize().to_vec())
}

fn check_hash(actual: &[u8], expected: &[u8], what: &str, partition: &str) -> Result<()> {
    if actual != expected {
        return err(format!(
            "{what} hash mismatch: actual {}, expected {}, failed partition: {partition}",
            hex(actual),
            hex(expected)
        ));
    }
    Ok(())
}

/// InstallOperationExecutor dispatch, mirroring
/// ExtractImageFromPartition's if/else chain in ota_extractor.cc.
fn execute_operation(
    op: &InstallOperation,
    blob: &[u8],
    out_file: &mut File,
    in_file: Option<&mut File>,
    block_size: u64,
    partition_name: &str,
) -> Result<()> {
    let mut writer = ExtentWriter::new(out_file, &op.dst_extents, block_size);
    match op.op_type {
        // The C++ caller only routes ZERO here; DISCARD falls into the diff
        // branch and fails. ExecuteZeroOrDiscardOperation supports both, so
        // we accept DISCARD too (documented deviation).
        op_type::ZERO | op_type::DISCARD => {
            let total = extents_byte_len(&op.dst_extents, block_size)?;
            let zeros = vec![0u8; 1024 * 1024];
            let mut remaining = total;
            while remaining > 0 {
                let chunk = std::cmp::min(remaining, zeros.len() as u64) as usize;
                writer.write_all(&zeros[..chunk])?;
                remaining -= chunk as u64;
            }
            Ok(())
        }
        op_type::REPLACE => writer.write_all(blob),
        op_type::REPLACE_BZ => {
            let mut decoder = bzip2::read::BzDecoder::new(blob);
            std::io::copy(&mut decoder, &mut writer).map_err(|e| {
                manifest::Error(format!("REPLACE_BZ decompress failed: {e}"))
            })?;
            Ok(())
        }
        op_type::REPLACE_XZ => xz::xz_decompress(blob, &mut writer).map_err(|e| {
            manifest::Error(format!("REPLACE_XZ decompress failed: {}", e.0))
        }),
        op_type::SOURCE_COPY => {
            let in_file = in_file.ok_or_else(|| {
                manifest::Error(format!(
                    "SOURCE_COPY requires a source image, failed partition: {partition_name}"
                ))
            })?;
            let mut reader = ExtentReader::new(in_file, &op.src_extents, block_size)?;
            let mut remaining = reader.total_size;
            let mut buf = vec![0u8; 1024 * 1024];
            while remaining > 0 {
                let chunk = std::cmp::min(remaining, buf.len() as u64) as usize;
                reader.read_exact(&mut buf[..chunk])?;
                writer.write_all(&buf[..chunk])?;
                remaining -= chunk as u64;
            }
            Ok(())
        }
        op_type::BSDIFF | op_type::SOURCE_BSDIFF | op_type::BROTLI_BSDIFF => {
            let in_file = in_file.ok_or_else(|| {
                manifest::Error(format!(
                    "{} requires a source image, failed partition: {partition_name}",
                    op_type::name(op.op_type)
                ))
            })?;
            let mut reader = ExtentReader::new(in_file, &op.src_extents, block_size)?;
            let src = reader.read_to_vec()?;
            let new_data = bsdiff::bspatch(&src, blob)?;
            writer.write_all(&new_data)
        }
        op_type::PUFFDIFF | op_type::ZUCCHINI | op_type::LZ4DIFF_BSDIFF
        | op_type::LZ4DIFF_PUFFDIFF => err(format!(
            "unsupported operation type {} ({}) in partition {partition_name}: \
             puffdiff/zucchini/lz4diff are not implemented in this Rust rewrite",
            op.op_type,
            op_type::name(op.op_type)
        )),
        other => err(format!(
            "unexpected operation type {other} ({}) in partition {partition_name}",
            op_type::name(other)
        )),
    }
}

/// ExtractImageFromPartition.
#[allow(clippy::too_many_arguments)]
fn extract_partition(
    manifest: &DeltaArchiveManifest,
    partition: &PartitionUpdate,
    data_begin: u64,
    payload_path: &Path,
    input_dir: &Path,
    output_dir: &Path,
) -> Result<()> {
    let block_size = manifest.block_size as u64;
    let new_info = partition.new_partition_info.clone().unwrap_or_default();
    eprintln!(
        "Extracting partition {} size: {}",
        partition.partition_name, new_info.size
    );

    // The C++ joins the name verbatim; reject path separators so a crafted
    // manifest cannot write outside output_dir (documented deviation).
    if partition.partition_name.is_empty()
        || partition.partition_name.contains('/')
        || partition.partition_name.contains('\\')
        || partition.partition_name == "."
        || partition.partition_name == ".."
    {
        return err(format!(
            "invalid partition name: {:?}",
            partition.partition_name
        ));
    }
    let output_path: PathBuf = output_dir.join(format!("{}.img", partition.partition_name));
    // O_RDWR | O_CREAT, 0644 in the original (no O_TRUNC; we truncate so
    // stale bytes from a previous, larger image cannot leak into regions
    // no operation writes -- the final hash check covers this either way).
    let mut out_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&output_path)
        .map_err(|e| {
            manifest::Error(format!("failed to open {}: {e}", output_path.display()))
        })?;

    let mut in_file: Option<File> = None;
    if partition.old_partition_info.is_some() {
        let input_path = input_dir.join(format!("{}.img", partition.partition_name));
        eprintln!(
            "Incremental OTA detected for partition {} opening source image {}",
            partition.partition_name,
            input_path.display()
        );
        in_file = Some(File::open(&input_path).map_err(|e| {
            manifest::Error(format!("failed to open {}: {e}", input_path.display()))
        })?);
    }

    let mut payload_file = File::open(payload_path)
        .map_err(|e| manifest::Error(format!("failed to open payload file: {e}")))?;

    for op in &partition.operations {
        if let Some(expected) = &op.src_sha256_hash {
            let in_f = in_file.as_mut().ok_or_else(|| {
                manifest::Error(format!(
                    "src_sha256_hash present but no source image, failed partition: {}",
                    partition.partition_name
                ))
            })?;
            let actual = hash_extents(in_f, op, block_size)?;
            check_hash(&actual, expected, "src", &partition.partition_name)?;
        }

        let mut blob = vec![0u8; op.data_length as usize];
        if !blob.is_empty() {
            let offset = data_begin
                .checked_add(op.data_offset)
                .ok_or_else(|| manifest::Error("operation data offset overflow".into()))?;
            read_at_exact(&mut payload_file, offset, &mut blob)?;
        }
        if let Some(expected) = &op.data_sha256_hash {
            check_hash(
                &sha256(&blob),
                expected,
                "data",
                &partition.partition_name,
            )?;
        }

        execute_operation(
            op,
            &blob,
            &mut out_file,
            in_file.as_mut(),
            block_size,
            &partition.partition_name,
        )?;
    }

    verity::write_verity(partition, &mut out_file, block_size)?;

    out_file.set_len(new_info.size).map_err(|e| {
        manifest::Error(format!(
            "failed to truncate {} to {}: {e}",
            output_path.display(),
            new_info.size
        ))
    })?;
    out_file
        .flush()
        .map_err(|e| manifest::Error(format!("flush {}: {e}", output_path.display())))?;
    drop(out_file);

    let actual_hash = sha256_of_file(&output_path)?;
    if actual_hash != new_info.hash {
        return err(format!(
            "partition {} hash mismatches: actual {}, expected {}. Either the \
             source image or OTA package is corrupted.",
            partition.partition_name,
            hex(&actual_hash),
            hex(&new_info.hash)
        ));
    }

    eprintln!("Extracted partition {}", partition.partition_name);
    Ok(())
}

use std::io::Write as _;

fn is_incremental(manifest: &DeltaArchiveManifest) -> bool {
    manifest
        .partitions
        .iter()
        .any(|p| p.old_partition_info.is_some())
}

/// ExtractImagesFromOTA. Single-thread mode stops at the first failure;
/// parallel mode (std::async in the original) attempts every partition.
fn extract_images(
    manifest: &DeltaArchiveManifest,
    data_begin: u64,
    flags: &Flags,
    partitions: &BTreeSet<String>,
) -> bool {
    let selected: Vec<&PartitionUpdate> = manifest
        .partitions
        .iter()
        .filter(|p| partitions.is_empty() || partitions.contains(&p.partition_name))
        .collect();
    let payload_path = Path::new(&flags.payload);
    let input_dir = Path::new(&flags.input_dir);
    let output_dir = Path::new(&flags.output_dir);

    if flags.single_thread {
        for partition in selected {
            if let Err(e) = extract_partition(
                manifest,
                partition,
                data_begin,
                payload_path,
                input_dir,
                output_dir,
            ) {
                eprintln!(
                    "ERROR: Extraction of partition {} failed: {e}",
                    partition.partition_name
                );
                return false;
            }
        }
        true
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = selected
                .iter()
                .map(|partition| {
                    (
                        partition.partition_name.clone(),
                        scope.spawn(move || {
                            extract_partition(
                                manifest,
                                partition,
                                data_begin,
                                payload_path,
                                input_dir,
                                output_dir,
                            )
                        }),
                    )
                })
                .collect();
            let mut ret = true;
            for (name, handle) in handles {
                match handle.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        ret = false;
                        eprintln!("ERROR: Extraction of partition {name} failed: {e}");
                    }
                    Err(_) => {
                        ret = false;
                        eprintln!("ERROR: Extraction of partition {name} failed: thread panicked");
                    }
                }
            }
            ret
        })
    }
}

fn run(flags: &Flags) -> std::result::Result<(), String> {
    // android::base::Tokenize(FLAGS_partitions, ",") into a std::set.
    let partitions: BTreeSet<String> = flags
        .partitions
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();

    if flags.payload.is_empty() {
        return Err("--payload <payload path> is required".into());
    }
    if !partitions.is_empty() {
        let names: Vec<&str> = partitions.iter().map(|s| s.as_str()).collect();
        eprintln!("Extracting {}", names.join(", "));
    }
    if flags.payload_offset < 0 {
        return Err(format!(
            "invalid --payload_offset: {}",
            flags.payload_offset
        ));
    }
    let payload_offset = flags.payload_offset as u64;

    let mut payload_file = File::open(&flags.payload)
        .map_err(|e| format!("Failed to open payload file: {e}"))?;
    let payload_size = payload_file
        .metadata()
        .map_err(|e| format!("Couldn't determine size of payload file: {e}"))?
        .len();
    if payload_size == 0 {
        return Err("Couldn't determine size of payload file, or payload file is empty".into());
    }
    if payload_offset >= payload_size {
        return Err(format!(
            "--payload_offset {payload_offset} is beyond payload file size {payload_size}"
        ));
    }

    // The original mmaps the whole file; we only read the header + manifest
    // and pread() each operation blob, which behaves the same without
    // requiring the payload to fit in address space.
    let mut header = vec![0u8; HEADER_SIZE as usize];
    payload_file
        .seek(SeekFrom::Start(payload_offset))
        .map_err(|e| format!("seek payload: {e}"))?;
    payload_file
        .read_exact(&mut header)
        .map_err(|_| "Payload header parse failed! (insufficient data)".to_string())?;
    let metadata = parse_payload_header(&header).map_err(|e| e.0)?;

    let manifest_len = metadata.manifest_size as usize;
    if payload_offset + metadata.metadata_size() + metadata.metadata_signature_size
        > payload_size
    {
        return Err("Failed to parse manifest! (payload truncated)".into());
    }
    let mut manifest_buf = vec![0u8; manifest_len];
    payload_file
        .read_exact(&mut manifest_buf)
        .map_err(|e| format!("Failed to parse manifest!: {e}"))?;
    let manifest = manifest::parse_manifest(&manifest_buf)
        .map_err(|e| format!("Failed to parse manifest!: {}", e.0))?;

    if is_incremental(&manifest) && flags.input_dir.is_empty() {
        return Err(format!(
            "{} is an incremental OTA, --input_dir parameter is required.",
            flags.payload
        ));
    }

    let data_begin =
        metadata.metadata_size() + metadata.metadata_signature_size + payload_offset;
    if extract_images(&manifest, data_begin, flags, &partitions) {
        Ok(())
    } else {
        Err("extraction failed".into())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flags = match parse_flags(&args) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::from(1);
        }
    };
    match run(&flags) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if e != "extraction failed" {
                eprintln!("ERROR: {e}");
            }
            ExitCode::from(1)
        }
    }
}
