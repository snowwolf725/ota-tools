//! Rust rewrite of `ota_assistant.py` from snowwolf725/payload-dumper
//! (itself decompiled from the on-device OTA assistant): dump partition
//! images from the running device and/or verify partition hashes
//! against a payload.bin manifest.
//!
//! Usage: ota_assistant <payload.bin> [--check] [--imageCheck]
//!        [--checkNewPart] [--dump]
//!
//!   --dump          Dump every partition in the manifest from
//!                   /dev/block/... to out/<partition>.img (root).
//!   --check         Hash the device partitions and compare with the
//!                   payload hash (root).
//!   --imageCheck    Hash out/<partition>.img files instead of the
//!                   device partitions.
//!   --checkNewPart  Compare against new_partition_info.hash instead
//!                   of old_partition_info.hash (default).

use ota_tools::manifest::{parse_manifest, DeltaArchiveManifest};
use sha2::Digest as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "\
OTA payload assistant

Usage: ota_assistant <payload.bin> [--check] [--imageCheck] [--checkNewPart] [--dump]

  --check         Check integrity of partitions
  --imageCheck    Check integrity of partition images
  --checkNewPart  Check hash of new partition images
  --dump          Dump partition images";

#[derive(Default)]
struct Args {
    payloadfile: String,
    check: bool,
    image_check: bool,
    check_new_part: bool,
    dump: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args::default();
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--check" => args.check = true,
            "--imageCheck" => args.image_check = true,
            "--checkNewPart" => args.check_new_part = true,
            "--dump" => args.dump = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            _ if arg.starts_with('-') => return Err(format!("unrecognized argument: {arg}")),
            _ if args.payloadfile.is_empty() => args.payloadfile = arg,
            _ => return Err(format!("unrecognized argument: {arg}")),
        }
    }
    if args.payloadfile.is_empty() {
        return Err("the following arguments are required: payloadfile".to_string());
    }
    Ok(args)
}

fn sha256sum(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn effective_uid() -> Option<u32> {
    // /proc/self/status: "Uid:\t<real>\t<effective>\t<saved>\t<fs>"
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

fn check_privileges() -> Result<(), String> {
    if std::env::var_os("SUDO_UID").is_none() && effective_uid() != Some(0) {
        return Err("You need root permission to execute this command".to_string());
    }
    Ok(())
}

/// Run a command, print its stderr if any, return its stdout.
/// (The Python original returned None when stderr was non-empty, which
/// crashed its caller; returning stdout anyway is a deliberate fix.)
fn exec_cmdline(cmd: &mut Command) -> String {
    match cmd.output() {
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.is_empty() {
                print!("{stderr}");
            }
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        Err(e) => {
            eprintln!("{e}");
            String::new()
        }
    }
}

fn dump(plist: &[(String, String)]) -> Result<(), String> {
    for (key, path) in plist {
        println!("Dump: {key}");
        let status = Command::new("dd")
            .arg(format!("if={path}"))
            .arg(format!("of=out/{key}.img"))
            .status()
            .map_err(|e| format!("dd: {e}"))?;
        if !status.success() {
            return Err(format!("dd failed for partition {key}"));
        }
    }
    println!("Finished");
    Ok(())
}

fn get_partition_list(dam: &DeltaArchiveManifest) -> Vec<(String, String)> {
    let slot = exec_cmdline(Command::new("getprop").arg("ro.boot.slot_suffix"));
    let slot = slot.trim();
    let mut result = Vec::new();
    for part in &dam.partitions {
        let pname = &part.partition_name;
        let fullpath = format!("/dev/block/bootdevice/by-name/{pname}");
        let fullpath_slot = format!("{fullpath}{slot}");
        let fullpath_in_mapper = format!("/dev/block/mapper/{pname}{slot}");
        if Path::new(&fullpath).exists() {
            result.push((pname.clone(), fullpath));
        } else if Path::new(&fullpath_slot).exists() {
            result.push((pname.clone(), fullpath_slot));
        } else if Path::new(&fullpath_in_mapper).exists() {
            result.push((pname.clone(), fullpath_in_mapper));
        } else {
            println!("partition not found");
        }
    }
    result
}

/// Read the first `max_bytes` of a file into `<stem>.img` next to it.
fn cut_file(file_path: &Path, max_bytes: u64) -> std::io::Result<PathBuf> {
    let file_size = std::fs::metadata(file_path)?.len();
    let read_bytes = max_bytes.min(file_size);
    let new_file_path = file_path.with_extension("img");
    let mut input = File::open(file_path)?;
    let mut output = File::create(&new_file_path)?;
    let mut remaining = read_bytes;
    let mut buf = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let chunk = remaining.min(buf.len() as u64) as usize;
        input.read_exact(&mut buf[..chunk])?;
        output.write_all(&buf[..chunk])?;
        remaining -= chunk as u64;
    }
    Ok(new_file_path)
}

/// Partitions whose block device is larger than the image in the
/// payload: copy the device to out/<name> and truncate to the new
/// partition size before hashing. (Name and list kept from the
/// original, including the "adject" spelling.)
const ADJECT_ARRAY: &[&str] = &[
    "aop",
    "aop_config",
    "bluetooth",
    "cpucp",
    "cpucp_dtb",
    "devcfg",
    "featenabler",
    "hyp",
    "imagefv",
    "keymaster",
    "modem",
    "oplus_sec",
    "oplusstanvbk",
    "qupfw",
    "shrm",
    "splash",
    "tz",
    "uefi",
    "uefisecapp",
    "vbmeta",
    "vbmeta_system",
    "vbmeta_vendor",
];

fn adject_file_size(pname: &str, part_path: &str, file_size: u64) -> std::io::Result<PathBuf> {
    if ADJECT_ARRAY.contains(&pname) {
        let copied = PathBuf::from(format!("out/{pname}"));
        std::fs::copy(part_path, &copied)?;
        cut_file(&copied, file_size)
    } else {
        Ok(PathBuf::from(part_path))
    }
}

fn check(
    dam: &DeltaArchiveManifest,
    plist: &[(String, String)],
    is_local: bool,
    is_check_new_partition: bool,
) -> Result<(), String> {
    std::fs::create_dir_all("out").map_err(|e| e.to_string())?;
    for part in &dam.partitions {
        let pname = &part.partition_name;
        let mut imgpath = PathBuf::from(format!("out/{pname}.img"));
        if is_local {
            let part_path = plist
                .iter()
                .find(|(name, _)| name == pname)
                .map(|(_, path)| path.as_str());
            let Some(part_path) = part_path else {
                // The Python original crashed with KeyError here.
                println!("Partition:\t{pname}");
                println!("Result:\t\t \x1b[41m<<Fail>>\x1b[0m (partition not found)");
                println!();
                continue;
            };
            let new_size = part
                .new_partition_info
                .as_ref()
                .map(|info| info.size)
                .unwrap_or(0);
            imgpath = adject_file_size(pname, part_path, new_size)
                .map_err(|e| format!("{pname}: {e}"))?;
        }
        let filehash = sha256sum(&imgpath).map_err(|e| format!("{}: {e}", imgpath.display()))?;
        let info = if is_check_new_partition {
            part.new_partition_info.as_ref()
        } else {
            part.old_partition_info.as_ref()
        };
        let part_hash: String = info
            .map(|info| info.hash.iter().map(|b| format!("{b:02x}")).collect())
            .unwrap_or_default();

        println!("Partition:\t{pname}");
        println!(
            "Size:\t{}",
            part.new_partition_info
                .as_ref()
                .map(|info| info.size)
                .unwrap_or(0)
        );
        println!("Hash in payload: {part_hash}");
        println!("Image hash:\t{filehash}");
        if filehash == part_hash {
            println!("Result:\t\t \x1b[42m<<Pass>>\x1b[0m");
        } else {
            println!("Result:\t\t \x1b[41m<<Fail>>\x1b[0m");
        }
        println!();
    }
    Ok(())
}

fn read_manifest(path: &str) -> Result<DeltaArchiveManifest, String> {
    let mut file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut header = [0u8; 24];
    file.read_exact(&mut header)
        .map_err(|e| format!("{path}: {e}"))?;
    if &header[0..4] != b"CrAU" {
        return Err("payload magic is not CrAU".to_string());
    }
    let file_format_version = u64::from_be_bytes(header[4..12].try_into().unwrap());
    if file_format_version != 2 {
        return Err(format!(
            "unsupported payload file format version {file_format_version}"
        ));
    }
    let manifest_size = u64::from_be_bytes(header[12..20].try_into().unwrap());
    let mut manifest = vec![0u8; manifest_size as usize];
    file.read_exact(&mut manifest)
        .map_err(|e| format!("{path}: {e}"))?;
    let _ = file.seek(SeekFrom::Current(0));
    parse_manifest(&manifest).map_err(|e| e.0)
}

fn run() -> Result<(), String> {
    let args = parse_args().map_err(|e| format!("{e}\n\n{USAGE}"))?;
    std::fs::create_dir_all("out").map_err(|e| e.to_string())?;
    let dam = read_manifest(&args.payloadfile)?;

    if args.dump {
        check_privileges()?;
        let plist = get_partition_list(&dam);
        dump(&plist)
    } else if args.image_check {
        check(&dam, &[], false, args.check_new_part)
    } else if args.check {
        check_privileges()?;
        let plist = get_partition_list(&dam);
        check(&dam, &plist, true, args.check_new_part)
    } else {
        Ok(())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adject_list_matches_original() {
        assert_eq!(ADJECT_ARRAY.len(), 22);
        assert!(ADJECT_ARRAY.contains(&"abl") == false);
        assert!(ADJECT_ARRAY.contains(&"uefi"));
        assert!(ADJECT_ARRAY.contains(&"vbmeta_system"));
    }

    #[test]
    fn cut_file_truncates_to_img() {
        let dir = std::env::temp_dir().join("ota-assistant-test");
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("uefi");
        std::fs::write(&src, vec![7u8; 1000]).unwrap();
        let out = cut_file(&src, 300).unwrap();
        assert_eq!(out, dir.join("uefi.img"));
        assert_eq!(std::fs::metadata(&out).unwrap().len(), 300);
        // max_bytes larger than the file keeps the whole file.
        let out = cut_file(&src, 5000).unwrap();
        assert_eq!(std::fs::metadata(&out).unwrap().len(), 1000);
    }
}
