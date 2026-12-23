# ota-tools (Rust)

Two binaries sharing one library (`src/lib.rs`):

- `ota_extractor` — Rust rewrite of AOSP
  `system/update_engine/aosp/ota_extractor.cc`
  (<https://android.googlesource.com/platform/system/update_engine/+/refs/heads/main/aosp/ota_extractor.cc>):
  extract partition images (`<partition>.img`) from an Android OTA
  `payload.bin`, verifying per-operation and per-partition SHA-256
  hashes.
- `ota_assistant` — Rust rewrite of `ota_assistant.py` from
  snowwolf725/payload-dumper: on-device partition dump and hash
  checking against a payload manifest (see below).

## Build & run

Static builds (no runtime library dependencies beyond the kernel):

```sh
# x86_64 Linux (static-pie, glibc linked in)
RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --target x86_64-unknown-linux-gnu
# arm64 Android (bionic linked in; needs cargo-ndk and an NDK)
RUSTFLAGS="-C target-feature=+crt-static" \
    cargo ndk -t arm64-v8a -P 26 build --release
```

A plain dynamic build also works:

```sh
cargo build --release
./target/release/ota_extractor \
    --payload payload.bin \
    --output_dir out/
# incremental OTA: also pass the source images
./target/release/ota_extractor \
    --payload payload.bin \
    --input_dir old_images/ \
    --output_dir out/
# payload.bin inside an OTA zip: point at the zip and give the offset
./target/release/ota_extractor \
    --payload ota.zip --payload_offset 123456 \
    --output_dir out/ --partitions boot,system
```

Flags keep the original gflags names and semantics (`--flag value`,
`--flag=value` and `-flag=value` are all accepted):

| Flag | Meaning |
|---|---|
| `--payload <path>` | Path to payload.bin (required) |
| `--input_dir <dir>` | Directory to read input images. Only required for incremental OTAs |
| `--output_dir <dir>` | Directory to put output images (must already exist; empty = current directory) |
| `--payload_offset <n>` | Offset to start of payload.bin inside the file |
| `--partitions a,b,c` | Comma separated list of partitions to extract; empty = all |
| `--single_thread` | Limit extraction to a single thread (default: one thread per partition) |

Exit code is 0 on success, 1 on any failure. In parallel mode every
selected partition is attempted; in `--single_thread` mode extraction
stops at the first failure, matching the original.

## ota_assistant

```sh
cargo build --release   # builds both binaries
./target/release/ota_assistant payload.bin --dump          # root, on device
./target/release/ota_assistant payload.bin --check         # root, on device
./target/release/ota_assistant payload.bin --imageCheck    # hash out/*.img
./target/release/ota_assistant payload.bin --imageCheck --checkNewPart
```

- `--dump` (root): for each partition in the manifest, resolve
  `/dev/block/bootdevice/by-name/<name>` (then `<name><slot_suffix>`,
  then `/dev/block/mapper/<name><slot_suffix>`, slot from
  `getprop ro.boot.slot_suffix`) and `dd` it to `out/<name>.img`.
- `--check` (root): hash each device partition and compare with the
  payload hash — `old_partition_info.hash` by default,
  `new_partition_info.hash` with `--checkNewPart`. Partitions in the
  original's "adject" list (aop, modem, uefi, vbmeta, ...) are first
  copied to `out/<name>` and truncated to the new partition size.
- `--imageCheck`: same comparison, but hashing `out/<name>.img`
  files; no root needed.
- Output format (Partition / Size / Hash in payload / Image hash /
  green `<<Pass>>` or red `<<Fail>>`) matches the Python original,
  including printing the new partition size even when checking the
  old hash.

Deliberate deviations from the Python original: a missing partition
in `--check` is reported as Fail and skipped instead of crashing with
KeyError, and command stderr no longer makes `getprop` output
disappear.

## What is implemented

- Payload header parsing (`CrAU`, major version 2, manifest size,
  metadata signature size) per `payload_metadata.cc`.
- `DeltaArchiveManifest` protobuf parsing (hand-written wire-format
  parser in `src/manifest.rs`, no protoc needed).
- Operations: `REPLACE`, `REPLACE_BZ` (bzip2), `REPLACE_XZ` (xz, including BCJ x86/ARM/ARM-Thumb and delta
  filter chains in front of LZMA2 — see `src/xz.rs`),
  `ZERO`, `DISCARD`, `SOURCE_COPY`, `BSDIFF` / `SOURCE_BSDIFF`
  (BSDIFF40) and `BROTLI_BSDIFF` (BSDF2 with bzip2/brotli streams).
- `src_sha256_hash` / `data_sha256_hash` verification per operation and
  the final whole-partition SHA-256 check against
  `new_partition_info.hash`, after truncating to `new_partition_info.size`.
- dm-verity hash tree regeneration (`sha1`, `sha256`, `sha384`,
  `sha512`, `blake2b-256`; salted, top-down level order) and FEC
  Reed-Solomon parity (GF(2^8), poly 0x11d, `fec_roots` roots,
  `fec_ecc_interleave` layout), i.e. `VerityWriterAndroid` behavior.
- Sparse-hole destination extents (`start_block == u64::MAX`).

## Not implemented

- `PUFFDIFF`, `ZUCCHINI`, `LZ4DIFF_BSDIFF`, `LZ4DIFF_PUFFDIFF`
  operations: extraction fails with a clear "unsupported operation"
  error naming the partition. (Full OTAs normally only use
  REPLACE_XZ/ZERO; incremental OTAs may use puffdiff/lz4diff for
  some partitions.)
- Payload/metadata signature verification: the original
  `ota_extractor.cc` does not verify signatures either.

## Deliberate deviations from the C++ original

- `DISCARD` is executed like `ZERO` (the original caller only routes
  `ZERO` to `ExecuteZeroOrDiscardOperation`, so `DISCARD` fails there).
- The output image is truncated on open, so stale bytes from a previous
  larger image cannot leak into unwritten regions (original: no
  `O_TRUNC`).
- Partition names containing `/` or `\` are rejected instead of being
  joined verbatim into the output path.
- Failures that are `CHECK` crashes in the original (hash mismatch,
  verity size mismatch, truncated payload, ...) are reported as errors
  with exit code 1.
- The payload is not mmap'ed; only the header/manifest are read up
  front and each operation blob is pread() on demand.
- bsdiff source extents and patch streams are held in memory.

## Tests

```sh
cargo test
# end-to-end with a synthetic payload covering every supported
# operation plus verity hash tree and FEC:
python3 tools/make_test_payload.py /tmp/ota-test
mkdir -p /tmp/ota-test/out
./target/release/ota_extractor --payload /tmp/ota-test/payload.bin \
    --input_dir /tmp/ota-test/input --output_dir /tmp/ota-test/out
for f in /tmp/ota-test/expected/*.img; do
  cmp "$f" "/tmp/ota-test/out/$(basename "$f")" && echo "OK $(basename "$f")"
done
```

`tools/make_test_payload.py` needs Python `brotli` for the
BROTLI_BSDIFF case.
