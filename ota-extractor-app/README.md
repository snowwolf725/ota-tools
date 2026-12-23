# OTA 解包工具 (Android)

Android app with two tabs, using the Rust rewrite of AOSP
`ota_extractor.cc` (see `../ota-tools/`) bundled as a native
arm64 executable (`app/src/main/jniLibs/arm64-v8a/libota_extractor.so`,
extracted to `nativeLibraryDir` and run as a subprocess).

## Tabs

- **全量包解包** — pick an OTA archive (`.zip`, or `payload.bin` itself).
  Images are extracted to `/sdcard/ota_extractor/<archive name>/`
  (archive file name without extension; editable before starting).
- **增量包解包** — pick a base archive (底包) and an incremental archive
  (增量包). The base payload is extracted first to
  `/sdcard/ota_extractor/<base name>/`, then the incremental payload is
  applied with `--input_dir` pointing at those base images, outputting
  to `/sdcard/ota_extractor/<incremental name>/`.

## How it works

- The app parses the zip central directory (including ZIP64) to find
  `payload.bin`. OTA zips store it uncompressed, so the extractor is
  run directly on the zip with `--payload_offset <offset>` — no need
  to unpack multi-GB payloads first. If `payload.bin` is DEFLATED, it
  is streamed to a temp file in the output directory and removed after.
- Extraction runs in a foreground service with a wake lock, streaming
  the extractor's log into the UI; it can be cancelled.
- Requires **all-files access** (`MANAGE_EXTERNAL_STORAGE`) to read
  archives by real path and write to `/sdcard/ota_extractor/`. The app
  prompts for it on first use. Picked files must resolve to a real
  path on internal storage (the native binary pread()s the payload at
  an offset, so a content stream is not enough).
- Operation support matches the Rust extractor: REPLACE, REPLACE_BZ,
  REPLACE_XZ (including BCJ x86/ARM/ARM-Thumb and delta filter chains), ZERO, DISCARD, SOURCE_COPY, BSDIFF / SOURCE_BSDIFF,
  BROTLI_BSDIFF, plus verity hash tree + FEC regeneration.
  PUFFDIFF / ZUCCHINI / LZ4DIFF operations are not implemented and
  fail with a clear error in the log.
- arm64-v8a only, minSdk 26. Release APK is debug-key signed.

## Rebuilding the native binary

```sh
cd ../ota-tools
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/29.0.14206865
cargo ndk -t arm64-v8a --platform 26 build --release
$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip \
    target/aarch64-linux-android/release/ota_extractor
cp target/aarch64-linux-android/release/ota_extractor \
    ../ota-extractor-app/app/src/main/jniLibs/arm64-v8a/libota_extractor.so
```

## Build

```sh
gradle :app:assembleRelease
```

Unit tests for the zip parser (`PayloadZipTest`) run on the JVM.
