package app.ota.extractor;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Locates payload.bin inside an OTA zip without extracting it, so the
 * Rust ota_extractor can be pointed at the zip directly with
 * --payload_offset (OTA zips store payload.bin uncompressed).
 *
 * Parses the zip central directory by hand, including ZIP64, which
 * multi-GB OTA packages always use. If payload.bin turns out to be
 * DEFLATED, the caller falls back to extracting it to a temp file.
 */
public final class PayloadZip {

    public static final int METHOD_STORED = 0;
    public static final int METHOD_DEFLATED = 8;
    /** The selected file is payload.bin itself. */
    public static final int METHOD_RAW_PAYLOAD = -1;

    public static final class Result {
        /** Byte offset of payload.bin data inside the archive file. */
        public final long offset;
        public final int method;
        public final long compressedSize;
        public final long uncompressedSize;
        public final String entryName;

        Result(long offset, int method, long compressedSize, long uncompressedSize,
               String entryName) {
            this.offset = offset;
            this.method = method;
            this.compressedSize = compressedSize;
            this.uncompressedSize = uncompressedSize;
            this.entryName = entryName;
        }
    }

    public interface Progress {
        void onProgress(long bytesWritten);
    }

    private PayloadZip() {
    }

    /** Output directory name for an archive: file name minus extension, sanitized. */
    public static String archiveBaseName(String fileName) {
        String name = fileName == null ? "" : fileName;
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        int dot = name.lastIndexOf('.');
        if (dot >= 0) {
            name = name.substring(0, dot);
        }
        name = name.replaceAll("[\\\\/:*?\"<>|]", "_").trim();
        return name.isEmpty() ? "ota" : name;
    }

    public static Result findPayload(File archive) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(archive, "r")) {
            long len = raf.length();
            if (len < 4) {
                throw new IOException("File too small, not a valid OTA archive: " + archive.getName());
            }
            byte[] magic = new byte[4];
            raf.readFully(magic);
            if (magic[0] == 'C' && magic[1] == 'r' && magic[2] == 'A' && magic[3] == 'U') {
                // payload.bin itself (CrAU magic).
                return new Result(0, METHOD_RAW_PAYLOAD, len, len, archive.getName());
            }
            if (!(magic[0] == 'P' && magic[1] == 'K')) {
                throw new IOException("Not a zip archive or payload.bin: " + archive.getName());
            }

            long[] cd = findCentralDirectory(raf, len);
            long cdOffset = cd[0];
            long cdSize = cd[1];
            long entryCount = cd[2];

            Result best = null;
            long pos = cdOffset;
            long cdEnd = cdOffset + cdSize;
            byte[] header = new byte[46];
            for (long i = 0; i < entryCount && pos + 46 <= cdEnd; i++) {
                raf.seek(pos);
                raf.readFully(header);
                if (u32(header, 0) != 0x02014b50L) {
                    throw new IOException("Corrupt zip central directory (offset " + pos + ")");
                }
                int method = u16(header, 10);
                long compressedSize = u32(header, 20);
                long uncompressedSize = u32(header, 24);
                int nameLen = u16(header, 28);
                int extraLen = u16(header, 30);
                int commentLen = u16(header, 32);
                long localOffset = u32(header, 42);

                byte[] nameBytes = new byte[nameLen];
                raf.readFully(nameBytes);
                String name = new String(nameBytes, StandardCharsets.UTF_8);
                byte[] extra = new byte[extraLen];
                raf.readFully(extra);

                // ZIP64 extra field (0x0001): values appear in the order
                // uncompressed, compressed, local offset, disk — only for
                // fields that hold the 0xFFFFFFFF placeholder.
                int e = 0;
                while (e + 4 <= extra.length) {
                    int tag = u16(extra, e);
                    int size = u16(extra, e + 2);
                    if (tag == 0x0001) {
                        int p = e + 4;
                        if (uncompressedSize == 0xFFFFFFFFL) {
                            uncompressedSize = u64(extra, p);
                            p += 8;
                        }
                        if (compressedSize == 0xFFFFFFFFL) {
                            compressedSize = u64(extra, p);
                            p += 8;
                        }
                        if (localOffset == 0xFFFFFFFFL) {
                            localOffset = u64(extra, p);
                        }
                    }
                    e += 4 + size;
                }

                if (name.equals("payload.bin") || name.endsWith("/payload.bin")) {
                    long dataOffset = localDataOffset(raf, localOffset);
                    Result candidate = new Result(
                            dataOffset, method, compressedSize, uncompressedSize, name);
                    // Prefer a root-level payload.bin, then the shortest path.
                    if (best == null
                            || (name.equals("payload.bin") && !best.entryName.equals("payload.bin"))
                            || (name.length() < best.entryName.length()
                                && !best.entryName.equals("payload.bin"))) {
                        best = candidate;
                    }
                }
                pos += 46L + nameLen + extraLen + commentLen;
            }
            if (best == null) {
                throw new IOException("payload.bin not found in archive: " + archive.getName());
            }
            return best;
        }
    }

    /** Returns {centralDirectoryOffset, centralDirectorySize, entryCount}. */
    private static long[] findCentralDirectory(RandomAccessFile raf, long len) throws IOException {
        int tailLen = (int) Math.min(len, 22 + 65536);
        byte[] tail = new byte[tailLen];
        raf.seek(len - tailLen);
        raf.readFully(tail);
        int eocd = -1;
        for (int i = tailLen - 22; i >= 0; i--) {
            if (u32(tail, i) == 0x06054b50L) {
                int commentLen = u16(tail, i + 20);
                if (i + 22 + commentLen == tailLen) {
                    eocd = i;
                    break;
                }
            }
        }
        if (eocd < 0) {
            throw new IOException("Zip end of central directory (EOCD) not found; file may be incomplete");
        }
        long entryCount = u16(tail, eocd + 10);
        long cdSize = u32(tail, eocd + 12);
        long cdOffset = u32(tail, eocd + 16);

        if (entryCount == 0xFFFF || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
            // ZIP64: locator sits right before the EOCD.
            int locator = eocd - 20;
            if (locator < 0 || u32(tail, locator) != 0x07064b50L) {
                throw new IOException("ZIP64 locator missing; file may be incomplete");
            }
            long zip64EocdOffset = u64(tail, locator + 8);
            byte[] record = new byte[56];
            raf.seek(zip64EocdOffset);
            raf.readFully(record);
            if (u32(record, 0) != 0x06064b50L) {
                throw new IOException("Corrupt ZIP64 end of central directory");
            }
            entryCount = u64(record, 32);
            cdSize = u64(record, 40);
            cdOffset = u64(record, 48);
        }
        return new long[]{cdOffset, cdSize, entryCount};
    }

    private static long localDataOffset(RandomAccessFile raf, long localOffset)
            throws IOException {
        byte[] header = new byte[30];
        raf.seek(localOffset);
        raf.readFully(header);
        if (u32(header, 0) != 0x04034b50L) {
            throw new IOException("Corrupt zip local header (offset " + localOffset + ")");
        }
        int nameLen = u16(header, 26);
        int extraLen = u16(header, 28);
        return localOffset + 30L + nameLen + extraLen;
    }

    /**
     * Fallback for DEFLATED payload.bin entries: stream it out to a temp
     * file so ota_extractor can read it with offset 0.
     */
    public static void extractEntry(File archive, String entryName, File dest, Progress progress)
            throws IOException {
        try (ZipFile zip = new ZipFile(archive)) {
            ZipEntry entry = null;
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                if (e.getName().equals(entryName)) {
                    entry = e;
                    break;
                }
            }
            if (entry == null) {
                throw new IOException("Entry not found in archive: " + entryName);
            }
            try (InputStream in = zip.getInputStream(entry);
                 OutputStream out = new FileOutputStream(dest)) {
                byte[] buf = new byte[1024 * 1024];
                long written = 0;
                long nextReport = 256L * 1024 * 1024;
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    written += n;
                    if (progress != null && written >= nextReport) {
                        progress.onProgress(written);
                        nextReport += 256L * 1024 * 1024;
                    }
                }
            }
        }
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static long u32(byte[] b, int off) {
        return (b[off] & 0xFFL)
                | ((b[off + 1] & 0xFFL) << 8)
                | ((b[off + 2] & 0xFFL) << 16)
                | ((b[off + 3] & 0xFFL) << 24);
    }

    private static long u64(byte[] b, int off) {
        return u32(b, off) | (u32(b, off + 4) << 32);
    }
}
