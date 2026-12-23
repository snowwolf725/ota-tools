package app.ota.extractor;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public class PayloadZipTest {

    private static final byte[] PAYLOAD = buildPayload();

    private static byte[] buildPayload() {
        byte[] data = new byte[8192];
        data[0] = 'C';
        data[1] = 'r';
        data[2] = 'A';
        data[3] = 'U';
        for (int i = 4; i < data.length; i++) {
            data[i] = (byte) (i * 31);
        }
        return data;
    }

    private File makeZip(boolean stored) throws Exception {
        File zip = File.createTempFile("ota-test", ".zip");
        zip.deleteOnExit();
        try (ZipOutputStream out = new ZipOutputStream(new FileOutputStream(zip))) {
            out.putNextEntry(new ZipEntry("META-INF/com/android/metadata"));
            out.write("post-build=test\n".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();

            ZipEntry payload = new ZipEntry("payload.bin");
            if (stored) {
                CRC32 crc = new CRC32();
                crc.update(PAYLOAD);
                payload.setMethod(ZipEntry.STORED);
                payload.setSize(PAYLOAD.length);
                payload.setCompressedSize(PAYLOAD.length);
                payload.setCrc(crc.getValue());
            } else {
                payload.setMethod(ZipEntry.DEFLATED);
            }
            out.putNextEntry(payload);
            out.write(PAYLOAD);
            out.closeEntry();

            out.putNextEntry(new ZipEntry("payload_properties.txt"));
            out.write("FILE_HASH=abc\n".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        return zip;
    }

    @Test
    public void storedPayloadOffsetPointsAtPayloadData() throws Exception {
        File zip = makeZip(true);
        PayloadZip.Result result = PayloadZip.findPayload(zip);
        assertEquals(PayloadZip.METHOD_STORED, result.method);
        assertEquals(PAYLOAD.length, result.uncompressedSize);
        byte[] atOffset = new byte[PAYLOAD.length];
        try (RandomAccessFile raf = new RandomAccessFile(zip, "r")) {
            raf.seek(result.offset);
            raf.readFully(atOffset);
        }
        assertArrayEquals(PAYLOAD, atOffset);
    }

    @Test
    public void deflatedPayloadIsDetectedAndExtractable() throws Exception {
        File zip = makeZip(false);
        PayloadZip.Result result = PayloadZip.findPayload(zip);
        assertEquals(PayloadZip.METHOD_DEFLATED, result.method);
        File dest = File.createTempFile("payload", ".bin");
        dest.deleteOnExit();
        PayloadZip.extractEntry(zip, result.entryName, dest, null);
        assertArrayEquals(PAYLOAD, Files.readAllBytes(dest.toPath()));
    }

    @Test
    public void rawPayloadBinItself() throws Exception {
        File payload = File.createTempFile("payload", ".bin");
        payload.deleteOnExit();
        Files.write(payload.toPath(), PAYLOAD);
        PayloadZip.Result result = PayloadZip.findPayload(payload);
        assertEquals(PayloadZip.METHOD_RAW_PAYLOAD, result.method);
        assertEquals(0, result.offset);
    }

    @Test
    public void zipWithoutPayloadFails() throws Exception {
        File zip = File.createTempFile("ota-test", ".zip");
        zip.deleteOnExit();
        try (ZipOutputStream out = new ZipOutputStream(new FileOutputStream(zip))) {
            out.putNextEntry(new ZipEntry("readme.txt"));
            out.write("hi".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        try {
            PayloadZip.findPayload(zip);
            fail("expected IOException");
        } catch (java.io.IOException expected) {
            assertTrue(expected.getMessage().contains("payload.bin"));
        }
    }

    @Test
    public void archiveBaseNameStripsExtension() {
        assertEquals("OTA_IN100", PayloadZip.archiveBaseName("OTA_IN100.zip"));
        assertEquals("ota", PayloadZip.archiveBaseName(".zip"));
        assertEquals("a_b", PayloadZip.archiveBaseName("a:b.zip"));
        assertEquals("payload", PayloadZip.archiveBaseName("payload.bin"));
    }
}
