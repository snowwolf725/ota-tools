package app.ota.extractor;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

/**
 * Runs one or more ota_extractor steps in a foreground service:
 * full package = 1 step, incremental = base step + incremental step
 * (with --input_dir pointing at the extracted base images).
 */
public class ExtractionService extends Service {

    public static final String ACTION_START = "app.ota.extractor.START";
    public static final String ACTION_STOP = "app.ota.extractor.STOP";
    public static final String EXTRA_LABELS = "labels";
    public static final String EXTRA_ARCHIVES = "archives";
    public static final String EXTRA_INPUT_DIRS = "inputDirs";
    public static final String EXTRA_OUTPUT_DIRS = "outputDirs";

    private static final String CHANNEL_ID = "extraction";
    private static final int NOTIFICATION_ID = 1;

    public interface Listener {
        void onLog(String line);

        void onFinished(boolean success, String message);
    }

    private static volatile boolean running = false;
    private static final StringBuilder logBuffer = new StringBuilder();
    private static volatile Listener listener;

    private volatile Process currentProcess;
    private volatile boolean cancelled = false;
    private PowerManager.WakeLock wakeLock;

    public static boolean isRunning() {
        return running;
    }

    public static String getLog() {
        synchronized (logBuffer) {
            return logBuffer.toString();
        }
    }

    public static void setListener(Listener l) {
        listener = l;
    }

    private void log(String line) {
        synchronized (logBuffer) {
            logBuffer.append(line).append('\n');
        }
        Listener l = listener;
        if (l != null) {
            l.onLog(line);
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            cancelled = true;
            Process p = currentProcess;
            if (p != null) {
                p.destroy();
            }
            log(getString(R.string.cancelled_by_user));
            return START_NOT_STICKY;
        }
        if (running) {
            log(getString(R.string.already_running_ignore));
            return START_NOT_STICKY;
        }
        String[] labels = intent.getStringArrayExtra(EXTRA_LABELS);
        String[] archives = intent.getStringArrayExtra(EXTRA_ARCHIVES);
        String[] inputDirs = intent.getStringArrayExtra(EXTRA_INPUT_DIRS);
        String[] outputDirs = intent.getStringArrayExtra(EXTRA_OUTPUT_DIRS);
        if (labels == null || archives == null || outputDirs == null) {
            stopSelf();
            return START_NOT_STICKY;
        }

        running = true;
        cancelled = false;
        synchronized (logBuffer) {
            logBuffer.setLength(0);
        }
        startForegroundWithNotification(getString(R.string.extracting));
        acquireWakeLock();

        new Thread(() -> {
            boolean success = false;
            String message;
            try {
                for (int i = 0; i < archives.length; i++) {
                    if (cancelled) {
                        throw new InterruptedException(getString(R.string.cancelled));
                    }
                    String inputDir = inputDirs != null && i < inputDirs.length
                            ? inputDirs[i] : "";
                    runStep(labels[i], archives[i], inputDir, outputDirs[i]);
                }
                success = true;
                message = getString(R.string.all_done, outputDirs[outputDirs.length - 1]);
            } catch (InterruptedException e) {
                message = getString(R.string.cancelled);
            } catch (Exception e) {
                message = getString(R.string.failed, e.getMessage());
            }
            log(message);
            running = false;
            releaseWakeLock();
            Listener l = listener;
            if (l != null) {
                l.onFinished(success, message);
            }
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }, "ota-extraction").start();
        return START_NOT_STICKY;
    }

    private void runStep(String label, String archivePath, String inputDir, String outputDirPath)
            throws Exception {
        File archive = new File(archivePath);
        File outputDir = new File(outputDirPath);
        log("=== " + label + " ===");
        log(getString(R.string.log_archive, archivePath));
        if (!archive.isFile()) {
            throw new Exception(getString(R.string.file_not_found, archivePath));
        }
        if (!outputDir.exists() && !outputDir.mkdirs()) {
            throw new Exception(getString(R.string.mkdir_failed, outputDirPath));
        }
        log(getString(R.string.log_output_dir, outputDirPath));
        if (inputDir != null && !inputDir.isEmpty()) {
            log(getString(R.string.log_base_dir, inputDir));
        }

        PayloadZip.Result payload = PayloadZip.findPayload(archive);
        File payloadFile = archive;
        long payloadOffset = payload.offset;
        File tempPayload = null;
        try {
            if (payload.method == PayloadZip.METHOD_RAW_PAYLOAD) {
                log(getString(R.string.log_raw_payload));
            } else if (payload.method == PayloadZip.METHOD_STORED) {
                log(getString(R.string.log_payload_stored, payload.entryName, payload.offset, payload.uncompressedSize));
            } else {
                // DEFLATED payload.bin: extract to a temp file first.
                log(getString(R.string.log_payload_deflated, payload.entryName, payload.method));
                tempPayload = new File(outputDir, ".payload.bin.tmp");
                PayloadZip.extractEntry(archive, payload.entryName, tempPayload,
                        written -> log(getString(R.string.log_extracted_mb, written / (1024 * 1024))));
                payloadFile = tempPayload;
                payloadOffset = 0;
                log(getString(R.string.log_payload_extracted, tempPayload.length()));
            }

            File binary = new File(getApplicationInfo().nativeLibraryDir, "libota_extractor.so");
            if (!binary.exists()) {
                throw new Exception(getString(R.string.binary_not_found, binary.getAbsolutePath()));
            }
            List<String> command = new ArrayList<>();
            command.add(binary.getAbsolutePath());
            command.add("--payload");
            command.add(payloadFile.getAbsolutePath());
            command.add("--payload_offset");
            command.add(Long.toString(payloadOffset));
            if (inputDir != null && !inputDir.isEmpty()) {
                command.add("--input_dir");
                command.add(inputDir);
            }
            command.add("--output_dir");
            command.add(outputDirPath);
            log(getString(R.string.log_run, String.join(" ", command)));

            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            Process process = builder.start();
            currentProcess = process;
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    log(line);
                }
            }
            int exit = process.waitFor();
            currentProcess = null;
            if (cancelled) {
                throw new InterruptedException(getString(R.string.cancelled));
            }
            if (exit != 0) {
                throw new Exception(getString(R.string.step_failed, label, exit));
            }
            log(getString(R.string.step_done, label));
            listOutput(outputDir);
        } finally {
            if (tempPayload != null && tempPayload.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tempPayload.delete();
            }
        }
    }

    private void listOutput(File outputDir) {
        File[] files = outputDir.listFiles((dir, name) -> name.endsWith(".img"));
        if (files == null || files.length == 0) {
            log(getString(R.string.no_img_output));
            return;
        }
        java.util.Arrays.sort(files, (a, b) -> a.getName().compareTo(b.getName()));
        log(getString(R.string.produced_images, files.length));
        for (File f : files) {
            log("  " + f.getName() + "  " + f.length() + " bytes");
        }
    }

    private void startForegroundWithNotification(String text) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW);
            manager.createNotificationChannel(channel);
        }
        Intent openApp = new Intent(this, MainActivity.class);
        PendingIntent pending = PendingIntent.getActivity(
                this, 0, openApp, PendingIntent.FLAG_IMMUTABLE);
        Notification notification = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentIntent(pending)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void acquireWakeLock() {
        PowerManager pm = getSystemService(PowerManager.class);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ota-extractor:extraction");
        wakeLock.acquire(6 * 60 * 60 * 1000L);
    }

    private void releaseWakeLock() {
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        wakeLock = null;
    }

    @Override
    public void onDestroy() {
        releaseWakeLock();
        super.onDestroy();
    }
}
