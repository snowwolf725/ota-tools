package app.ota.extractor;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.DocumentsContract;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;

/**
 * Two tabs:
 *  - 全量包解包: pick one OTA archive, extract its payload.bin images to
 *    /sdcard/ota_extractor/<archive name>/
 *  - 增量包解包: pick a base (底包) archive and an incremental (增量包)
 *    archive; extract the base first, then apply the incremental
 *    payload on top of the base images.
 */
public class MainActivity extends Activity {

    private static final int REQ_FULL_ARCHIVE = 1;
    private static final int REQ_BASE_ARCHIVE = 2;
    private static final int REQ_INCREMENTAL_ARCHIVE = 3;
    private static final int REQ_BASE_FOLDER = 4;
    private static final String OUTPUT_ROOT = "/sdcard/ota_extractor";

    private LinearLayout tabFullItem;
    private LinearLayout tabIncrementalItem;
    private ImageView tabFullIcon;
    private ImageView tabIncrementalIcon;
    private TextView tabFullLabel;
    private TextView tabIncrementalLabel;
    private LinearLayout fullPanel;
    private LinearLayout incrementalPanel;
    private TextView logView;
    private ScrollView logScroll;
    private Button cancelButton;
    private Button permissionButton;

    private Button fullStartButton;
    private Button incrementalStartButton;

    private TextView fullNameText;
    private TextView fullPathText;
    private EditText fullOutputEdit;
    private String fullArchivePath;

    private TextView baseSideCard;
    private TextView incrementalSideCard;
    private LinearLayout basePage;
    private LinearLayout incrementalPage;
    private TextView baseNameText;
    private TextView basePathText;
    private TextView incrementalNameText;
    private TextView incrementalPathText;
    private EditText baseOutputEdit;
    private EditText incrementalOutputEdit;
    private String baseArchivePath;
    private String baseFolderPath;
    private String incrementalArchivePath;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16), dp(16), dp(16), dp(8));
        root.addView(content, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        // Section 1: other / permission request.
        permissionButton = new Button(this);
        permissionButton.setText(R.string.permission_needed);
        permissionButton.setOnClickListener(v -> requestAllFilesAccess());
        content.addView(permissionButton);

        // Section 2: file selection (left side cards + right detail page).
        fullPanel = buildFullPanel();
        incrementalPanel = buildIncrementalPanel();
        content.addView(fullPanel);
        content.addView(incrementalPanel);

        // Section 3: extract button (+ cancel while running).
        fullStartButton = new Button(this);
        fullStartButton.setText(R.string.start_extract);
        fullStartButton.setOnClickListener(v -> startFullExtraction());
        content.addView(fullStartButton);

        incrementalStartButton = new Button(this);
        incrementalStartButton.setText(R.string.start_extract_incremental);
        incrementalStartButton.setOnClickListener(v -> startIncrementalExtraction());
        content.addView(incrementalStartButton);

        cancelButton = new Button(this);
        cancelButton.setText(R.string.cancel_extract);
        cancelButton.setVisibility(View.GONE);
        cancelButton.setOnClickListener(v -> {
            Intent stop = new Intent(this, ExtractionService.class);
            stop.setAction(ExtractionService.ACTION_STOP);
            startService(stop);
        });
        content.addView(cancelButton);

        // Section 4: execution log.
        TextView logTitle = new TextView(this);
        logTitle.setText(R.string.log_title);
        logTitle.setTypeface(Typeface.DEFAULT_BOLD);
        logTitle.setPadding(0, dp(12), 0, dp(4));
        content.addView(logTitle);

        logView = new TextView(this);
        logView.setTextSize(12);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        logScroll = new ScrollView(this);
        logScroll.addView(logView);
        content.addView(logScroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        // Section 5: bottom navigation bar (added to root below).
        // Bottom navigation bar: floating rounded bar with icon+label
        // tabs, selected tab on a pill background.
        LinearLayout bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.HORIZONTAL);
        bottomBar.setPadding(dp(6), dp(6), dp(6), dp(6));
        bottomBar.setBackground(rounded(0xFF1B2742, 24));
        LinearLayout.LayoutParams barParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        barParams.setMargins(dp(16), dp(4), dp(16), dp(16));
        root.addView(bottomBar, barParams);

        tabFullItem = buildTabItem(R.drawable.ic_tab_full, getString(R.string.tab_full));
        tabIncrementalItem = buildTabItem(R.drawable.ic_tab_incremental, getString(R.string.tab_incremental));
        tabFullIcon = (ImageView) tabFullItem.getChildAt(0);
        tabFullLabel = (TextView) tabFullItem.getChildAt(1);
        tabIncrementalIcon = (ImageView) tabIncrementalItem.getChildAt(0);
        tabIncrementalLabel = (TextView) tabIncrementalItem.getChildAt(1);
        LinearLayout.LayoutParams tabParams = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        bottomBar.addView(tabFullItem, tabParams);
        bottomBar.addView(tabIncrementalItem, tabParams);
        tabFullItem.setOnClickListener(v -> selectTab(true));
        tabIncrementalItem.setOnClickListener(v -> selectTab(false));

        setContentView(root);
        selectTab(true);
    }

    /**
     * Section 2 layout, modelled on the reference screenshot: a narrow
     * left column of large side cards （底包 / 增量包） and a dark rounded
     * detail page on the right showing the selected side's archive and
     * output directory.
     */
    private LinearLayout buildFullPanel() {
        LinearLayout panel = selectionRow(248);
        TextView side = sideCard(getString(R.string.side_full), true);
        panel.addView(side, sideCardParams());
        panel.addView(spacer());

        LinearLayout page = detailPage();
        panel.addView(page, detailPageParams());
        Button pick = pickButton(getString(R.string.pick_full_archive), REQ_FULL_ARCHIVE);
        page.addView(pick);
        fullNameText = nameText(getString(R.string.no_file_selected));
        page.addView(fullNameText);
        fullPathText = pathText("");
        page.addView(fullPathText);
        page.addView(divider());
        page.addView(darkLabel(getString(R.string.output_dir_label)));
        fullOutputEdit = darkEdit();
        page.addView(fullOutputEdit);
        return panel;
    }

    private LinearLayout buildIncrementalPanel() {
        LinearLayout panel = selectionRow(312);

        LinearLayout sideColumn = new LinearLayout(this);
        sideColumn.setOrientation(LinearLayout.VERTICAL);
        baseSideCard = sideCard(getString(R.string.side_base), true);
        incrementalSideCard = sideCard(getString(R.string.side_incremental), false);
        baseSideCard.setOnClickListener(v -> selectIncrementalSide(true));
        incrementalSideCard.setOnClickListener(v -> selectIncrementalSide(false));
        LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        cardParams.setMargins(0, 0, 0, dp(8));
        sideColumn.addView(baseSideCard, cardParams);
        LinearLayout.LayoutParams cardParams2 = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        sideColumn.addView(incrementalSideCard, cardParams2);
        panel.addView(sideColumn, sideCardParams());
        panel.addView(spacer());

        LinearLayout pageHolder = new LinearLayout(this);
        pageHolder.setOrientation(LinearLayout.VERTICAL);
        panel.addView(pageHolder, detailPageParams());

        basePage = detailPage();
        basePage.addView(pickButton(getString(R.string.pick_base_archive), REQ_BASE_ARCHIVE));
        Button pickBaseFolder = pickButton(getString(R.string.pick_base_folder), -1);
        pickBaseFolder.setOnClickListener(v -> pickBaseFolder());
        LinearLayout.LayoutParams folderParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        folderParams.setMargins(0, dp(8), 0, 0);
        basePage.addView(pickBaseFolder, folderParams);
        baseNameText = nameText(getString(R.string.no_base_selected));
        basePage.addView(baseNameText);
        basePathText = pathText("");
        basePage.addView(basePathText);
        basePage.addView(divider());
        basePage.addView(darkLabel(getString(R.string.base_output_label)));
        baseOutputEdit = darkEdit();
        basePage.addView(baseOutputEdit);
        pageHolder.addView(basePage, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT));

        incrementalPage = detailPage();
        incrementalPage.addView(pickButton(getString(R.string.pick_incremental_archive), REQ_INCREMENTAL_ARCHIVE));
        incrementalNameText = nameText(getString(R.string.no_incremental_selected));
        incrementalPage.addView(incrementalNameText);
        incrementalPathText = pathText("");
        incrementalPage.addView(incrementalPathText);
        incrementalPage.addView(divider());
        incrementalPage.addView(darkLabel(getString(R.string.incremental_output_label)));
        incrementalOutputEdit = darkEdit();
        incrementalPage.addView(incrementalOutputEdit);
        incrementalPage.setVisibility(View.GONE);
        pageHolder.addView(incrementalPage, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT));
        return panel;
    }

    private void selectIncrementalSide(boolean base) {
        basePage.setVisibility(base ? View.VISIBLE : View.GONE);
        incrementalPage.setVisibility(base ? View.GONE : View.VISIBLE);
        styleSideCard(baseSideCard, base);
        styleSideCard(incrementalSideCard, !base);
    }

    private LinearLayout selectionRow(int heightDp) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(4));
        // Fixed height: children stretch to it, the width split is
        // side cards 20/100, blank gap 5/100, detail content 75/100.
        row.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(heightDp)));
        return row;
    }

    // Width split of the selection row: side cards 20/100, blank gap
    // 5/100, detail content 75/100.
    private LinearLayout.LayoutParams sideCardParams() {
        return new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 20f);
    }

    private View spacer() {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 5f));
        return view;
    }

    private LinearLayout.LayoutParams detailPageParams() {
        return new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 75f);
    }

    private TextView sideCard(String text, boolean selected) {
        TextView card = new TextView(this);
        card.setText(text);
        card.setTextSize(19);
        card.setSingleLine(true);
        card.setTypeface(Typeface.DEFAULT_BOLD);
        card.setGravity(Gravity.CENTER);
        card.setClickable(true);
        card.setFocusable(true);
        styleSideCard(card, selected);
        return card;
    }

    private void styleSideCard(TextView card, boolean selected) {
        card.setBackground(rounded(0xFF23262B, 20));
        // Selected side is green like the reference, others white.
        card.setTextColor(selected ? 0xFF8FE000 : Color.WHITE);
    }

    private LinearLayout detailPage() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackground(rounded(0xFF23262B, 20));
        page.setPadding(dp(16), dp(14), dp(16), dp(14));
        return page;
    }

    private Button pickButton(String text, int requestCode) {
        Button pick = new Button(this);
        pick.setText(text);
        pick.setTextSize(15);
        pick.setTypeface(Typeface.DEFAULT_BOLD);
        pick.setTextColor(Color.WHITE);
        pick.setBackground(rounded(0xFF2E3238, 12));
        pick.setOnClickListener(v -> pickArchive(requestCode));
        return pick;
    }

    private TextView nameText(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(15);
        view.setTextColor(Color.WHITE);
        view.setPadding(0, dp(12), 0, dp(2));
        return view;
    }

    private TextView pathText(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(12);
        view.setTextColor(0xFF9AA0A6);
        view.setPadding(0, 0, 0, dp(8));
        return view;
    }

    private View divider() {
        View view = new View(this);
        view.setBackgroundColor(0xFF3A3E45);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(1));
        params.setMargins(0, dp(4), 0, dp(10));
        view.setLayoutParams(params);
        return view;
    }

    private TextView darkLabel(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(12);
        view.setTextColor(0xFF9AA0A6);
        return view;
    }

    private EditText darkEdit() {
        EditText edit = new EditText(this);
        edit.setSingleLine(true);
        edit.setTextColor(Color.WHITE);
        edit.setHintTextColor(0xFF9AA0A6);
        edit.setBackgroundTintList(
                android.content.res.ColorStateList.valueOf(0xFF9AA0A6));
        return edit;
    }

    private LinearLayout buildTabItem(int iconRes, String text) {
        LinearLayout item = new LinearLayout(this);
        item.setOrientation(LinearLayout.HORIZONTAL);
        item.setGravity(Gravity.CENTER);
        item.setPadding(dp(8), dp(10), dp(8), dp(10));
        item.setClickable(true);
        item.setFocusable(true);

        ImageView icon = new ImageView(this);
        icon.setImageResource(iconRes);
        item.addView(icon, new LinearLayout.LayoutParams(dp(20), dp(20)));

        TextView label = new TextView(this);
        label.setText(text);
        label.setTextSize(14);
        label.setGravity(Gravity.CENTER);
        label.setPadding(dp(6), 0, 0, 0);
        item.addView(label);
        return item;
    }

    private GradientDrawable rounded(int color, int radiusDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radiusDp));
        return drawable;
    }

    private void styleTab(LinearLayout item, ImageView icon, TextView label, boolean selected) {
        item.setBackground(selected ? rounded(0xFF33507F, 20) : null);
        int color = selected ? Color.WHITE : 0xFF9AA7BF;
        icon.setColorFilter(color);
        label.setTextColor(color);
        label.setTypeface(selected ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
    }

    private void selectTab(boolean full) {
        fullPanel.setVisibility(full ? View.VISIBLE : View.GONE);
        incrementalPanel.setVisibility(full ? View.GONE : View.VISIBLE);
        fullStartButton.setVisibility(full ? View.VISIBLE : View.GONE);
        incrementalStartButton.setVisibility(full ? View.GONE : View.VISIBLE);
        styleTab(tabFullItem, tabFullIcon, tabFullLabel, full);
        styleTab(tabIncrementalItem, tabIncrementalIcon, tabIncrementalLabel, !full);
    }

    private void pickArchive(int requestCode) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, requestCode);
    }

    private void pickBaseFolder() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        startActivityForResult(intent, REQ_BASE_FOLDER);
    }

    /** Resolve a picked document tree to a real directory path. */
    private String resolveTreePath(Uri uri) {
        try {
            String docId = DocumentsContract.getTreeDocumentId(uri);
            String authority = uri.getAuthority();
            if ("com.android.externalstorage.documents".equals(authority)) {
                String[] parts = docId.split(":", 2);
                if (parts.length == 2) {
                    if ("primary".equalsIgnoreCase(parts[0])) {
                        return "/storage/emulated/0/" + parts[1];
                    }
                    return "/storage/" + parts[0] + "/" + parts[1];
                }
                if ("primary".equalsIgnoreCase(docId)) {
                    return "/storage/emulated/0";
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        if (requestCode == REQ_BASE_FOLDER) {
            String folder = resolveTreePath(uri);
            File dir = folder != null ? new File(folder) : null;
            if (dir == null || !dir.isDirectory()) {
                appendLog(getString(R.string.folder_path_failed_log));
                Toast.makeText(this, R.string.folder_path_failed, Toast.LENGTH_LONG).show();
                return;
            }
            int imgCount = 0;
            File[] files = dir.listFiles();
            if (files != null) {
                for (File f : files) {
                    if (f.isFile() && f.getName().endsWith(".img")) {
                        imgCount++;
                    }
                }
            }
            if (imgCount == 0) {
                appendLog(getString(R.string.folder_no_img_log, folder));
                Toast.makeText(this, R.string.folder_no_img, Toast.LENGTH_LONG).show();
                return;
            }
            // Folder and archive are mutually exclusive for the base.
            baseFolderPath = folder;
            baseArchivePath = null;
            baseNameText.setText(getString(R.string.folder_name_count, dir.getName(), imgCount));
            basePathText.setText(folder);
            baseOutputEdit.setText(folder);
            baseOutputEdit.setEnabled(false);
            appendLog(getString(R.string.folder_mode_log, folder, imgCount));
            return;
        }
        String displayName = queryDisplayName(uri);
        String path = resolvePath(uri);
        if (path == null) {
            appendLog(getString(R.string.file_path_failed_log, displayName));
            Toast.makeText(this, R.string.file_path_failed, Toast.LENGTH_LONG).show();
            return;
        }
        String defaultOutput = OUTPUT_ROOT + "/" + PayloadZip.archiveBaseName(displayName);
        switch (requestCode) {
            case REQ_FULL_ARCHIVE:
                fullArchivePath = path;
                fullNameText.setText(displayName);
                fullPathText.setText(path);
                fullOutputEdit.setText(defaultOutput);
                break;
            case REQ_BASE_ARCHIVE:
                baseArchivePath = path;
                baseFolderPath = null;
                baseOutputEdit.setEnabled(true);
                baseNameText.setText(displayName);
                basePathText.setText(path);
                baseOutputEdit.setText(defaultOutput);
                break;
            case REQ_INCREMENTAL_ARCHIVE:
                incrementalArchivePath = path;
                incrementalNameText.setText(displayName);
                incrementalPathText.setText(path);
                incrementalOutputEdit.setText(defaultOutput);
                break;
            default:
                break;
        }
    }

    private void startFullExtraction() {
        if (!checkReady()) {
            return;
        }
        if (fullArchivePath == null) {
            Toast.makeText(this, R.string.pick_full_first, Toast.LENGTH_SHORT).show();
            return;
        }
        String output = fullOutputEdit.getText().toString().trim();
        if (output.isEmpty()) {
            Toast.makeText(this, R.string.output_empty, Toast.LENGTH_SHORT).show();
            return;
        }
        startExtraction(
                new String[]{getString(R.string.step_full)},
                new String[]{fullArchivePath},
                new String[]{""},
                new String[]{output});
    }

    private void startIncrementalExtraction() {
        if (!checkReady()) {
            return;
        }
        if ((baseArchivePath == null && baseFolderPath == null)
                || incrementalArchivePath == null) {
            Toast.makeText(this, R.string.pick_base_incremental_first,
                    Toast.LENGTH_SHORT).show();
            return;
        }
        if (baseFolderPath != null) {
            String incrementalOutput = incrementalOutputEdit.getText().toString().trim();
            if (incrementalOutput.isEmpty()) {
                Toast.makeText(this, R.string.incremental_output_empty, Toast.LENGTH_SHORT).show();
                return;
            }
            startExtraction(
                    new String[]{getString(R.string.step_incremental)},
                    new String[]{incrementalArchivePath},
                    new String[]{baseFolderPath},
                    new String[]{incrementalOutput});
            return;
        }
        String baseOutput = baseOutputEdit.getText().toString().trim();
        String incrementalOutput = incrementalOutputEdit.getText().toString().trim();
        if (baseOutput.isEmpty() || incrementalOutput.isEmpty()) {
            Toast.makeText(this, R.string.output_empty, Toast.LENGTH_SHORT).show();
            return;
        }
        if (baseOutput.equals(incrementalOutput)) {
            // Same archive base name: keep base images apart from the result.
            baseOutput = baseOutput + "_base";
            baseOutputEdit.setText(baseOutput);
            appendLog(getString(R.string.same_output_log, baseOutput));
        }
        startExtraction(
                new String[]{getString(R.string.step_base), getString(R.string.step_incremental)},
                new String[]{baseArchivePath, incrementalArchivePath},
                new String[]{"", baseOutput},
                new String[]{baseOutput, incrementalOutput});
    }

    private boolean checkReady() {
        if (ExtractionService.isRunning()) {
            Toast.makeText(this, R.string.already_running, Toast.LENGTH_SHORT).show();
            return false;
        }
        if (!hasAllFilesAccess()) {
            Toast.makeText(this, R.string.grant_permission_first, Toast.LENGTH_LONG).show();
            requestAllFilesAccess();
            return false;
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 10);
        }
        return true;
    }

    private void startExtraction(String[] labels, String[] archives,
                                 String[] inputDirs, String[] outputDirs) {
        Intent intent = new Intent(this, ExtractionService.class);
        intent.setAction(ExtractionService.ACTION_START);
        intent.putExtra(ExtractionService.EXTRA_LABELS, labels);
        intent.putExtra(ExtractionService.EXTRA_ARCHIVES, archives);
        intent.putExtra(ExtractionService.EXTRA_INPUT_DIRS, inputDirs);
        intent.putExtra(ExtractionService.EXTRA_OUTPUT_DIRS, outputDirs);
        logView.setText("");
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
        cancelButton.setVisibility(View.VISIBLE);
    }

    private boolean hasAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return Environment.isExternalStorageManager();
        }
        return checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void requestAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent intent = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION);
            intent.setData(Uri.parse("package:" + getPackageName()));
            try {
                startActivity(intent);
            } catch (Exception e) {
                startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
            }
        } else {
            requestPermissions(new String[]{
                    Manifest.permission.READ_EXTERNAL_STORAGE,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE}, 11);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        permissionButton.setVisibility(hasAllFilesAccess() ? View.GONE : View.VISIBLE);
        logView.setText(ExtractionService.getLog());
        scrollLogToBottom();
        cancelButton.setVisibility(ExtractionService.isRunning() ? View.VISIBLE : View.GONE);
        ExtractionService.setListener(new ExtractionService.Listener() {
            @Override
            public void onLog(String line) {
                runOnUiThread(() -> appendLog(line));
            }

            @Override
            public void onFinished(boolean success, String message) {
                runOnUiThread(() -> {
                    cancelButton.setVisibility(View.GONE);
                    Toast.makeText(MainActivity.this, message, Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    @Override
    protected void onPause() {
        ExtractionService.setListener(null);
        super.onPause();
    }

    private void appendLog(String line) {
        logView.append(line + "\n");
        scrollLogToBottom();
    }

    private void scrollLogToBottom() {
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(
                uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                String name = cursor.getString(0);
                if (name != null && !name.isEmpty()) {
                    return name;
                }
            }
        } catch (Exception ignored) {
        }
        String segment = uri.getLastPathSegment();
        return segment != null ? segment : "ota.zip";
    }

    /**
     * Resolve a picked document to a real filesystem path. The native
     * ota_extractor needs a path (it pread()s payload.bin at an offset
     * inside the zip), so a content stream is not enough.
     */
    private String resolvePath(Uri uri) {
        if ("file".equals(uri.getScheme())) {
            return uri.getPath();
        }
        try {
            if (DocumentsContract.isDocumentUri(this, uri)) {
                String docId = DocumentsContract.getDocumentId(uri);
                String authority = uri.getAuthority();
                if ("com.android.externalstorage.documents".equals(authority)) {
                    String[] parts = docId.split(":", 2);
                    if (parts.length == 2) {
                        if ("primary".equalsIgnoreCase(parts[0])) {
                            return "/storage/emulated/0/" + parts[1];
                        }
                        return "/storage/" + parts[0] + "/" + parts[1];
                    }
                } else if ("com.android.providers.downloads.documents".equals(authority)) {
                    if (docId.startsWith("raw:")) {
                        return docId.substring(4);
                    }
                    String path = queryDataColumn(
                            Uri.parse("content://downloads/public_downloads/" + docId));
                    if (path != null) {
                        return path;
                    }
                } else if ("com.android.providers.media.documents".equals(authority)) {
                    String[] parts = docId.split(":", 2);
                    if (parts.length == 2) {
                        Uri contentUri;
                        switch (parts[0]) {
                            case "image":
                                contentUri = MediaStore.Images.Media.EXTERNAL_CONTENT_URI;
                                break;
                            case "video":
                                contentUri = MediaStore.Video.Media.EXTERNAL_CONTENT_URI;
                                break;
                            case "audio":
                                contentUri = MediaStore.Audio.Media.EXTERNAL_CONTENT_URI;
                                break;
                            default:
                                contentUri = MediaStore.Files.getContentUri("external");
                                break;
                        }
                        return queryDataColumn(contentUri, "_id=?", new String[]{parts[1]});
                    }
                }
            }
        } catch (Exception ignored) {
        }
        String path = queryDataColumn(uri);
        if (path != null && new File(path).exists()) {
            return path;
        }
        return null;
    }

    private String queryDataColumn(Uri uri) {
        return queryDataColumn(uri, null, null);
    }

    private String queryDataColumn(Uri uri, String selection, String[] selectionArgs) {
        try (Cursor cursor = getContentResolver().query(
                uri, new String[]{MediaStore.MediaColumns.DATA},
                selection, selectionArgs, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                return cursor.getString(0);
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }
}
