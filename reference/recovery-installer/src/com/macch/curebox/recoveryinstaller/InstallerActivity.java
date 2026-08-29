package com.macch.curebox.recoveryinstaller;

import android.app.Activity;
import android.os.Bundle;
import android.os.RecoverySystem;
import android.system.Os;
import android.util.Log;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;

public final class InstallerActivity extends Activity {
    private static final String TAG = "CureBoxRecoveryInstaller";
    private static final String EXPECTED_PATH =
            "/data/local/tmp/dinax-cure-mark-migration-v2.zip";
    private static final String RECOVERY_PATH =
            "/cache/dinax-cure-mark-migration-v2.zip";
    private static final String MARK_RECEIPT_PATH =
            "/vendor/etc/curebox/receipt.json";
    private static final long EXPECTED_BYTES = 68101840L;
    private static final String EXPECTED_SHA256 =
            "5ec36874b18c9ccba361ea13a2ab8dacde56e5c808a018a8437ecdfe67f0b70d";
    private static final long EXPECTED_RECEIPT_BYTES = 974L;
    private static final String EXPECTED_RECEIPT_SHA256 =
            "813b6df3d0458bffd74d3985e2ceae0db872328dc1b1f9041e0f807440e5797c";

    private TextView status;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        status = new TextView(this);
        status.setPadding(32, 32, 32, 32);
        status.setText("CureBox is validating the signed migration package…");
        setContentView(status);

        new Thread(this::verifyAndInstall, "curebox-recovery-installer").start();
    }

    private void verifyAndInstall() {
        try {
            File receipt = new File(MARK_RECEIPT_PATH);
            if (receipt.isFile()
                    && receipt.length() == EXPECTED_RECEIPT_BYTES
                    && EXPECTED_RECEIPT_SHA256.equals(sha256(receipt))) {
                cleanupRecoveryPackages();
                publish("Cure marker verified. Recovery staging has been removed.");
                return;
            }

            File packageFile = new File(EXPECTED_PATH);
            if (!EXPECTED_PATH.equals(packageFile.getCanonicalPath())) {
                throw new SecurityException("non-canonical package path");
            }
            if (!packageFile.isFile() || packageFile.length() != EXPECTED_BYTES) {
                throw new SecurityException("package is missing or has the wrong size");
            }
            String actualHash = sha256(packageFile);
            if (!EXPECTED_SHA256.equals(actualHash)) {
                throw new SecurityException("package SHA-256 mismatch: " + actualHash);
            }

            publish("Package hash verified. Verifying Android whole-file signature…");
            RecoverySystem.verifyPackage(packageFile, progress -> {
                if (progress % 10 == 0) {
                    publish("Android signature verification: " + progress + "%");
                }
            }, null);

            publish("Signature verified. Staging the exact package in recovery cache…");
            File recoveryPackage = stageRecoveryPackage(packageFile);
            String stagedHash = sha256(recoveryPackage);
            if (!EXPECTED_SHA256.equals(stagedHash) || recoveryPackage.length() != EXPECTED_BYTES) {
                throw new SecurityException("staged recovery package verification failed");
            }

            publish("Recovery package verified. Arming stock recovery…");
            Log.i(TAG, "PACKAGE_VERIFIED sha256=" + EXPECTED_SHA256);
            RecoverySystem.installPackage(this, recoveryPackage);
            throw new IllegalStateException("installPackage returned without rebooting");
        } catch (Throwable failure) {
            Log.e(TAG, "INSTALL_REFUSED", failure);
            publish("CureBox refused the migration: " + failure.getMessage());
        }
    }

    private void publish(String message) {
        Log.i(TAG, message);
        runOnUiThread(() -> status.setText(message));
    }

    private static File stageRecoveryPackage(File source) throws Exception {
        File target = new File(RECOVERY_PATH);
        File temporary = new File(RECOVERY_PATH + ".new");
        if (target.isFile()
                && target.length() == EXPECTED_BYTES
                && EXPECTED_SHA256.equals(sha256(target))) {
            Os.chmod(target.getAbsolutePath(), 0400);
            return target;
        }
        if (temporary.exists() && !temporary.delete()) {
            throw new SecurityException("cannot remove stale temporary recovery package");
        }
        if (target.exists() && !target.delete()) {
            throw new SecurityException("cannot replace stale recovery package");
        }
        byte[] buffer = new byte[1024 * 1024];
        try (InputStream input = new FileInputStream(source);
             FileOutputStream output = new FileOutputStream(temporary, false)) {
            int read;
            while ((read = input.read(buffer)) != -1) {
                output.write(buffer, 0, read);
            }
            output.getFD().sync();
        }
        Os.chmod(temporary.getAbsolutePath(), 0400);
        if (!temporary.renameTo(target)) {
            throw new SecurityException("cannot publish recovery package atomically");
        }
        Os.chmod(target.getAbsolutePath(), 0400);
        return target;
    }

    private static void cleanupRecoveryPackages() {
        File target = new File(RECOVERY_PATH);
        File temporary = new File(RECOVERY_PATH + ".new");
        if (temporary.exists() && !temporary.delete()) {
            throw new SecurityException("cannot remove temporary recovery package");
        }
        if (target.exists() && !target.delete()) {
            throw new SecurityException("cannot remove recovery package");
        }
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[1024 * 1024];
        try (InputStream input = new FileInputStream(file)) {
            int read;
            while ((read = input.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
        byte[] bytes = digest.digest();
        StringBuilder encoded = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            encoded.append(String.format("%02x", value & 0xff));
        }
        return encoded.toString();
    }
}
