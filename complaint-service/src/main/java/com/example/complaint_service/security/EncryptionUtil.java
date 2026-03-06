package com.example.complaint_service.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Small AES-GCM helper for encrypting complaint fields at rest.
 *
 * Storage format:
 * - for strings: Base64( iv || ciphertext+tag )
 * - for byte arrays: raw bytes ( iv || ciphertext+tag )
 *
 * Notes:
 * - GCM provides confidentiality + integrity via authentication tag.
 * - a fresh 12-byte IV generated per encryption call.
 * - key comes from COMPLAINT_DATA_SECRET as base64 (16/24/32 bytes after decode).
 */
@Component
public class EncryptionUtil {

    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    public EncryptionUtil(@Value("${COMPLAINT_DATA_SECRET}") String complaintSecret) {
        // Fail fast during boot so misconfiguration doesn't corrupt stored data.
        if (complaintSecret == null || complaintSecret.trim().isEmpty()) {
            throw new IllegalStateException("COMPLAINT_DATA_SECRET missing");
        }

        byte[] raw = Base64.getDecoder().decode(complaintSecret.trim());

        // AES key length constraints.
        if (!(raw.length == 16 || raw.length == 24 || raw.length == 32)) {
            throw new IllegalStateException("COMPLAINT_DATA_SECRET must decode to 16/24/32 bytes. Got " + raw.length);
        }

        this.key = new SecretKeySpec(raw, "AES");
    }

    // ---------- String helpers (keep API stable) ----------

    /** Encrypt a UTF-8 string and return a Base64 payload (iv + ciphertext). */
    public String encryptOrThrow(String plain) throws Exception {
        if (plain == null) return null;
        byte[] enc = encryptBytesOrThrow(plain.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(enc);
    }

    /** Reverse of {@link #encryptOrThrow(String)}. */
    public String decryptOrThrow(String encrypted) throws Exception {
        if (encrypted == null) return null;
        byte[] encBytes = Base64.getDecoder().decode(encrypted);
        byte[] pt = decryptBytesOrThrow(encBytes);
        return new String(pt, StandardCharsets.UTF_8);
    }

    // Backward-compatible wrappers for older call sites.
    public String encrypt(String plain) throws Exception { return encryptOrThrow(plain); }
    public String decrypt(String encrypted) throws Exception { return decryptOrThrow(encrypted); }

    // ---------- byte[] encrypt/decrypt (used for fileData) ----------

    /**
     * Encrypt raw bytes with AES/GCM/NoPadding.
     *
     * Output layout: iv(12) || ciphertext+tag
     */
    public byte[] encryptBytesOrThrow(byte[] plainBytes) throws Exception {
        if (plainBytes == null) return null;

        byte[] iv = new byte[12];
        random.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] ct = cipher.doFinal(plainBytes);

        // Persist iv + ciphertext together so decrypt can split them back out.
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);

        return out;
    }

    /**
     * Decrypt raw bytes produced by {@link #encryptBytesOrThrow(byte[])}.
     * Expects iv(12) at the front.
     */
    public byte[] decryptBytesOrThrow(byte[] encryptedBytes) throws Exception {
        if (encryptedBytes == null) return null;
        if (encryptedBytes.length < 13) {
            // Needs at least 12 bytes IV + 1 byte ciphertext.
            throw new IllegalArgumentException("Encrypted payload too short");
        }

        byte[] iv = new byte[12];
        byte[] ct = new byte[encryptedBytes.length - 12];
        System.arraycopy(encryptedBytes, 0, iv, 0, 12);
        System.arraycopy(encryptedBytes, 12, ct, 0, ct.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(ct);
    }
}
