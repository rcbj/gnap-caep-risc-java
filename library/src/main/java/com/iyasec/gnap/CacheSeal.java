// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.gnap;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The token cache's envelope and slot keys (docs/token-cache.md), on the JDK's
 * own AES/GCM/NoPadding and HmacSHA256; no cipher is written here.
 *
 * <p>An envelope is the JSON {@code {"v":1,"kid":...,"nonce":...,"ct":...}}
 * (nonce and ciphertext-with-tag base64url). The additional authenticated
 * data binds it to its place: each of {@code "iya-token-cache/v1"}, the
 * store's namespace, the slot and the kid, as a four-byte big-endian length
 * and the UTF-8 bytes. An envelope copied into another slot or store does
 * not open.
 */
public final class CacheSeal {
    /** The format label in the additional authenticated data. */
    public static final String LABEL = "iya-token-cache/v1";
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private CacheSeal() {}

    /**
     * The store slot for an identifier: base64url HMAC-SHA-256 under the
     * provider's index key, or plain SHA-256 when there is no provider. The
     * namespace is part of the input, so a session id and a subject never
     * share a slot.
     *
     * @param provider the key provider, or null
     * @param namespace what kind of identifier this is
     * @param id the identifier
     * @return the slot
     */
    public static String slot(CacheKeyProvider provider, String namespace, String id) {
        byte[] input = framed(namespace, id);
        try {
            if (provider == null) return Json.b64url(Json.sha256(input));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(provider.indexKey());
            return Json.b64url(mac.doFinal(input));
        } catch (GeneralSecurityException err) {
            throw new GnapError("cache", "the token cache could not compute a slot", err);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /**
     * Seals a plaintext under the provider's current key, with a fresh
     * random nonce. The caller wipes the plaintext afterwards.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope is written to
     * @param plaintext the entry
     * @return the envelope's JSON
     */
    public static String seal(CacheKeyProvider provider, String namespace, String slot, byte[] plaintext) {
        return seal(provider, namespace, slot, plaintext, null);
    }

    /**
     * Seals a plaintext, as {@link #seal(CacheKeyProvider, String, String, byte[])},
     * with a {@code marker} in the envelope: readable without the key
     * ({@link #marker}) and bound into the AAD, so it cannot be changed or
     * taken off without the envelope failing to open.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope is written to
     * @param plaintext the entry
     * @param marker the marker, or null for none
     * @return the envelope's JSON
     */
    public static String seal(CacheKeyProvider provider, String namespace, String slot, byte[] plaintext, String marker) {
        CacheKeyProvider.CacheKey key = provider.current();
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key.key(), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(namespace, slot, key.kid(), marker));
            byte[] ct = cipher.doFinal(plaintext);
            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("v", 1);
            envelope.put("kid", key.kid());
            envelope.put("nonce", Json.b64url(nonce));
            envelope.put("ct", Json.b64url(ct));
            if (marker != null) envelope.put("marker", marker);
            return Json.dumps(envelope);
        } catch (GeneralSecurityException err) {
            throw new GnapError("cache", "the token cache could not seal an entry", err);
        }
    }

    /** What {@link #read} found in a slot. */
    public enum Status {
        /** It opened; {@link Opened#plaintext} holds the entry. */
        OPENED,
        /**
         * An envelope for a key this provider does not hold (another
         * process's newer key in a rolling rotation, say): not available
         * here, and NOT to be deleted.
         */
        MISSING_KEY,
        /**
         * Not an envelope that opens under a key this provider holds: a
         * changed byte, another slot, a malformed or legacy plaintext entry.
         * The caller deletes it.
         */
        INVALID
    }

    /**
     * The outcome of {@link #read}. {@link #toString()} never prints the
     * plaintext, which the caller wipes.
     */
    public record Opened(Status status, byte[] plaintext) {
        @Override
        public String toString() {
            return "Opened[" + status + "]";
        }
    }

    private static final Opened MISSING = new Opened(Status.MISSING_KEY, null);
    private static final Opened INVALID = new Opened(Status.INVALID, null);

    /**
     * Opens an envelope, and says why when it does not. A provider that
     * throws from {@link CacheKeyProvider#byId} (a KMS that cannot be
     * reached) throws here too, so the caller deletes nothing.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope was read from
     * @param envelope the envelope's JSON
     * @return the outcome
     */
    public static Opened read(CacheKeyProvider provider, String namespace, String slot, String envelope) {
        if (provider == null || envelope == null || !envelope.startsWith("{")) return INVALID;
        String kid;
        String marker;
        byte[] iv;
        byte[] ct;
        try {
            Map<String, Object> parsed = Json.map(Json.parse(envelope));
            if (parsed == null || !(parsed.get("v") instanceof Number version) || version.doubleValue() != 1) return INVALID;
            if (!(parsed.get("kid") instanceof String k) || !(parsed.get("nonce") instanceof String nonce)
                    || !(parsed.get("ct") instanceof String text)) {
                return INVALID;
            }
            kid = k;
            Object found = parsed.get("marker");
            if (found != null && !(found instanceof String)) return INVALID;
            marker = (String) found;
            iv = Json.b64urlDecode(nonce);
            ct = Json.b64urlDecode(text);
        } catch (RuntimeException err) {
            // Malformed: the caller deletes it. Only the exception's class and
            // message are recorded, never the entry.
            Caught.warn(err);
            return INVALID;
        }
        if (iv.length != NONCE_BYTES) return INVALID;
        // Outside the try: a provider failure propagates, and nothing is deleted.
        SecretKey key = provider.byId(kid);
        if (key == null) return MISSING;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad(namespace, slot, kid, marker));
            return new Opened(Status.OPENED, cipher.doFinal(ct));
        } catch (GeneralSecurityException | RuntimeException err) {
            // The tag failed under a key this provider holds: deleted by the caller.
            Caught.warn(err);
            return INVALID;
        }
    }

    /**
     * {@link #read}'s plaintext, or null when it did not open for any reason.
     * A caller that deletes what does not open uses {@link #read} instead,
     * so that an entry under a key it lacks is kept.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope was read from
     * @param envelope the envelope's JSON
     * @return the plaintext, which the caller wipes, or null
     */
    public static byte[] open(CacheKeyProvider provider, String namespace, String slot, String envelope) {
        return read(provider, namespace, slot, envelope).plaintext();
    }

    static byte[] aad(String namespace, String slot, String kid) {
        return framed(LABEL, namespace, slot, kid);
    }

    /** With a marker, one more frame: an envelope without one keeps the four-part AAD. */
    static byte[] aad(String namespace, String slot, String kid, String marker) {
        return marker == null ? aad(namespace, slot, kid) : framed(LABEL, namespace, slot, kid, marker);
    }

    /**
     * An envelope's marker, read without any key; null when it has none or
     * is not an envelope. It is authenticated only when the envelope opens.
     *
     * @param envelope the envelope's JSON
     * @return the marker, or null
     */
    public static String marker(String envelope) {
        if (envelope == null || !envelope.startsWith("{")) return null;
        try {
            Map<String, Object> parsed = Json.map(Json.parse(envelope));
            return parsed != null && parsed.get("marker") instanceof String text ? text : null;
        } catch (RuntimeException err) {
            Caught.warn(err);
            return null;
        }
    }

    private static byte[] framed(String... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String part : parts) {
            byte[] bytes = (part == null ? "" : part).getBytes(StandardCharsets.UTF_8);
            out.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            out.writeBytes(bytes);
        }
        return out.toByteArray();
    }
}
