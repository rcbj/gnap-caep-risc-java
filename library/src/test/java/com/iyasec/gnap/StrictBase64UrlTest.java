// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.crypto.AlgorithmTable;
import com.iyasec.gnap.crypto.Provider;
import com.iyasec.gnap.ssf.Jws;
import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Base64url segments are decoded strictly: a token whose header, payload or signature, or a
 * key whose member, ends in a character with a non-zero unused bit is refused, for algorithms
 * of both providers, although a lenient decoder reads the same octets from it.
 */
class StrictBase64UrlTest {
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static final List<String> ALGS = List.of("RS256", "PS256", "ES256", "ES256K", "EdDSA", "ML-DSA-44", "ML-DSA-44-ES256");

    /** The same octets with the last character's lowest unused bit set, or null when no bit is unused. */
    static String sibling(String segment) {
        if (segment.length() % 4 == 0) return null;
        char last = segment.charAt(segment.length() - 1);
        String out = segment.substring(0, segment.length() - 1) + ALPHABET.charAt(ALPHABET.indexOf(last) ^ 1);
        // A lenient decoder reads the same octets: only an unused bit changed.
        int pad = (4 - out.length() % 4) % 4;
        assertArrayEquals(Base64.getUrlDecoder().decode(segment + "=".repeat(pad)),
                Base64.getUrlDecoder().decode(out + "=".repeat(pad)), segment);
        return out;
    }

    private static SignerKey key(String alg) throws Exception {
        if (!alg.startsWith("RS") && !alg.startsWith("PS")) return SignerKey.generate(alg);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return SignerKey.fromPrivateKey(generator.generateKeyPair().getPrivate());
    }

    /** A token whose header and payload both have unused bits in their last character. */
    private static String token(SignerKey key, String alg) {
        for (int i = 0; i < 12; i++) {
            String token = key.signCompact(Json.obj("kid", "k" + "x".repeat(i)), Json.obj("jti", "j" + "y".repeat(i)), alg);
            String[] parts = token.split("\\.");
            if (parts[0].length() % 4 != 0 && parts[1].length() % 4 != 0) return token;
        }
        throw new IllegalStateException("no token with unused bits in both segments");
    }

    @Test
    void nonCanonicalSegmentsAreRefusedForBothProviders() throws Exception {
        List<String> problems = new ArrayList<>();
        int refusals = 0;
        boolean standard = false;
        boolean iya = false;
        for (String alg : ALGS) {
            SignerKey key = key(alg);
            String token = token(key, alg);
            String[] parts = token.split("\\.");
            String kid = String.valueOf(Json.map(Json.parse(new String(Json.b64urlDecode(parts[0]), java.nio.charset.StandardCharsets.UTF_8))).get("kid"));
            Map<String, Object> jwk = new LinkedHashMap<>(key.publicJwk());
            jwk.put("kid", kid);
            Jws.verify(token, List.of(jwk));
            if (AlgorithmTable.provider(alg) == Provider.STANDARD) standard = true;
            else iya = true;
            for (int segment = 0; segment < 3; segment++) {
                String changed = sibling(parts[segment]);
                if (changed == null) continue;
                String[] copy = parts.clone();
                copy[segment] = changed;
                String forged = String.join(".", copy);
                try {
                    Jws.verify(forged, List.of(jwk));
                    problems.add(alg + ": segment " + segment + " with a non-canonical last character was accepted");
                } catch (GnapError err) {
                    if (!"signature".equals(err.code)) problems.add(alg + ": " + err.code);
                    refusals++;
                }
            }
            for (String member : List.of("n", "e", "x", "y", "pub")) {
                if (!(jwk.get(member) instanceof String value)) continue;
                String changed = sibling(value);
                if (changed == null) continue;
                Map<String, Object> other = new LinkedHashMap<>(jwk);
                other.put(member, changed);
                try {
                    Jws.verify(token, List.of(other));
                    problems.add(alg + ": a key whose " + member + " ends non-canonically verified");
                } catch (GnapError err) {
                    refusals++;
                }
            }
        }
        assertEquals(List.of(), problems);
        assertTrue(standard && iya, "both providers are covered");
        assertTrue(refusals >= 20, "refusals checked: " + refusals);
    }

    @Test
    void theDecoderIsStrict() {
        assertArrayEquals(new byte[] {0}, Json.b64urlDecode("AA"));
        assertThrows(IllegalArgumentException.class, () -> Json.b64urlDecode("AB"));
        assertThrows(IllegalArgumentException.class, () -> Json.b64urlDecode("AAB"));
        assertThrows(IllegalArgumentException.class, () -> Json.b64urlDecode("AA=="));
        assertThrows(IllegalArgumentException.class, () -> Json.b64urlDecode("A"));
        assertThrows(IllegalArgumentException.class, () -> Json.b64urlDecode("A+"));
        assertArrayEquals(new byte[0], Json.b64urlDecode(""));
    }
}
