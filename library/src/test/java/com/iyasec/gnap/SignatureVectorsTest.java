// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.ssf.Jws;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The interop vectors in src/test/resources/sig-interop-vectors (signed by iya-sts) go
 * through Jws.verify, the check the Shared Signals receiver and the ID token reader use.
 */
class SignatureVectorsTest {
    private static final String ROOT = "/sig-interop-vectors/";

    private static Map<String, Object> load(String file) {
        try (InputStream in = SignatureVectorsTest.class.getResourceAsStream(ROOT + file)) {
            if (in == null) throw new IllegalStateException("missing fixture " + file);
            return Json.map(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
        } catch (java.io.IOException err) {
            throw new IllegalStateException(err);
        }
    }

    private static List<Map<String, Object>> jwsVectors() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object entry : Json.list(load("index.json").get("vectors"))) {
            Map<String, Object> item = Json.map(entry);
            if (!"jws".equals(item.get("kind"))) continue;
            Map<String, Object> vector = load(String.valueOf(item.get("file")));
            vector.put("file", item.get("file"));
            out.add(vector);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> keys(Map<String, Object> vector) {
        List<Map<String, Object>> keys = new ArrayList<>();
        for (Object key : Json.list(Json.map(vector.get("jwks")).get("keys"))) keys.add((Map<String, Object>) key);
        return keys;
    }

    /** Runs every JWS vector and returns the algorithms whose valid vector verified. */
    private static Set<String> runVectors(List<String> failures) {
        Set<String> verified = new TreeSet<>();
        for (Map<String, Object> vector : jwsVectors()) {
            String file = String.valueOf(vector.get("file"));
            String alg = String.valueOf(vector.get("alg"));
            String token = String.valueOf(vector.get("token"));
            boolean listed = Jws.ALGS.contains(alg);
            if ("valid".equals(vector.get("expect")) && listed) {
                try {
                    Map<String, Object> payload = Json.map(Jws.verify(token, keys(vector)).get("payload"));
                    if (!Json.map(vector.get("payload")).get("jti").equals(payload.get("jti"))) {
                        failures.add(file + ": the payload read back is not the vector's");
                    } else {
                        verified.add(alg);
                    }
                } catch (GnapError err) {
                    failures.add(file + ": " + err.getMessage());
                }
            } else {
                // An invalid vector, or an algorithm this library does not list (HMAC).
                try {
                    Jws.verify(token, keys(vector));
                    failures.add(file + ": accepted, expected a refusal");
                } catch (GnapError err) {
                    if (!"signature".equals(err.code)) failures.add(file + ": refused with code " + err.code);
                }
            }
        }
        return verified;
    }

    @Test
    void everyVectorGetsTheExpectedVerdict() {
        List<String> failures = new ArrayList<>();
        Set<String> verified = runVectors(failures);
        assertEquals(List.of(), failures);
        assertFalse(verified.isEmpty());
    }

    @Test
    void everyListedAlgorithmHasAPassingVector() {
        List<String> failures = new ArrayList<>();
        Set<String> verified = runVectors(failures);
        // iya-sts never signs a JWS with the RFC 9864 name Ed25519, so its vector is made here.
        if (roundTripEd25519()) verified.add("Ed25519");
        for (String alg : Jws.ALGS) {
            assertTrue(verified.contains(alg), alg + " is on the allow-list and no vector verifies with it");
        }
        assertEquals(List.of(), failures);
    }

    @Test
    void compositeMessageRepresentativeMatchesTheVectors() {
        int checked = 0;
        for (Map<String, Object> vector : jwsVectors()) {
            Map<String, Object> composite = Json.map(vector.get("composite"));
            if (composite == null || composite.get("message_representative_hex") == null) continue;
            String token = String.valueOf(vector.get("token"));
            byte[] input = token.substring(0, token.lastIndexOf('.')).getBytes(StandardCharsets.US_ASCII);
            assertEquals(String.valueOf(composite.get("message_representative_hex")).toLowerCase(),
                    HexFormat.of().formatHex(JwsAlgorithms.compositeMessage(String.valueOf(vector.get("alg")), input)),
                    String.valueOf(vector.get("file")));
            checked++;
        }
        assertTrue(checked >= 11, "composite vectors checked: " + checked);
    }

    @Test
    void edDsaFollowsTheKeysCurveAndTheCurveMustMatch() {
        Map<String, Object> ed448 = load("jws/EdDSA-ed448.json");
        String token = String.valueOf(ed448.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(ed448).get(0));
        assertEquals("Ed448", key.get("crv"));
        Jws.verify(token, List.of(key));
        key.put("crv", "Ed25519");
        assertEquals("signature", assertThrows(GnapError.class, () -> Jws.verify(token, List.of(key))).code);
        key.put("crv", "X448");
        assertTrue(assertThrows(GnapError.class, () -> Jws.verify(token, List.of(key))).getMessage().contains("no OKP signing key"));
    }

    @Test
    void anAkpKeyBoundToAnotherAlgorithmIsRefused() {
        Map<String, Object> vector = load("jws/ML-DSA-44.json");
        String token = String.valueOf(vector.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(vector).get(0));
        key.put("alg", "ML-DSA-65");
        assertTrue(assertThrows(GnapError.class, () -> Jws.verify(token, List.of(key))).getMessage().contains("no AKP signing key"));
        key.put("alg", "ML-DSA-44");
        key.put("kty", "OKP");
        assertThrows(GnapError.class, () -> Jws.verify(token, List.of(key)));
    }

    @Test
    void anEcKeyOnAnotherCurveIsRefused() {
        Map<String, Object> vector = load("jws/ES256K.json");
        String token = String.valueOf(vector.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(vector).get(0));
        key.put("crv", "P-256");
        assertTrue(assertThrows(GnapError.class, () -> Jws.verify(token, List.of(key))).getMessage().contains("no EC signing key"));
    }

    @Test
    void aCompositeNeedsBothHalves() {
        for (String name : List.of("ML-DSA-44-ES256-draft07", "ML-DSA-87-Ed448-draft03")) {
            for (String half : List.of("--trad-half-corrupted", "--mldsa-half-corrupted")) {
                Map<String, Object> vector = load("jws/" + name + half + ".json");
                assertThrows(GnapError.class, () -> Jws.verify(String.valueOf(vector.get("token")), keys(vector)), name + half);
            }
        }
    }

    @Test
    void ed448SignAndVerifyRoundTrip() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed448").generateKeyPair();
        byte[] spki = pair.getPublic().getEncoded();
        byte[] x = java.util.Arrays.copyOfRange(spki, spki.length - 57, spki.length);
        Map<String, Object> jwk = Json.obj("kty", "OKP", "crv", "Ed448", "x", Json.b64url(x), "kid", "local-ed448");
        String token = sign("EdDSA", "local-ed448", "Ed448", pair);
        assertEquals("1", Json.map(Jws.verify(token, List.of(jwk)).get("payload")).get("jti"));
    }

    private static boolean roundTripEd25519() {
        try {
            KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            byte[] spki = pair.getPublic().getEncoded();
            byte[] x = java.util.Arrays.copyOfRange(spki, spki.length - 32, spki.length);
            Map<String, Object> jwk = Json.obj("kty", "OKP", "crv", "Ed25519", "x", Json.b64url(x), "kid", "local-ed25519");
            String token = sign("Ed25519", "local-ed25519", "Ed25519", pair);
            Jws.verify(token, List.of(jwk));
            int at = token.length() - 10;
            String forged = token.substring(0, at) + (token.charAt(at) == 'A' ? 'B' : 'A') + token.substring(at + 1);
            assertThrows(GnapError.class, () -> Jws.verify(forged, List.of(jwk)));
            return true;
        } catch (Exception err) {
            fail(err);
            return false;
        }
    }

    private static String sign(String alg, String kid, String jca, KeyPair pair) throws Exception {
        String input = Json.b64url(Json.dumps(Json.obj("alg", alg, "kid", kid, "typ", "secevent+jwt")).getBytes(StandardCharsets.UTF_8))
                + "." + Json.b64url(Json.dumps(Json.obj("jti", "1")).getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance(jca);
        signer.initSign(pair.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + Json.b64url(signer.sign());
    }
}
