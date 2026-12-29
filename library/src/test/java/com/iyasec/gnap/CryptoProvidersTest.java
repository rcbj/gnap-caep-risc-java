// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.crypto.AlgorithmTable;
import com.iyasec.gnap.crypto.Provider;
import com.iyasec.gnap.ssf.Jws;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The two providers behind {@link AlgorithmTable}: Nimbus's signatures are the wire format the
 * JDK verifies on its own, and STANDARD and IYA algorithms sign and verify side by side from
 * many threads at once.
 */
class CryptoProvidersTest {
    private static final List<String> MIXED = List.of(
            "RS256", "PS384", "ES256", "ES384", "ES512",
            "ES256K", "EdDSA", "ML-DSA-44", "ML-DSA-44-ES256", "ML-DSA-65-Ed25519");

    private static Map<String, Object> publicJwk(SignerKey key, String kid) {
        Map<String, Object> jwk = new LinkedHashMap<>(key.publicJwk());
        jwk.put("kid", kid);
        return jwk;
    }

    /** Nimbus signs; the JDK alone (no Nimbus, no Bouncy Castle) verifies the same bytes. */
    @Test
    void nimbusSignaturesVerifyWithTheJdkAlone() throws Exception {
        byte[] input = "eyJhbGciOiJ0ZXN0In0.eyJzdWIiOiJ4In0".getBytes(StandardCharsets.US_ASCII);
        for (AlgorithmTable.Row row : AlgorithmTable.ROWS) {
            if (row.provider() != Provider.STANDARD) continue;
            String alg = row.alg();
            SignerKey key = SignerKey.generate(alg);
            byte[] signature = key.sign(alg, input);
            PublicKey jdk = KeyFactory.getInstance(alg.startsWith("ES") ? "EC" : "RSA")
                    .generatePublic(new X509EncodedKeySpec(publicOf(key)));
            String hash = alg.endsWith("384") ? "SHA384" : alg.endsWith("512") ? "SHA512" : "SHA256";
            Signature verifier;
            if (alg.startsWith("PS")) {
                String name = hash.replace("SHA", "SHA-");
                verifier = Signature.getInstance("RSASSA-PSS");
                verifier.setParameter(new PSSParameterSpec(name, "MGF1", new MGF1ParameterSpec(name),
                        Integer.parseInt(alg.substring(2)) / 8, 1));
            } else if (alg.startsWith("ES")) {
                verifier = Signature.getInstance(hash + "withECDSAinP1363Format");
            } else {
                verifier = Signature.getInstance(hash + "withRSA");
            }
            verifier.initVerify(jdk);
            verifier.update(input);
            assertTrue(verifier.verify(signature), alg + ": the JDK does not verify Nimbus's signature");
            assertTrue(Keys.verify(jdk, alg, input, signature), alg + ": Keys.verify");
            byte[] tampered = signature.clone();
            tampered[tampered.length / 2] ^= 1;
            assertFalse(JwsAlgorithms.verify(key.publicJwk(), alg, input, tampered), alg + ": a tampered signature verified");
        }
    }

    private static byte[] publicOf(SignerKey key) {
        try {
            java.security.PrivateKey priv = key.jdkPrivateKey();
            if (priv instanceof java.security.interfaces.RSAPrivateCrtKey rsa) {
                return KeyFactory.getInstance("RSA").generatePublic(
                        new java.security.spec.RSAPublicKeySpec(rsa.getModulus(), rsa.getPublicExponent())).getEncoded();
            }
            Map<String, Object> jwk = key.publicJwk();
            return com.nimbusds.jose.jwk.ECKey.parse(Json.dumps(jwk)).toECPublicKey().getEncoded();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    /** Barrier-started: every thread signs and verifies STANDARD and IYA algorithms in parallel. */
    @Test
    void standardAndIyaAlgorithmsSignAndVerifyConcurrently() throws Exception {
        Map<String, SignerKey> keys = new LinkedHashMap<>();
        List<Map<String, Object>> jwks = new ArrayList<>();
        for (String alg : MIXED) {
            SignerKey key = SignerKey.generate(alg);
            keys.put(alg, key);
            jwks.add(publicJwk(key, alg));
        }
        int threads = 16;
        int rounds = 6;
        CyclicBarrier barrier = new CyclicBarrier(threads);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        List<String> failures = Collections.synchronizedList(new ArrayList<>());
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                int thread = t;
                futures.add(pool.submit(() -> {
                    barrier.await(30, TimeUnit.SECONDS);
                    for (int round = 0; round < rounds; round++) {
                        String alg = MIXED.get((thread + round) % MIXED.size());
                        String jti = thread + "-" + round;
                        String token = keys.get(alg).signCompact(Json.obj("kid", alg), Json.obj("jti", jti), alg);
                        Map<String, Object> payload = Json.map(Jws.verify(token, jwks).get("payload"));
                        if (!jti.equals(payload.get("jti"))) failures.add(alg + ": payload " + payload);
                        String forged = token.substring(0, token.lastIndexOf('.') + 1)
                                + Json.b64url(keys.get(alg).sign(alg, "other".getBytes(StandardCharsets.US_ASCII)));
                        try {
                            Jws.verify(forged, jwks);
                            failures.add(alg + ": a signature over other input verified");
                        } catch (GnapError expected) {
                            if (!"signature".equals(expected.code)) failures.add(alg + ": " + expected.code);
                        }
                    }
                    return null;
                }));
            }
            for (Future<?> future : futures) future.get(120, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }
        assertEquals(List.of(), failures);
    }
}
