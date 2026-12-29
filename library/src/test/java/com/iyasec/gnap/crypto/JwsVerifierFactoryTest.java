// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import com.iyasec.gnap.GnapError;
import com.iyasec.gnap.Json;
import com.iyasec.gnap.SignerKey;
import com.iyasec.gnap.ssf.Jws;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.util.Base64URL;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The factory applies the library's key policy and its verifiers verify one algorithm each. */
class JwsVerifierFactoryTest {
    private static final byte[] INPUT = "eyJhbGciOiJ4In0.e30".getBytes(StandardCharsets.US_ASCII);

    private static JWSHeader header(String alg) {
        return new JWSHeader(JWSAlgorithm.parse(alg));
    }

    @Test
    void aKeyThatDoesNotFitTheAlgorithmGetsNoVerifier() throws Exception {
        SignerKey ed = SignerKey.generate("EdDSA");
        JwkPublicKey edJwk = new JwkPublicKey(ed.publicJwk());
        for (String alg : List.of("ML-DSA-44", "ML-DSA-44-Ed25519", "SLH-DSA-SHA2-128s", "ES256K")) {
            assertThrows(JOSEException.class, () -> JwsVerifierFactory.INSTANCE.createJWSVerifier(header(alg), edJwk), alg);
        }
        JWSVerifier verifier = JwsVerifierFactory.INSTANCE.createJWSVerifier(header("EdDSA"), edJwk);
        byte[] signature = ed.sign("EdDSA", INPUT);
        assertTrue(verifier.verify(header("EdDSA"), INPUT, Base64URL.encode(signature)));
        // Pinned: the same verifier does not answer for another algorithm's header.
        assertFalse(verifier.verify(header("ML-DSA-44"), INPUT, Base64URL.encode(signature)));
        assertFalse(verifier.verify(header("Ed25519"), INPUT, Base64URL.encode(signature)));
    }

    @Test
    void anOkpKeyVerifiesOnlyEdDsaInTheIyaProvider() {
        SignerKey ed = SignerKey.generate("EdDSA");
        byte[] signature = ed.sign("EdDSA", INPUT);
        assertTrue(IyaJoseProvider.verify(ed.publicJwk(), "EdDSA", INPUT, signature));
        assertTrue(IyaJoseProvider.verify(ed.publicJwk(), "Ed25519", INPUT, signature));
        for (String alg : List.of("ML-DSA-44", "ML-DSA-65-Ed25519", "ES256K", "SLH-DSA-SHAKE-128s")) {
            assertFalse(IyaJoseProvider.verify(ed.publicJwk(), alg, INPUT, signature), alg);
        }
    }

    @Test
    void anRsaKeyUnderTheMinimumGetsNoVerifier() throws Exception {
        // A public key only (no key is generated): a modulus of 1024 bits.
        java.math.BigInteger n = java.math.BigInteger.ONE.shiftLeft(1023).setBit(0);
        java.security.PublicKey small = java.security.KeyFactory.getInstance("RSA")
                .generatePublic(new java.security.spec.RSAPublicKeySpec(n, java.math.BigInteger.valueOf(65537)));
        assertThrows(JOSEException.class, () -> JwsVerifierFactory.INSTANCE.createJWSVerifier(header("RS256"), small));
        assertFalse(com.iyasec.gnap.Keys.verify(small, "RS256", INPUT, new byte[128]));
    }

    @Test
    void aStandardVerifierIsPinnedToItsAlgorithm() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(INPUT);
        Base64URL signature = Base64URL.encode(signer.sign());
        JWSVerifier verifier = JwsVerifierFactory.INSTANCE.createJWSVerifier(header("RS256"), pair.getPublic());
        assertTrue(verifier.verify(header("RS256"), INPUT, signature));
        assertFalse(verifier.verify(header("RS384"), INPUT, signature));
        assertThrows(JOSEException.class, () -> JwsVerifierFactory.INSTANCE.createJWSVerifier(header("ES256"), pair.getPublic()));
        assertThrows(JOSEException.class, () -> JwsVerifierFactory.INSTANCE.createJWSVerifier(header("EdDSA"), pair.getPublic()));
    }

    @Test
    void aB64HeaderMemberIsRefused() {
        SignerKey key = SignerKey.generate("ES256");
        Map<String, Object> jwk = new LinkedHashMap<>(key.publicJwk());
        jwk.put("kid", "k");
        String plain = key.signCompact(Json.obj("kid", "k"), Json.obj("jti", "1"), "ES256");
        Jws.verify(plain, List.of(jwk));
        for (Object b64 : List.of(Boolean.TRUE, Boolean.FALSE)) {
            String token = key.signCompact(Json.obj("kid", "k", "b64", b64), Json.obj("jti", "1"), "ES256");
            GnapError err = assertThrows(GnapError.class, () -> Jws.verify(token, List.of(jwk)), String.valueOf(b64));
            assertEquals("signature", err.code);
        }
    }
}
