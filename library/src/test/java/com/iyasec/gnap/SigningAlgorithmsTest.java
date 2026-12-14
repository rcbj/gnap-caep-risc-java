// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.gnap;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the library signs (issue #93): an httpsig (RFC 9421) and a jwsd (RFC 9635 section
 * 7.3.3) key proof with every algorithm {@link SignerKey} offers, each verified by the
 * library's own verifier ({@link JwsAlgorithms#verify}); and the key checks (RSA minimum,
 * curve by OID, key-agreement keys, every RSA algorithm reachable through {@code keyAlg}).
 *
 * <p>With {@code OUTBOUND_ARTIFACTS} set to a directory, each signed request is written there
 * in the iya-sts harness input format (sig-interop-vectors/OUTBOUND_SPEC.md section 11).
 * The post-quantum ones carry {@code known_defect} naming rcbj/iya-sts#2709: iya-sts refuses
 * every post-quantum GNAP key proof until that issue is fixed.
 */
class SigningAlgorithmsTest {
    private static final String GRANT = "https://as.example.test/gnap";

    static boolean postQuantum(String alg) {
        return alg.startsWith("ML-DSA") || alg.startsWith("SLH-DSA");
    }

    private static Keys.ClientKey load(SignerKey signer, String proof, String alg) {
        return Keys.load(Json.dumps(signer.privateJwk()), null, proof, alg);
    }

    private static String body(Keys.ClientKey key) {
        return Json.dumps(Json.obj("access_token", Json.obj("access", List.of("read")), "client", Json.obj("key", Keys.publicKeyObject(key))));
    }

    /** Rebuilds the RFC 9421 section 2.5 signature base from the headers the library sent. */
    private static boolean httpsigVerifies(Keys.ClientKey key, Map<String, String> headers) {
        String input = headers.get("signature-input");
        assertTrue(input.startsWith("sig1=("), input);
        String params = input.substring("sig1=".length());
        assertFalse(params.contains(";alg="), "RFC 9421 alg is forbidden by iya-sts (STS-KEYS-0145)");
        assertTrue(params.contains(";keyid=\"" + key.kid + "\""), params);
        assertTrue(params.contains(";tag=\"gnap\""), params);
        String base = "\"@method\": POST\n\"@target-uri\": " + GRANT + "\n\"content-digest\": " + headers.get("content-digest")
                + "\n\"@signature-params\": " + params;
        String value = headers.get("signature");
        byte[] signature = Base64.getDecoder().decode(value.substring("sig1=:".length(), value.length() - 1));
        Map<String, Object> jwk = Json.map(Json.map(Keys.publicKeyObject(key)).get("jwk"));
        return JwsAlgorithms.verify(jwk, key.alg, base.getBytes(StandardCharsets.UTF_8), signature);
    }

    private static boolean jwsdVerifies(Keys.ClientKey key, String detached, String body) {
        String[] parts = detached.split("\\.", -1);
        Map<String, Object> header = Json.map(Json.parse(new String(Json.b64urlDecode(parts[0]), StandardCharsets.UTF_8)));
        assertEquals("gnap-binding-jwsd", header.get("typ"));
        assertEquals(key.alg, header.get("alg"));
        assertEquals(key.kid, header.get("kid"));
        assertEquals(Json.b64url(Json.sha256(body.getBytes(StandardCharsets.UTF_8))), parts[1]);
        Map<String, Object> jwk = Json.map(Json.map(Keys.publicKeyObject(key)).get("jwk"));
        return JwsAlgorithms.verify(jwk, key.alg, (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), Json.b64urlDecode(parts[2]));
    }

    /** Every algorithm offered for signing has a passing sign-and-verify test (the guard). */
    @Test
    void everyOfferedAlgorithmSignsBothKeyProofs() throws Exception {
        List<String> failed = new ArrayList<>();
        Path out = System.getenv("OUTBOUND_ARTIFACTS") == null ? null : Path.of(System.getenv("OUTBOUND_ARTIFACTS"));
        for (String alg : SignerKey.ALGORITHMS) {
            SignerKey signer = SignerKey.generate(alg);
            for (String proof : List.of("httpsig", "jwsd")) {
                Keys.ClientKey key = load(signer, proof, alg);
                assertEquals(alg, key.alg);
                Map<String, Object> published = Json.map(Json.map(Keys.publicKeyObject(key)).get("jwk"));
                assertEquals(alg, published.get("alg"));
                assertEquals(signer.thumbprint(), published.get("kid"));
                assertFalse(published.containsKey("d") || published.containsKey("priv"));
                String body = body(key);
                Map<String, String> headers = new LinkedHashMap<>();
                headers.put("content-type", "application/json");
                if ("httpsig".equals(proof)) {
                    headers.putAll(HttpSig.sign(key, "POST", GRANT, headers, body));
                    if (!httpsigVerifies(key, headers)) failed.add("httpsig " + alg);
                } else {
                    headers.put("detached-jws", Jwsd.detached(key, "POST", GRANT, body, null));
                    if (!jwsdVerifies(key, headers.get("detached-jws"), body)) failed.add("jwsd " + alg);
                }
                if (out != null) write(out, proof + "--" + alg, artifact(alg, proof, key, headers, body));
            }
        }
        assertEquals(List.of(), failed);
    }

    @Test
    void es256StaysTheDefaultAndEveryRsaAlgorithmIsReachable() throws Exception {
        X509Gen.KeyPairPem p256 = X509Gen.createSelfSigned("app");
        assertEquals("ES256", Keys.load(p256.privateKeyPem, null, "httpsig").alg);
        SignerKey rsa = SignerKey.generate("RS256");
        assertEquals("RS256", load(rsa, "httpsig", null).alg);
        for (String alg : List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")) {
            Keys.ClientKey key = load(rsa, "jwsd", alg);
            String body = body(key);
            assertTrue(jwsdVerifies(key, Jwsd.detached(key, "POST", GRANT, body, null), body), alg);
        }
        GnapError wrong = assertThrows(GnapError.class, () -> load(rsa, "httpsig", "ES256"));
        assertTrue(wrong.getMessage().contains("keyAlg"), wrong.getMessage());
        // The option reaches the key through the configuration.
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("grantEndpoint", "https://as.example.test/gnap");
        raw.put("privateKey", Json.dumps(rsa.privateJwk()));
        raw.put("application", "app");
        raw.put("keyAlg", "PS384");
        raw.put("keyProof", "jwsd");
        assertEquals("PS384", Config.resolve(raw, null).key.alg);
    }

    @Test
    void curvesAreNamedByOidAndKeysAreChecked() throws Exception {
        Keys.ClientKey k1 = Keys.load(pem(ecPkcs8(SECObjectIdentifiers.secp256k1)), null, "httpsig");
        assertEquals("ES256K", k1.alg, "secp256k1 signs ES256K, never ES256");
        assertEquals("secp256k1", k1.jwk.get("crv"));
        assertNull(k1.privateKey, "the JDK holds no secp256k1 key; Bouncy Castle signs");
        GnapError brainpool = assertThrows(GnapError.class, () -> Keys.load(pem(ecPkcs8(TeleTrusTObjectIdentifiers.brainpoolP256r1)), null, "httpsig"));
        assertTrue(brainpool.getMessage().contains("brainpool"), brainpool.getMessage());
        org.bouncycastle.crypto.generators.RSAKeyPairGenerator small = new org.bouncycastle.crypto.generators.RSAKeyPairGenerator();
        small.init(new org.bouncycastle.crypto.params.RSAKeyGenerationParameters(java.math.BigInteger.valueOf(65537), new SecureRandom(), 1024, 80));
        byte[] weak = org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(small.generateKeyPair().getPrivate()).getEncoded();
        GnapError shortKey = assertThrows(GnapError.class, () -> Keys.load(pem(weak), null, "httpsig"));
        assertTrue(shortKey.getMessage().contains("at least 2048"), shortKey.getMessage());
        for (String curve : List.of("X25519", "X448")) {
            byte[] der = KeyPairGenerator.getInstance(curve).generateKeyPair().getPrivate().getEncoded();
            GnapError agreement = assertThrows(GnapError.class, () -> Keys.load(pem(der), null, "httpsig"));
            assertTrue(agreement.getMessage().contains("key-agreement key"), agreement.getMessage());
        }
        // Ed25519 and Ed448 PKCS#8 both load and sign EdDSA.
        for (String curve : List.of("Ed25519", "Ed448")) {
            Keys.ClientKey ed = Keys.load(pem(KeyPairGenerator.getInstance(curve).generateKeyPair().getPrivate().getEncoded()), null, "jwsd");
            assertEquals("EdDSA", ed.alg);
            assertEquals(curve, ed.jwk.get("crv"));
            String body = body(ed);
            String detached = Jwsd.detached(ed, "POST", GRANT, body, null);
            assertTrue(jwsdVerifies(ed, detached, body), curve);
            Keys.ClientKey edSig = Keys.load(ed.privatePem(), null, "httpsig");
            Map<String, String> headers = new LinkedHashMap<>();
            headers.putAll(HttpSig.sign(edSig, "POST", GRANT, headers, body(edSig)));
            assertTrue(httpsigVerifies(edSig, headers), curve);
            String out = System.getenv("OUTBOUND_ARTIFACTS");
            if (out != null) {
                write(Path.of(out), "jwsd--EdDSA-" + curve, artifact("EdDSA", "jwsd", ed, Map.of("detached-jws", detached), body));
                write(Path.of(out), "httpsig--EdDSA-" + curve, artifact("EdDSA", "httpsig", edSig, headers, body(edSig)));
            }
        }
    }

    @Test
    void mutualTlsNeedsAKeyTlsCanUse() {
        SignerKey ml = SignerKey.generate("ML-DSA-65");
        X509Gen.KeyPairPem other = X509Gen.createSelfSigned("other");
        GnapError err = assertThrows(GnapError.class, () -> Keys.load(Json.dumps(ml.privateJwk()), other.certificatePem, "mtls"));
        assertTrue(err.getMessage().contains("certificate is not the public half"), err.getMessage());
        X509Gen.KeyPairPem p256 = X509Gen.createSelfSigned("app");
        Keys.ClientKey key = Keys.load(p256.privateKeyPem, p256.certificatePem, null);
        assertEquals("mtls", key.proof);
        assertTrue(key.privatePem().contains("BEGIN PRIVATE KEY"));
    }

    private static Map<String, Object> artifact(String alg, String proof, Keys.ClientKey key, Map<String, String> headers, String body) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", "gnap");
        out.put("alg", alg);
        out.put("proof", proof);
        out.put("method", "POST");
        out.put("target_uri", GRANT);
        out.put("headers", headers);
        out.put("body", body);
        out.put("client_key", Keys.publicKeyObject(key));
        out.put("expect", "accepted");
        if (postQuantum(alg)) {
            out.put("known_defect", "rcbj/iya-sts#2709: iya-sts refuses every post-quantum GNAP key proof (OUTBOUND_SPEC.md D2)");
        } else if ("ES256K".equals(alg)) {
            out.remove("expect");
            out.put("expect_by_mode", Map.of("development", "accepted", "product", "refused"));
        }
        return out;
    }

    private static byte[] ecPkcs8(org.bouncycastle.asn1.ASN1ObjectIdentifier oid) throws Exception {
        X9ECParameters curve = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(oid);
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(new ECNamedDomainParameters(oid, curve), new SecureRandom()));
        PrivateKeyInfo info = org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(generator.generateKeyPair().getPrivate());
        return info.getEncoded();
    }

    static String pem(byte[] der) {
        return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der) + "\n-----END PRIVATE KEY-----\n";
    }

    static void write(Path dir, String name, Map<String, Object> artifact) throws Exception {
        Files.createDirectories(dir);
        Files.writeString(dir.resolve(name + ".json"), Json.dumps(artifact));
    }
}
