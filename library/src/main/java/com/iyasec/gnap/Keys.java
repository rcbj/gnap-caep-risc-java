// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The one client key. A JWK kid is its RFC 7638 thumbprint. ECDSA signatures are raw R||S. */
public final class Keys {
    public static final List<String> PROOFS = List.of("mtls", "httpsig", "jwsd");
    private static final Pattern CERT = Pattern.compile("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----");

    private Keys() {}

    public static final class ClientKey {
        public final String proof;
        /** The JDK private key; null for a key the JDK cannot hold (ML-DSA, SLH-DSA, composites, secp256k1). */
        public final PrivateKey privateKey;
        /** The JDK public key; null where {@link #privateKey} is. */
        public final PublicKey publicKey;
        public final String thumbprint;
        public final String alg;
        public final String kid;
        public final Map<String, Object> jwk;
        public final String certificatePem;
        public final String tlsChainPem;
        /** The key every signature is made with, for every algorithm. */
        public final SignerKey signer;

        ClientKey(String proof, SignerKey signer, PrivateKey privateKey, PublicKey publicKey, String thumbprint, String alg, String kid,
                  Map<String, Object> jwk, String certificatePem, String tlsChainPem) {
            this.proof = proof;
            this.signer = signer;
            this.privateKey = privateKey;
            this.publicKey = publicKey;
            this.thumbprint = thumbprint;
            this.alg = alg;
            this.kid = kid;
            this.jwk = jwk;
            this.certificatePem = certificatePem;
            this.tlsChainPem = tlsChainPem;
        }

        public String privatePem() {
            String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(signer.pkcs8());
            return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n";
        }

        /**
         * Signs with {@link #alg}: RSA PKCS#1 v1.5 or PSS, ECDSA as raw r||s, EdDSA,
         * ML-DSA, SLH-DSA or a composite ({@link SignerKey#sign}).
         */
        public byte[] sign(byte[] data) {
            return signer.sign(alg, data);
        }

        /** The private key is never printed. */
        @Override
        public String toString() {
            return "ClientKey[proof=" + proof + ", alg=" + alg + ", kid=" + kid + ", privateKey=<redacted>]";
        }
    }

    public static boolean verify(PublicKey key, String alg, byte[] data, byte[] signature) {
        try {
            if ("EdDSA".equals(alg) || "Ed25519".equals(alg)) {
                Signature verifier = Signature.getInstance("Ed25519");
                verifier.initVerify(key);
                verifier.update(data);
                return verifier.verify(signature);
            }
            if (alg.startsWith("ES")) {
                Signature verifier = Signature.getInstance(hashName(alg) + "withECDSAinP1363Format");
                verifier.initVerify(key);
                verifier.update(data);
                return verifier.verify(signature);
            }
            if (alg.startsWith("PS")) {
                Signature verifier = Signature.getInstance("RSASSA-PSS");
                int salt = switch (alg) {
                    case "PS384" -> 48;
                    case "PS512" -> 64;
                    default -> 32;
                };
                String hash = switch (alg) {
                    case "PS384" -> "SHA-384";
                    case "PS512" -> "SHA-512";
                    default -> "SHA-256";
                };
                verifier.setParameter(new PSSParameterSpec(hash, "MGF1", new MGF1ParameterSpec(hash), salt, 1));
                verifier.initVerify(key);
                verifier.update(data);
                return verifier.verify(signature);
            }
            if (!alg.startsWith("RS")) return false;
            Signature verifier = Signature.getInstance(hashName(alg) + "withRSA");
            verifier.initVerify(key);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    public static Map<String, Object> publicKeyObject(ClientKey key) {
        if ("mtls".equals(key.proof)) {
            if (key.certificatePem == null) throw new GnapError("config", "mutual TLS needs the client certificate");
            return Json.obj("proof", "mtls", "cert", key.certificatePem.trim());
        }
        if (key.jwk == null) throw new GnapError("config", key.proof + " needs a JWK");
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", key.jwk.get("kty"));
        for (String name : List.of("crv", "x", "y", "n", "e", "pub")) {
            if (key.jwk.get(name) != null) jwk.put(name, key.jwk.get(name));
        }
        jwk.put("alg", key.alg);
        jwk.put("kid", key.kid);
        return Json.obj("proof", key.proof, "jwk", jwk);
    }

    public static PublicKey publicKeyFromJwk(Map<String, Object> jwk) {
        try {
            String kty = Json.text(jwk.get("kty"));
            if ("RSA".equals(kty)) {
                return RSAKey.parse(Json.dumps(minimal(jwk))).toRSAPublicKey();
            }
            if ("EC".equals(kty)) {
                return ECKey.parse(Json.dumps(minimal(jwk))).toECPublicKey();
            }
            if ("OKP".equals(kty)) {
                return OctetKeyPair.parse(Json.dumps(minimal(jwk))).toPublicKey();
            }
        } catch (GnapError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new GnapError("signature", "the key " + (jwk.get("kid") == null ? "" : jwk.get("kid")) + " cannot be read: " + err.getMessage(), err);
        }
        throw new GnapError("signature", "the key " + (jwk.get("kid") == null ? "" : jwk.get("kid")) + " cannot be read: unsupported " + jwk.get("kty"));
    }

    public static ClientKey load(String privateKeyPem, String certificatePem, String proof) {
        return load(privateKeyPem, certificatePem, proof, null);
    }

    /**
     * Loads the client key: a PKCS#8 (or SEC 1) PEM, or a private JWK (RSA, EC, OKP, AKP).
     *
     * @param privateKey the PEM or the JWK text
     * @param certificatePem the certificate (mtls), or null
     * @param proof {@code httpsig}, {@code jwsd} or {@code mtls}; null chooses mtls with a certificate, else httpsig
     * @param alg the signing algorithm ({@code keyAlg}), or null for the key's default
     *        (RS256 for RSA, the curve's ES* for EC, EdDSA, an AKP key's alg)
     * @return the key
     */
    public static ClientKey load(String privateKey, String certificatePem, String proof, String alg) {
        SignerKey signer = SignerKey.parse(privateKey);
        String chosen = signer.choose(alg, null, "keyAlg");
        PrivateKey jdkPrivate = signer.jdkPrivateKey();
        PublicKey jdkPublic = null;
        Map<String, Object> jwk = new LinkedHashMap<>(signer.publicJwk());
        jwk.put("alg", chosen);
        jwk.put("kid", signer.thumbprint());
        if (jdkPrivate != null) {
            try {
                jdkPublic = publicKeyFromJwk(jwk);
            } catch (GnapError err) {
                // A key the JDK cannot hold publicly is signed and verified with Bouncy Castle.
                Caught.warn(err);
            }
        }
        X509Certificate certificate = null;
        if (certificatePem != null && !certificatePem.isBlank()) {
            try {
                certificate = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new java.io.ByteArrayInputStream(certificatePem.getBytes(StandardCharsets.UTF_8)));
            } catch (Exception err) {
                Caught.error(err);
                throw new GnapError("config", "the certificate could not be read: " + err.getMessage(), err);
            }
            if (!signer.matches(certificate.getPublicKey().getEncoded())) {
                throw new GnapError("config", "the certificate is not the public half of the private key");
            }
        }
        String method = proof == null || proof.isBlank() ? (certificate != null ? "mtls" : "httpsig") : proof;
        if ("mtls".equals(method) && certificate == null) throw new GnapError("config", "keyProof \"mtls\" needs certificate");
        if ("mtls".equals(method)) {
            if (jdkPrivate == null) {
                throw new GnapError("config", "keyProof \"mtls\" needs an RSA, P-256/P-384/P-521 EC or EdDSA key, which TLS can use; " + signer.describe() + " cannot");
            }
            List<String> blocks = certificateBlocks(certificatePem);
            String leaf = (blocks.isEmpty() ? certificatePem : blocks.get(0)).trim() + "\n";
            String chain = (blocks.isEmpty() ? certificatePem.trim() : String.join("\n", blocks.stream().map(String::trim).toList())) + "\n";
            try {
                String thumb = Json.b64url(Json.sha256(certificate.getEncoded()));
                return new ClientKey("mtls", signer, jdkPrivate, jdkPublic, thumb, chosen, Json.text(jwk.get("kid")), jwk, leaf, chain);
            } catch (Exception err) {
                Caught.error(err);
                throw new GnapError("config", "the certificate could not be read: " + err.getMessage(), err);
            }
        }
        return new ClientKey(method, signer, jdkPrivate, jdkPublic, Json.text(jwk.get("kid")), chosen, Json.text(jwk.get("kid")), jwk, certificatePem, null);
    }

    public static String fingerprint256(X509Certificate certificate) {
        try {
            byte[] digest = Json.sha256(certificate.getEncoded());
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) out.append(':');
                out.append(String.format("%02X", digest[i]));
            }
            return out.toString();
        } catch (Exception err) {
            Caught.error(err);
            throw new GnapError("config", "the certificate could not be read: " + err.getMessage(), err);
        }
    }

    public static List<String> certificateBlocks(String pem) {
        List<String> blocks = new ArrayList<>();
        Matcher matcher = CERT.matcher(pem == null ? "" : pem);
        while (matcher.find()) blocks.add(matcher.group());
        return blocks;
    }

    /**
     * The JWK of a JDK public key (RSA, EC on P-256/P-384/P-521/secp256k1 by its curve OID,
     * Ed25519, Ed448), with its default {@code alg} and its RFC 7638 thumbprint as {@code kid}.
     */
    public static Map<String, Object> publicJwk(PublicKey publicKey) {
        Map<String, Object> jwk = SignerKey.publicJwkOf(publicKey.getEncoded());
        jwk.put("alg", algOf(jwk));
        jwk.put("kid", SignerKey.thumbprintOf(jwk));
        return jwk;
    }

    /** The RFC 7638 SHA-256 thumbprint of a public JWK (RSA, EC, OKP, AKP). */
    public static String thumbprint(Map<String, Object> jwk) {
        return SignerKey.thumbprintOf(jwk);
    }

    public static String algOf(Map<String, Object> jwk) {
        Object alg = jwk.get("alg");
        if (alg instanceof String text && !text.isBlank() && !"none".equals(text)) return text;
        String kty = String.valueOf(jwk.get("kty"));
        if ("EC".equals(kty)) {
            return switch (String.valueOf(jwk.get("crv"))) {
                case "P-256" -> "ES256";
                case "P-384" -> "ES384";
                case "P-521" -> "ES512";
                case "secp256k1" -> "ES256K";
                default -> throw new GnapError("config", "the curve " + jwk.get("crv") + " has no signature algorithm");
            };
        }
        if ("RSA".equals(kty)) return "RS256";
        if ("OKP".equals(kty)) return "EdDSA";
        throw new GnapError("config", "a " + kty + " key is not a GNAP client key this library loads");
    }

    private static Map<String, Object> minimal(Map<String, Object> jwk) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String name : List.of("kty", "crv", "x", "y", "n", "e", "alg", "kid", "use")) {
            if (jwk.get(name) != null) out.put(name, jwk.get(name));
        }
        return out;
    }

    private static String hashName(String alg) {
        if (alg.endsWith("384")) return "SHA384";
        if (alg.endsWith("512")) return "SHA512";
        return "SHA256";
    }

    private static byte[] fixed(java.math.BigInteger value, int size) {
        byte[] raw = unsigned(value);
        if (raw.length == size) return raw;
        byte[] out = new byte[size];
        System.arraycopy(raw, 0, out, size - raw.length, raw.length);
        return out;
    }

    private static byte[] unsigned(java.math.BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] trimmed = new byte[raw.length - 1];
            System.arraycopy(raw, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return raw;
    }
}
