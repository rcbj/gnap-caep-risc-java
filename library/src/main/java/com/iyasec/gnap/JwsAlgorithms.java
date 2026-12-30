// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.crypto.AlgorithmTable;
import com.iyasec.gnap.crypto.IyaJoseProvider;
import com.iyasec.gnap.crypto.JwsVerifierFactory;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.util.Base64URL;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.Map;

/**
 * The policy over every asymmetric JWS algorithm this library accepts, and the facade its
 * callers verify through.
 *
 * <p>This class decides what may be verified: the algorithm must be in {@link #ASYMMETRIC},
 * and the key must be of the type the algorithm names: an RSA key of {@link #MIN_RSA_BITS}
 * bits or more, an EC key on the algorithm's curve with coordinates of the curve's size, an
 * OKP key on Ed25519 or Ed448 (for EdDSA the key's {@code crv} decides the curve), and an AKP
 * key (RFC 9964) whose {@code alg} is the algorithm. Who then verifies is
 * {@link AlgorithmTable}'s choice: Nimbus JOSE+JWT for RSA and ECDSA on the NIST curves, and
 * {@link IyaJoseProvider}, this library's own code on Bouncy Castle's lightweight API and the
 * JDK, for ES256K, EdDSA, ML-DSA, SLH-DSA and the composites. No security provider is
 * registered.
 */
public final class JwsAlgorithms {
    /** Every asymmetric JWS algorithm this library verifies, in order of preference. */
    public static final List<String> ASYMMETRIC = List.of(
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
            "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
            "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
            "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
            "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448");

    /** The smallest RSA modulus accepted, in bits. */
    public static final int MIN_RSA_BITS = 2048;

    private JwsAlgorithms() {}

    /** @return the JWK {@code kty} the algorithm needs, or null for an algorithm this class does not verify */
    public static String keyType(String alg) {
        if (alg == null) return null;
        return switch (alg) {
            case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" -> "RSA";
            case "ES256", "ES384", "ES512", "ES256K" -> "EC";
            case "EdDSA", "Ed25519" -> "OKP";
            default -> AlgorithmTable.row(alg) != null && (alg.startsWith("ML-DSA-") || alg.startsWith("SLH-DSA-")) ? "AKP" : null;
        };
    }

    /**
     * @return whether the JWK is a key the algorithm may use: the right {@code kty}, the
     *     algorithm's curve, and for an AKP key the same {@code alg}
     */
    public static boolean keyFits(Map<String, ?> jwk, String alg) {
        String kty = keyType(alg);
        if (kty == null || jwk == null || !kty.equals(text(jwk.get("kty")))) return false;
        String crv = text(jwk.get("crv"));
        return switch (alg) {
            case "ES256" -> "P-256".equals(crv);
            case "ES384" -> "P-384".equals(crv);
            case "ES512" -> "P-521".equals(crv);
            case "ES256K" -> "secp256k1".equals(crv);
            case "EdDSA" -> "Ed25519".equals(crv) || "Ed448".equals(crv);
            case "Ed25519" -> "Ed25519".equals(crv);
            default -> !"AKP".equals(kty) || alg.equals(text(jwk.get("alg")));
        };
    }

    /**
     * Verifies a JWS signature over its signing input with one public JWK.
     *
     * @return true only when the key fits the algorithm and the signature verifies; a
     *     malformed key or signature is false, and the reason is logged
     */
    public static boolean verify(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) {
        if (input == null || signature == null) return false;
        try {
            JWSVerifier verifier = verifier(jwk, alg);
            return verifier != null && verifier.verify(new JWSHeader(JWSAlgorithm.parse(alg)), input, Base64URL.encode(signature));
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /**
     * The verifier for one public JWK and algorithm, after this class's policy: null when the
     * key does not fit the algorithm, an RSA key is under {@link #MIN_RSA_BITS} bits, or an EC
     * key's coordinates are not of the curve's size. The verifier comes from
     * {@link JwsVerifierFactory} (Nimbus's for a standard algorithm, this library's for the others).
     *
     * @return the verifier, or null
     */
    public static JWSVerifier verifier(Map<String, ?> jwk, String alg) {
        if (!keyFits(jwk, alg)) return null;
        try {
            switch (keyType(alg)) {
                case "RSA": {
                    BigInteger n = new BigInteger(1, b64u(jwk.get("n")));
                    b64u(jwk.get("e"));
                    if (n.bitLength() < MIN_RSA_BITS) {
                        Caught.warn(new IllegalArgumentException("the RSA key is " + n.bitLength() + " bits; at least " + MIN_RSA_BITS + " are required"));
                        return null;
                    }
                    break;
                }
                case "EC": {
                    int size = fieldSize(text(jwk.get("crv")));
                    if (b64u(jwk.get("x")).length != size || b64u(jwk.get("y")).length != size) return null;
                    break;
                }
                default:
                    break;
            }
            PublicKey key = AlgorithmTable.implementation(alg).publicKey(jwk, alg);
            return JwsVerifierFactory.INSTANCE.createJWSVerifier(new JWSHeader(JWSAlgorithm.parse(alg)), key);
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    /**
     * The composite message representative M' = Prefix || Label || 0x00 || PH(M)
     * (draft-ietf-jose-pq-composite-sigs, RFC 10073 with an empty application context).
     */
    public static byte[] compositeMessage(String alg, byte[] input) {
        return IyaJoseProvider.compositeMessage(alg, input);
    }

    /** Pure ML-DSA (FIPS 204 ML-DSA.Verify) with the given context string. */
    public static boolean verifyMlDsa(String alg, byte[] publicKey, byte[] context, byte[] message, byte[] signature) {
        return IyaJoseProvider.verifyMlDsa(alg, publicKey, context, message, signature);
    }

    /** Pure SLH-DSA (FIPS 205 slh_verify) with an empty context. */
    public static boolean verifySlhDsa(String alg, byte[] publicKey, byte[] message, byte[] signature) {
        return IyaJoseProvider.verifySlhDsa(alg, publicKey, message, signature);
    }

    /** RS* (PKCS #1 v1.5) or PS* (PSS, MGF1 with the same hash, salt = hash length) with a JDK key, through Nimbus. */
    public static boolean rsa(PublicKey key, String alg, byte[] input, byte[] signature) throws Exception {
        if (!(key instanceof RSAPublicKey rsa) || rsa.getModulus().bitLength() < MIN_RSA_BITS) return false;
        if (!"RSA".equals(keyType(alg))) return false;
        JWSHeader header = new JWSHeader(JWSAlgorithm.parse(alg));
        return JwsVerifierFactory.INSTANCE.createJWSVerifier(header, key).verify(header, input, Base64URL.encode(signature));
    }

    private static int fieldSize(String crv) {
        return switch (crv == null ? "" : crv) {
            case "P-256", "secp256k1" -> 32;
            case "P-384" -> 48;
            case "P-521" -> 66;
            default -> throw new IllegalArgumentException("the curve " + crv + " is not supported");
        };
    }

    // Strict base64url (Json.b64urlDecode): one encoding per octet string.
    private static byte[] b64u(Object value) {
        if (!(value instanceof String text)) throw new IllegalArgumentException("a key member is not base64url");
        return com.iyasec.gnap.Json.b64urlDecode(text);
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }
}
