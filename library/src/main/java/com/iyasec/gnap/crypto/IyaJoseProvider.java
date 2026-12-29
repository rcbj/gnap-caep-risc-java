// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import com.iyasec.gnap.Caught;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.Ed448Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * The {@link Provider#IYA} provider: this library's own signing and verification for the
 * algorithms no released Nimbus JOSE+JWT supports the way this library needs (each row's
 * {@link AlgorithmTable.Row#expectedIn} says why): ES256K, EdDSA (Ed25519 and Ed448), ML-DSA
 * (FIPS 204, with the context string the composites need), SLH-DSA (FIPS 205) and the
 * draft-ietf-jose-pq-composite-sigs composites.
 *
 * <p>The code is the library's earlier {@code JwsAlgorithms} and {@code SignerKey} code, moved
 * here and trimmed to those algorithms. It runs on Bouncy Castle's lightweight API and the
 * JDK, so no security provider is registered. Its verifiers and signers are Nimbus
 * {@link JWSVerifier} and {@link JWSSigner} objects, so {@code JWSObject} uses them as it does
 * Nimbus's own. Stateless and thread-safe.
 */
public final class IyaJoseProvider implements JoseProvider {
    /** The one instance. */
    public static final IyaJoseProvider INSTANCE = new IyaJoseProvider();

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final byte[] COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ED25519_SPKI = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    private static final byte[] ED448_SPKI = {0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00};

    private record MlDsa(MLDSAParameters parameters, int publicKey, int signature) {}

    private record Composite(String mlDsa, String traditional, String preHash, String label) {}

    private static final Map<String, MlDsa> ML_DSA = Map.of(
            "ML-DSA-44", new MlDsa(MLDSAParameters.ml_dsa_44, 1312, 2420),
            "ML-DSA-65", new MlDsa(MLDSAParameters.ml_dsa_65, 1952, 3309),
            "ML-DSA-87", new MlDsa(MLDSAParameters.ml_dsa_87, 2592, 4627));

    private static final Map<String, SLHDSAParameters> SLH_DSA = Map.of(
            "SLH-DSA-SHA2-128s", SLHDSAParameters.sha2_128s,
            "SLH-DSA-SHAKE-128s", SLHDSAParameters.shake_128s);

    private static final int SLH_DSA_PUBLIC_KEY = 32;
    private static final int SLH_DSA_SIGNATURE = 7856;

    // draft-ietf-jose-pq-composite-sigs-07 (and -03 for the last two).
    private static final Map<String, Composite> COMPOSITES = Map.of(
            "ML-DSA-44-ES256", new Composite("ML-DSA-44", "P-256", "SHA-256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
            "ML-DSA-65-ES256", new Composite("ML-DSA-65", "P-256", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
            "ML-DSA-65-ES384", new Composite("ML-DSA-65", "P-384", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
            "ML-DSA-87-ES384", new Composite("ML-DSA-87", "P-384", "SHA-512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
            "ML-DSA-44-Ed25519", new Composite("ML-DSA-44", "Ed25519", "SHA-512", "COMPSIG-MLDSA44-Ed25519-SHA512"),
            "ML-DSA-65-Ed25519", new Composite("ML-DSA-65", "Ed25519", "SHA-512", "COMPSIG-MLDSA65-Ed25519-SHA512"),
            "ML-DSA-87-Ed448", new Composite("ML-DSA-87", "Ed448", "SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256"));

    private static final Set<JWSAlgorithm> SUPPORTED;

    static {
        Set<JWSAlgorithm> algs = new LinkedHashSet<>();
        for (AlgorithmTable.Row row : AlgorithmTable.ROWS) {
            if (row.provider() == Provider.IYA) algs.add(JWSAlgorithm.parse(row.alg()));
        }
        SUPPORTED = Collections.unmodifiableSet(algs);
    }

    private IyaJoseProvider() {}

    @Override
    public Provider provider() {
        return Provider.IYA;
    }

    @Override
    public PublicKey publicKey(Map<String, ?> jwk, String alg) {
        return new JwkPublicKey(jwk);
    }

    @Override
    public JWSVerifier verifier(JWSAlgorithm alg, PublicKey key) throws JOSEException {
        if (!SUPPORTED.contains(alg)) throw new JOSEException(alg + " is not an algorithm of this provider");
        return new Verifier(alg, key);
    }

    @Override
    public JWSSigner signer(SigningMaterial key, String alg) throws JOSEException {
        if (!SUPPORTED.contains(JWSAlgorithm.parse(alg))) throw new JOSEException(alg + " is not an algorithm of this provider");
        return new Signer(key);
    }

    /** A Nimbus verifier over {@link #verify} (a {@link JwkPublicKey}) or {@link #verifyJdk} (a JDK key). */
    private static final class Verifier implements JWSVerifier {
        private final JWSAlgorithm alg;
        private final PublicKey key;
        private final JCAContext context = new JCAContext();
        private final CriticalHeaderParamsDeferral crit = new CriticalHeaderParamsDeferral();

        Verifier(JWSAlgorithm alg, PublicKey key) {
            this.alg = alg;
            this.key = key;
        }

        @Override
        public boolean verify(JWSHeader header, byte[] signingInput, Base64URL signature) {
            if (!crit.headerPasses(header)) return false;
            // Pinned: the verifier verifies the one algorithm it was made for.
            if (!alg.equals(header.getAlgorithm())) return false;
            String alg = this.alg.getName();
            byte[] sig = signature.decode();
            if (key instanceof JwkPublicKey jwk) return IyaJoseProvider.verify(jwk.jwk(), alg, signingInput, sig);
            return verifyJdk(key, alg, signingInput, sig);
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return Set.of(alg);
        }

        @Override
        public JCAContext getJCAContext() {
            return context;
        }
    }

    /** A Nimbus signer over {@link #sign}. */
    private static final class Signer implements JWSSigner {
        private final SigningMaterial key;
        private final JCAContext context = new JCAContext();

        Signer(SigningMaterial key) {
            this.key = key;
        }

        @Override
        public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
            try {
                return Base64URL.encode(IyaJoseProvider.sign(key, header.getAlgorithm().getName(), signingInput));
            } catch (Exception err) {
                throw new JOSEException(err.getMessage(), err);
            }
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return SUPPORTED;
        }

        @Override
        public JCAContext getJCAContext() {
            return context;
        }
    }

    /**
     * Verifies an IYA-row signature with a public JWK the caller already checked fits the
     * algorithm (an EC secp256k1 key with {@code x}, {@code y} of 32 octets and a 64-octet
     * signature, an OKP key, or an AKP key).
     *
     * @return true only when the signature verifies; a malformed key or signature is false, and the reason is logged
     */
    public static boolean verify(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) {
        try {
            switch (String.valueOf(jwk.get("kty"))) {
                case "EC":
                    if (!"ES256K".equals(alg)) return false;
                    return ecdsaRaw("secp256k1", b64u(jwk.get("x")), b64u(jwk.get("y")), "SHA-256", input, signature);
                case "OKP":
                    if (!"EdDSA".equals(alg) && !("Ed25519".equals(alg) && "Ed25519".equals(text(jwk.get("crv"))))) return false;
                    return eddsa(text(jwk.get("crv")), b64u(jwk.get("x")), input, signature);
                case "AKP": {
                    byte[] pub = b64u(jwk.get("pub"));
                    if (ML_DSA.containsKey(alg)) return verifyMlDsa(alg, pub, new byte[0], input, signature);
                    if (SLH_DSA.containsKey(alg)) return verifySlhDsa(alg, pub, input, signature);
                    if (COMPOSITES.containsKey(alg)) return composite(alg, pub, input, signature);
                    return false;
                }
                default:
                    return false;
            }
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /** EdDSA with a JDK Ed25519 or Ed448 public key ({@code Keys.verify}); every other IYA row is false. */
    static boolean verifyJdk(PublicKey key, String alg, byte[] data, byte[] signature) {
        try {
            if (!"EdDSA".equals(alg) && !"Ed25519".equals(alg)) return false;
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /**
     * The composite message representative M' = Prefix || Label || 0x00 || PH(M)
     * (draft-ietf-jose-pq-composite-sigs, RFC 10073 with an empty application context).
     */
    public static byte[] compositeMessage(String alg, byte[] input) {
        Composite composite = COMPOSITES.get(alg);
        if (composite == null) throw new IllegalArgumentException(alg + " is not a composite algorithm");
        byte[] label = composite.label.getBytes(StandardCharsets.US_ASCII);
        byte[] preHash = preHash(composite.preHash, input);
        byte[] out = new byte[COMPOSITE_PREFIX.length + label.length + 1 + preHash.length];
        System.arraycopy(COMPOSITE_PREFIX, 0, out, 0, COMPOSITE_PREFIX.length);
        System.arraycopy(label, 0, out, COMPOSITE_PREFIX.length, label.length);
        out[COMPOSITE_PREFIX.length + label.length] = 0;
        System.arraycopy(preHash, 0, out, COMPOSITE_PREFIX.length + label.length + 1, preHash.length);
        return out;
    }

    /** Pure ML-DSA (FIPS 204 ML-DSA.Verify) with the given context string. */
    public static boolean verifyMlDsa(String alg, byte[] publicKey, byte[] context, byte[] message, byte[] signature) {
        MlDsa spec = ML_DSA.get(alg);
        if (spec == null || publicKey == null || publicKey.length != spec.publicKey
                || signature == null || signature.length != spec.signature) {
            return false;
        }
        try {
            MLDSAPublicKeyParameters key = new MLDSAPublicKeyParameters(spec.parameters, publicKey);
            MLDSASigner signer = new MLDSASigner();
            signer.init(false, context == null || context.length == 0 ? key : new ParametersWithContext(key, context));
            signer.update(message, 0, message.length);
            return signer.verifySignature(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /** Pure SLH-DSA (FIPS 205 slh_verify) with an empty context. */
    public static boolean verifySlhDsa(String alg, byte[] publicKey, byte[] message, byte[] signature) {
        SLHDSAParameters parameters = SLH_DSA.get(alg);
        if (parameters == null || publicKey == null || publicKey.length != SLH_DSA_PUBLIC_KEY
                || signature == null || signature.length != SLH_DSA_SIGNATURE) {
            return false;
        }
        try {
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(false, new SLHDSAPublicKeyParameters(parameters, publicKey));
            return signer.verifySignature(message, signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /**
     * Signs an IYA-row algorithm: ES256K ({@code r||s}), EdDSA, ML-DSA, SLH-DSA, or a composite
     * (ML-DSA with the composite label as context, then the traditional half over M').
     * ML-DSA, SLH-DSA and ECDSA are hedged.
     */
    static byte[] sign(SigningMaterial material, String alg, byte[] input) throws Exception {
        AsymmetricKeyParameter key = material.key();
        if ("ES256K".equals(alg) && key instanceof ECPrivateKeyParameters ec) return ecdsa(ec, "secp256k1", input, false);
        if ("EdDSA".equals(alg) && material.traditional() == null) return eddsa(key, input);
        if (key instanceof SLHDSAPrivateKeyParameters && SLH_DSA.containsKey(alg)) {
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(true, new ParametersWithRandom(key, RANDOM));
            return signer.generateSignature(input);
        }
        if (key instanceof MLDSAPrivateKeyParameters ml && material.traditional() == null && ML_DSA.containsKey(alg)) {
            return mlDsa(ml, null, input);
        }
        Composite composite = COMPOSITES.get(alg);
        if (composite == null || !(key instanceof MLDSAPrivateKeyParameters ml) || material.traditional() == null) {
            throw new IllegalArgumentException("the key does not sign " + alg);
        }
        byte[] message = compositeMessage(alg, input);
        byte[] first = mlDsa(ml, composite.label.getBytes(StandardCharsets.US_ASCII), message);
        byte[] second = material.traditional() instanceof ECPrivateKeyParameters ec
                ? ecdsa(ec, composite.traditional, message, !material.draft03())
                : eddsa(material.traditional(), message);
        byte[] out = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, out, first.length, second.length);
        return out;
    }

    private static byte[] mlDsa(MLDSAPrivateKeyParameters key, byte[] context, byte[] message) throws Exception {
        MLDSASigner signer = new MLDSASigner();
        org.bouncycastle.crypto.CipherParameters parameters = new ParametersWithRandom(key, RANDOM);
        if (context != null) parameters = new ParametersWithContext(parameters, context);
        signer.init(true, parameters);
        signer.update(message, 0, message.length);
        return signer.generateSignature();
    }

    private static byte[] eddsa(AsymmetricKeyParameter key, byte[] message) {
        org.bouncycastle.crypto.Signer signer = key instanceof Ed25519PrivateKeyParameters ? new Ed25519Signer() : new Ed448Signer(new byte[0]);
        signer.init(true, key);
        signer.update(message, 0, message.length);
        try {
            return signer.generateSignature();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    /** ECDSA with the curve's hash (SHA-256/384; SHA-256 for secp256k1): r||s, or DER for a -07 composite. */
    private static byte[] ecdsa(ECPrivateKeyParameters key, String curve, byte[] message, boolean der) throws Exception {
        String hash = switch (curve) {
            case "P-384" -> "SHA-384";
            case "P-521" -> "SHA-512";
            default -> "SHA-256";
        };
        byte[] digest = MessageDigest.getInstance(hash).digest(message);
        ECDSASigner signer = new ECDSASigner();
        signer.init(true, new ParametersWithRandom(key, RANDOM));
        BigInteger[] rs = signer.generateSignature(digest);
        if (der) return new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[] {new ASN1Integer(rs[0]), new ASN1Integer(rs[1])}).getEncoded();
        int size = fieldSize(curve);
        byte[] out = new byte[2 * size];
        System.arraycopy(fixed(rs[0], size), 0, out, 0, size);
        System.arraycopy(fixed(rs[1], size), 0, out, size, size);
        return out;
    }

    private static boolean composite(String alg, byte[] pub, byte[] input, byte[] signature) throws Exception {
        Composite composite = COMPOSITES.get(alg);
        MlDsa mlDsa = ML_DSA.get(composite.mlDsa);
        if (pub.length <= mlDsa.publicKey || signature.length <= mlDsa.signature) return false;
        byte[] mlPub = Arrays.copyOfRange(pub, 0, mlDsa.publicKey);
        byte[] tradPub = Arrays.copyOfRange(pub, mlDsa.publicKey, pub.length);
        byte[] mlSig = Arrays.copyOfRange(signature, 0, mlDsa.signature);
        byte[] tradSig = Arrays.copyOfRange(signature, mlDsa.signature, signature.length);
        byte[] message = compositeMessage(alg, input);
        boolean traditional = composite.traditional.startsWith("Ed")
                ? eddsa(composite.traditional, tradPub, message, tradSig)
                : compositeEcdsa(composite.traditional, tradPub, message, tradSig);
        boolean post = verifyMlDsa(composite.mlDsa, mlPub, composite.label.getBytes(StandardCharsets.US_ASCII), message, mlSig);
        return traditional && post;
    }

    // -07 (RFC 10073): 0x04||x||y and a DER Ecdsa-Sig-Value. -03: x||y and r||s.
    private static boolean compositeEcdsa(String crv, byte[] pub, byte[] message, byte[] signature) throws Exception {
        int size = fieldSize(crv);
        byte[] x;
        byte[] y;
        if (pub.length == 2 * size) {
            x = Arrays.copyOfRange(pub, 0, size);
            y = Arrays.copyOfRange(pub, size, 2 * size);
        } else if (pub.length == 2 * size + 1 && pub[0] == 0x04) {
            x = Arrays.copyOfRange(pub, 1, size + 1);
            y = Arrays.copyOfRange(pub, size + 1, 2 * size + 1);
        } else {
            return false;
        }
        if (signature.length < 8 || signature.length > 2 * size + 8) return false;
        String hash = "P-384".equals(crv) ? "SHA-384" : "SHA-256";
        boolean der = signature[0] == 0x30 && (signature[1] & 0xff) == signature.length - 2;
        if (der && ecdsaDer(crv, x, y, hash, message, signature)) return true;
        return signature.length == 2 * size && ecdsaRaw(crv, x, y, hash, message, signature);
    }

    private static boolean ecdsaRaw(String crv, byte[] x, byte[] y, String hash, byte[] input, byte[] signature) throws Exception {
        int size = fieldSize(crv);
        if (x.length != size || y.length != size || signature.length != 2 * size) return false;
        X9ECParameters curve = CustomNamedCurves.getByName(curveName(crv));
        BigInteger bx = new BigInteger(1, x);
        BigInteger by = new BigInteger(1, y);
        // Throws when the point is not on the curve.
        org.bouncycastle.math.ec.ECPoint point = curve.getCurve().validatePoint(bx, by);
        if ("secp256k1".equals(crv)) {
            ECDSASigner signer = new ECDSASigner();
            signer.init(false, new ECPublicKeyParameters(point, new ECDomainParameters(curve)));
            byte[] digest = MessageDigest.getInstance(hash).digest(input);
            return signer.verifySignature(digest,
                    new BigInteger(1, Arrays.copyOfRange(signature, 0, size)),
                    new BigInteger(1, Arrays.copyOfRange(signature, size, 2 * size)));
        }
        Signature verifier = Signature.getInstance(hash.replace("-", "") + "withECDSAinP1363Format");
        verifier.initVerify(ecKey(crv, bx, by));
        verifier.update(input);
        return verifier.verify(signature);
    }

    private static boolean ecdsaDer(String crv, byte[] x, byte[] y, String hash, byte[] input, byte[] signature) {
        try {
            BigInteger bx = new BigInteger(1, x);
            BigInteger by = new BigInteger(1, y);
            CustomNamedCurves.getByName(curveName(crv)).getCurve().validatePoint(bx, by);
            Signature verifier = Signature.getInstance(hash.replace("-", "") + "withECDSA");
            verifier.initVerify(ecKey(crv, bx, by));
            verifier.update(input);
            return verifier.verify(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static PublicKey ecKey(String crv, BigInteger x, BigInteger y) throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec(curveName(crv)));
        ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), spec));
    }

    // PureEdDSA (RFC 8032): Ed25519, or Ed448 with an empty context.
    private static boolean eddsa(String crv, byte[] x, byte[] message, byte[] signature) throws Exception {
        byte[] prefix;
        int signatureLength;
        if ("Ed25519".equals(crv) && x.length == 32) {
            prefix = ED25519_SPKI;
            signatureLength = 64;
        } else if ("Ed448".equals(crv) && x.length == 57) {
            prefix = ED448_SPKI;
            signatureLength = 114;
        } else {
            return false;
        }
        if (signature.length != signatureLength) return false;
        byte[] spki = Arrays.copyOf(prefix, prefix.length + x.length);
        System.arraycopy(x, 0, spki, prefix.length, x.length);
        PublicKey key = KeyFactory.getInstance(crv).generatePublic(new X509EncodedKeySpec(spki));
        Signature verifier = Signature.getInstance(crv);
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(signature);
    }

    private static byte[] preHash(String name, byte[] input) {
        try {
            if ("SHAKE256".equals(name)) {
                SHAKEDigest shake = new SHAKEDigest(256);
                shake.update(input, 0, input.length);
                byte[] out = new byte[64];
                shake.doFinal(out, 0, out.length);
                return out;
            }
            return MessageDigest.getInstance(name).digest(input);
        } catch (java.security.NoSuchAlgorithmException err) {
            Caught.error(err);
            throw new IllegalStateException(name + " is not available", err);
        }
    }

    private static int fieldSize(String crv) {
        return switch (crv == null ? "" : crv) {
            case "P-256", "secp256k1" -> 32;
            case "P-384" -> 48;
            case "P-521" -> 66;
            default -> throw new IllegalArgumentException("the curve " + crv + " is not supported");
        };
    }

    private static byte[] fixed(BigInteger value, int size) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[size];
        int copy = Math.min(raw.length, size);
        System.arraycopy(raw, raw.length - copy, out, size - copy, copy);
        return out;
    }

    private static String curveName(String crv) {
        return switch (crv) {
            case "P-256" -> "secp256r1";
            case "P-384" -> "secp384r1";
            case "P-521" -> "secp521r1";
            case "secp256k1" -> "secp256k1";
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
