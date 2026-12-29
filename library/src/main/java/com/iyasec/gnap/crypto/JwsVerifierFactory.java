// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.jca.JCAContext;

import java.security.Key;
import java.security.PublicKey;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Nimbus's {@link com.nimbusds.jose.proc.JWSVerifierFactory} over the {@link AlgorithmTable}:
 * a {@link Provider#STANDARD} algorithm gets Nimbus's own verifier, a {@link Provider#IYA}
 * one gets {@link IyaJoseProvider}'s. It is the extension point by which this library's
 * post-quantum and composite verifiers plug into Nimbus (a {@code DefaultJWTProcessor} or
 * {@code JWSObject.verify} takes them like any other). Immutable and thread-safe.
 */
public final class JwsVerifierFactory implements com.nimbusds.jose.proc.JWSVerifierFactory {
    /** The one instance. */
    public static final JwsVerifierFactory INSTANCE = new JwsVerifierFactory();

    private static final Set<JWSAlgorithm> SUPPORTED;

    static {
        Set<JWSAlgorithm> algs = new LinkedHashSet<>();
        for (AlgorithmTable.Row row : AlgorithmTable.ROWS) algs.add(JWSAlgorithm.parse(row.alg()));
        SUPPORTED = Collections.unmodifiableSet(algs);
    }

    private JwsVerifierFactory() {}

    @Override
    public JWSVerifier createJWSVerifier(JWSHeader header, Key key) throws JOSEException {
        String alg = header.getAlgorithm().getName();
        if (AlgorithmTable.row(alg) == null) throw new JOSEException(alg + " is not an algorithm this library verifies");
        if (!(key instanceof PublicKey publicKey)) throw new JOSEException("a JWS is verified with a public key");
        fits(alg, publicKey);
        return new Pinned(header.getAlgorithm(), AlgorithmTable.implementation(alg).verifier(header.getAlgorithm(), publicKey));
    }

    /** A verifier that verifies only the algorithm it was made for (Nimbus's verify any of a family). */
    private static final class Pinned implements JWSVerifier {
        private final JWSAlgorithm alg;
        private final JWSVerifier inner;

        Pinned(JWSAlgorithm alg, JWSVerifier inner) {
            this.alg = alg;
            this.inner = inner;
        }

        @Override
        public boolean verify(JWSHeader header, byte[] signingInput, com.nimbusds.jose.util.Base64URL signature) throws JOSEException {
            return alg.equals(header.getAlgorithm()) && inner.verify(header, signingInput, signature);
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return Set.of(alg);
        }

        @Override
        public JCAContext getJCAContext() {
            return inner.getJCAContext();
        }
    }

    // The library's key policy, here as well as in JwsAlgorithms, so that a caller of this
    // factory gets no verifier for a key the algorithm may not use: a JWK must fit the
    // algorithm (JwsAlgorithms.keyFits), an RSA key needs JwsAlgorithms.MIN_RSA_BITS, an EC key
    // must be on the algorithm's curve (Nimbus's ECDSAVerifier checks that), and an EdDSA key
    // verifies EdDSA and Ed25519 only.
    private static void fits(String alg, PublicKey key) throws JOSEException {
        if (key instanceof JwkPublicKey jwk) {
            if (!com.iyasec.gnap.JwsAlgorithms.keyFits(jwk.jwk(), alg)) {
                throw new JOSEException("the " + jwk.getAlgorithm() + " key does not fit " + alg);
            }
            return;
        }
        if (key instanceof java.security.interfaces.RSAPublicKey rsa) {
            if (!"RSA".equals(com.iyasec.gnap.JwsAlgorithms.keyType(alg))) throw new JOSEException("an RSA key does not fit " + alg);
            if (rsa.getModulus().bitLength() < com.iyasec.gnap.JwsAlgorithms.MIN_RSA_BITS) {
                throw new JOSEException("the RSA key is " + rsa.getModulus().bitLength() + " bits; at least "
                        + com.iyasec.gnap.JwsAlgorithms.MIN_RSA_BITS + " are required");
            }
            return;
        }
        if (key instanceof java.security.interfaces.ECPublicKey) {
            if (!"EC".equals(com.iyasec.gnap.JwsAlgorithms.keyType(alg))) throw new JOSEException("an EC key does not fit " + alg);
            return;
        }
        if (key instanceof java.security.interfaces.EdECPublicKey) {
            if (!"EdDSA".equals(alg) && !"Ed25519".equals(alg)) throw new JOSEException("an EdDSA key does not fit " + alg);
            return;
        }
        throw new JOSEException("a " + key.getAlgorithm() + " key is not one this library verifies with");
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return SUPPORTED;
    }

    @Override
    public JCAContext getJCAContext() {
        // The verifiers made here use the JDK's default providers and Bouncy Castle's
        // lightweight API; nothing reads a provider from this context.
        return new JCAContext();
    }
}
