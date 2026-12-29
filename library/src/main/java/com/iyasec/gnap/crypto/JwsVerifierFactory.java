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
        return AlgorithmTable.implementation(alg).verifier(header.getAlgorithm(), publicKey);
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
