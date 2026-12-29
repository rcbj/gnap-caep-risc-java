// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;

import java.security.PublicKey;
import java.util.Map;

/**
 * What a JWS provider does for this library: import a public JWK, make a verifier, make a signer.
 *
 * <p>Both providers hand back Nimbus's own {@link JWSVerifier} and {@link JWSSigner}, so a
 * {@link com.nimbusds.jose.JWSObject} verifies and signs the same way whichever provider an
 * algorithm's row names ({@link AlgorithmTable}). The policy (which algorithms, which keys, the
 * RSA minimum) is the caller's and is applied before either provider is asked. This library
 * sends and accepts no JWE, so there is no decrypt operation.
 */
public interface JoseProvider {
    /** @return which provider this is */
    Provider provider();

    /**
     * Imports a public JWK for an algorithm whose row names this provider.
     *
     * @param jwk the public JWK, already checked to fit the algorithm
     * @param alg the JWS algorithm
     * @return the key: a JDK key for {@link Provider#STANDARD}, a {@link JwkPublicKey} for {@link Provider#IYA}
     * @throws JOSEException when the key cannot be read
     */
    PublicKey publicKey(Map<String, ?> jwk, String alg) throws JOSEException;

    /**
     * @param alg the JWS algorithm
     * @param key a key from {@link #publicKey}, or a JDK public key
     * @return a verifier for that algorithm and key
     * @throws JOSEException when the key does not fit the algorithm
     */
    JWSVerifier verifier(JWSAlgorithm alg, PublicKey key) throws JOSEException;

    /**
     * @param key the private key material
     * @param alg the JWS algorithm
     * @return a signer for that algorithm and key
     * @throws JOSEException when the key does not fit the algorithm
     */
    JWSSigner signer(SigningMaterial key, String alg) throws JOSEException;
}
