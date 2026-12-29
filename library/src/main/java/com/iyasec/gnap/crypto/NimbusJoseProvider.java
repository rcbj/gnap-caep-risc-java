// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;

import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The {@link Provider#STANDARD} provider: Nimbus JOSE+JWT's RSASSA (RS*, PS*) and ECDSA (ES256,
 * ES384, ES512) signers and verifiers on the JDK. Stateless and thread-safe; every call makes a
 * new Nimbus object.
 */
public final class NimbusJoseProvider implements JoseProvider {
    /** The one instance. */
    public static final NimbusJoseProvider INSTANCE = new NimbusJoseProvider();

    private static final DefaultJWSVerifierFactory VERIFIERS = new DefaultJWSVerifierFactory();

    private NimbusJoseProvider() {}

    @Override
    public Provider provider() {
        return Provider.STANDARD;
    }

    @Override
    public PublicKey publicKey(Map<String, ?> jwk, String alg) throws JOSEException {
        try {
            String kty = String.valueOf(jwk.get("kty"));
            if ("RSA".equals(kty)) return RSAKey.parse(minimal(jwk, "n", "e")).toRSAPublicKey();
            if ("EC".equals(kty)) return ECKey.parse(minimal(jwk, "crv", "x", "y")).toECPublicKey();
        } catch (java.text.ParseException err) {
            throw new JOSEException("the " + alg + " key cannot be read: " + err.getMessage(), err);
        }
        throw new JOSEException("a " + jwk.get("kty") + " key is not a key Nimbus verifies " + alg + " with here");
    }

    @Override
    public JWSVerifier verifier(JWSAlgorithm alg, PublicKey key) throws JOSEException {
        return VERIFIERS.createJWSVerifier(new JWSHeader(alg), key);
    }

    @Override
    public JWSSigner signer(SigningMaterial key, String alg) throws JOSEException {
        if (key.jdkKey() == null) throw new JOSEException("the key has no JDK form for " + alg);
        if (alg.startsWith("RS") || alg.startsWith("PS")) return new RSASSASigner(key.jdkKey());
        if (key.jdkKey() instanceof ECPrivateKey ec) return new ECDSASigner(ec);
        throw new JOSEException("the key does not sign " + alg);
    }

    // Only the public members: Nimbus checks use, key_ops and x5c against each other, which
    // this library's own key selection already did (JwsAlgorithms.keyFits).
    private static Map<String, Object> minimal(Map<String, ?> jwk, String... names) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kty", jwk.get("kty"));
        for (String name : List.of(names)) out.put(name, jwk.get(name));
        return out;
    }
}
