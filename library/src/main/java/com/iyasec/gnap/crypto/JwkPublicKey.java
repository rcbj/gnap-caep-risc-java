// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import java.security.PublicKey;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A public JWK the JDK cannot hold (AKP, OKP on Ed448, EC on secp256k1), carried as a
 * {@link PublicKey} so it goes through Nimbus's {@link com.nimbusds.jose.proc.JWSVerifierFactory}
 * like any other key. Only {@link IyaJoseProvider} reads it.
 */
public final class JwkPublicKey implements PublicKey {
    private static final long serialVersionUID = 1L;

    private final Map<String, Object> jwk;

    /** @param jwk the public JWK; it is copied */
    public JwkPublicKey(Map<String, ?> jwk) {
        this.jwk = Collections.unmodifiableMap(new LinkedHashMap<>(jwk));
    }

    /** @return the public JWK */
    public Map<String, Object> jwk() {
        return jwk;
    }

    @Override
    public String getAlgorithm() {
        return String.valueOf(jwk.get("kty"));
    }

    @Override
    public String getFormat() {
        return "JWK";
    }

    @Override
    public byte[] getEncoded() {
        return null;
    }
}
