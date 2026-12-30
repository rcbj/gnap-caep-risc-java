// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The one place a JWS algorithm's provider is chosen.
 *
 * <p>Every JWS algorithm this library signs or verifies has one row. A {@link Provider#STANDARD}
 * row is signed and verified by Nimbus JOSE+JWT; a {@link Provider#IYA} row by
 * {@link IyaJoseProvider}, this library's own code, because no released Nimbus version supports
 * it the way this library needs. Each IYA row names the release expected to add it
 * ({@link Row#expectedIn}); moving it is a change to its provider here, once that release passes
 * the interop vectors ({@code SignatureVectorsTest}, {@code SigningAlgorithmsTest}).
 *
 * <p>This library sends and accepts no JWE, so the table has JWS rows only.
 */
public final class AlgorithmTable {
    /**
     * One algorithm.
     *
     * @param alg the JWS {@code alg} name
     * @param kind what it is
     * @param provider who signs and verifies it
     * @param expectedIn for an IYA row, the Nimbus release expected to add it, or why none is; null for STANDARD
     */
    public record Row(String alg, String kind, Provider provider, String expectedIn) {}

    private static final String NIMBUS_11 = "nimbus-jose-jwt 11.0 (ML-DSA and AKP keys; unreleased)";
    private static final String NO_TINK = "none announced: Nimbus signs and verifies EdDSA only through Google Tink,"
            + " which this library does not add, and has no Ed448 signing";
    private static final String NO_SECP256K1 = "none announced: Nimbus verifies ES256K only through a JCA provider for"
            + " secp256k1, which the JDK dropped and this library does not register";
    private static final String NO_SLH_DSA = "none announced (SLH-DSA is a JOSE draft name)";
    private static final String NO_COMPOSITE = "none announced (draft-ietf-jose-pq-composite-sigs)";

    /** Every row, in the order of {@code docs/algorithms.md}. */
    public static final List<Row> ROWS = List.of(
            new Row("RS256", "RSASSA-PKCS1-v1_5, SHA-256", Provider.STANDARD, null),
            new Row("RS384", "RSASSA-PKCS1-v1_5, SHA-384", Provider.STANDARD, null),
            new Row("RS512", "RSASSA-PKCS1-v1_5, SHA-512", Provider.STANDARD, null),
            new Row("PS256", "RSASSA-PSS, SHA-256", Provider.STANDARD, null),
            new Row("PS384", "RSASSA-PSS, SHA-384", Provider.STANDARD, null),
            new Row("PS512", "RSASSA-PSS, SHA-512", Provider.STANDARD, null),
            new Row("ES256", "ECDSA P-256, SHA-256", Provider.STANDARD, null),
            new Row("ES384", "ECDSA P-384, SHA-384", Provider.STANDARD, null),
            new Row("ES512", "ECDSA P-521, SHA-512", Provider.STANDARD, null),
            new Row("ES256K", "ECDSA secp256k1, SHA-256", Provider.IYA, NO_SECP256K1),
            new Row("EdDSA", "EdDSA, Ed25519 and Ed448", Provider.IYA, NO_TINK),
            new Row("Ed25519", "EdDSA Ed25519 (RFC 9864)", Provider.IYA, NO_TINK),
            new Row("ML-DSA-44", "ML-DSA (FIPS 204)", Provider.IYA, NIMBUS_11),
            new Row("ML-DSA-65", "ML-DSA (FIPS 204)", Provider.IYA, NIMBUS_11),
            new Row("ML-DSA-87", "ML-DSA (FIPS 204)", Provider.IYA, NIMBUS_11),
            new Row("SLH-DSA-SHA2-128s", "SLH-DSA (FIPS 205)", Provider.IYA, NO_SLH_DSA),
            new Row("SLH-DSA-SHAKE-128s", "SLH-DSA (FIPS 205)", Provider.IYA, NO_SLH_DSA),
            new Row("ML-DSA-44-ES256", "Composite ML-DSA-44 + ECDSA P-256", Provider.IYA, NO_COMPOSITE),
            new Row("ML-DSA-65-ES256", "Composite ML-DSA-65 + ECDSA P-256", Provider.IYA, NO_COMPOSITE),
            new Row("ML-DSA-65-ES384", "Composite ML-DSA-65 + ECDSA P-384", Provider.IYA, NO_COMPOSITE),
            new Row("ML-DSA-87-ES384", "Composite ML-DSA-87 + ECDSA P-384", Provider.IYA, NO_COMPOSITE),
            new Row("ML-DSA-44-Ed25519", "Composite ML-DSA-44 + Ed25519", Provider.IYA, NO_COMPOSITE),
            new Row("ML-DSA-65-Ed25519", "Composite ML-DSA-65 + Ed25519", Provider.IYA, NO_COMPOSITE),
            new Row("ML-DSA-87-Ed448", "Composite ML-DSA-87 + Ed448", Provider.IYA, NO_COMPOSITE));

    private static final Map<String, Row> BY_ALG;

    static {
        Map<String, Row> byAlg = new LinkedHashMap<>();
        for (Row row : ROWS) byAlg.put(row.alg(), row);
        BY_ALG = java.util.Collections.unmodifiableMap(byAlg);
    }

    private AlgorithmTable() {}

    /** @return the algorithm's row, or null for an algorithm this library neither signs nor verifies */
    public static Row row(String alg) {
        return alg == null ? null : BY_ALG.get(alg);
    }

    /** @return the algorithm's provider, or null for an algorithm with no row */
    public static Provider provider(String alg) {
        Row row = row(alg);
        return row == null ? null : row.provider();
    }

    /** @return the provider implementation for an algorithm with a row */
    public static JoseProvider implementation(String alg) {
        Provider provider = provider(alg);
        if (provider == null) throw new IllegalArgumentException(alg + " has no row in the algorithm table");
        return provider == Provider.STANDARD ? NimbusJoseProvider.INSTANCE : IyaJoseProvider.INSTANCE;
    }
}
