// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;

import java.security.PrivateKey;

/**
 * A signing key as both providers need it. {@code com.iyasec.gnap.SignerKey} makes it.
 *
 * @param jdkKey the JDK private key, for the algorithms Nimbus signs (RSA, NIST EC); null otherwise
 * @param key the Bouncy Castle private key; for a composite, its ML-DSA half
 * @param traditional a composite's traditional half, or null
 * @param curve the EC or OKP curve, or the AKP {@code alg}
 * @param draft03 a composite in the -03 ECDSA layout ({@code x||y}, {@code r||s}) instead of -07
 */
public record SigningMaterial(PrivateKey jdkKey, AsymmetricKeyParameter key, AsymmetricKeyParameter traditional,
                              String curve, boolean draft03) {}
