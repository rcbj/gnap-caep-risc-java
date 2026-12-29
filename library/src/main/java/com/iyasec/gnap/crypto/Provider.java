// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

/**
 * Who signs or verifies an algorithm: the standard JOSE library (Nimbus JOSE+JWT) or this
 * library's own implementation, kept for what no released Nimbus version supports yet.
 */
public enum Provider {
    /** Nimbus JOSE+JWT ({@link NimbusJoseProvider}). */
    STANDARD,
    /** This library's own code on Bouncy Castle's lightweight API and the JDK ({@link IyaJoseProvider}). */
    IYA
}
