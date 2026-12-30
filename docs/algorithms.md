---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

`JwsAlgorithms` verifies every signature iya-sts can put on what this library receives: the Security Event Tokens of the Shared Signals stream (`SignalsReceiver`) and the `id_token` assertion in a GNAP subject. Both go through `Jws.verify` (`com.iyasec.gnap.ssf.Jws`), which accepts exactly the algorithms in `JwsAlgorithms.ASYMMETRIC`:

| Algorithm | Kind | Verified on | Provider | Notes |
|---|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID token assertion | Nimbus | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID token assertion | Nimbus | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID token assertion | Nimbus | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID token assertion | Nimbus | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID token assertion | Nimbus | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID token assertion | Nimbus | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID token assertion | Nimbus | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID token assertion | Nimbus | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID token assertion | Nimbus | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID token assertion | iya | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | SETs, ID token assertion | iya | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | SETs, ID token assertion | iya | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | iya | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | iya | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | iya | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | iya | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | iya | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID token assertion | iya | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID token assertion | iya | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID token assertion | iya | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID token assertion | iya | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID token assertion | iya | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID token assertion | iya | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID token assertion | iya | `AKP` key; -03 name (dropped in -07) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key that fits is tried. A key must fit the algorithm (`JwsAlgorithms.keyFits`): its `kty`, an `EC` key's `crv`, an `OKP` key's `crv`, an `AKP` key's `alg`, and a key's own `alg` and `use`, when present, must agree. An RSA key under 2048 bits never verifies. The SET receiver fetches the JWKS once more when no key fits or none verifies.
- **Refused:** `none`, `HS256`/`HS384`/`HS512` and every other name not in the table, and a header with `crit`.
- **Provider:** one table, `com.iyasec.gnap.crypto.AlgorithmTable`, names who verifies and signs each algorithm, and the column above is read from it (`AlgorithmTableTest` fails when they differ). **Nimbus** is [Nimbus JOSE+JWT](https://connect2id.com/products/nimbus-jose-jwt) 10.11.1 (Apache 2.0): `Jws.verify` has Nimbus parse the JWS (`JWSObject`) and verify it with the verifier `JwsVerifierFactory` (a Nimbus `JWSVerifierFactory`) makes for the algorithm, and RSA and ECDSA on the NIST curves are Nimbus's `RSASSAVerifier` and `ECDSAVerifier` on the JDK. **iya** is this library's own code (`IyaJoseProvider`), plugged into Nimbus as a `JWSVerifier` and `JWSSigner`, for what no released Nimbus version supports the way this library needs: ML-DSA and AKP keys are in the unreleased Nimbus 11.0; SLH-DSA and the composites are drafts no release has announced; Nimbus signs and verifies EdDSA only through Google Tink, which this library does not add, and has no Ed448; and it verifies `ES256K` only through a JCA provider for secp256k1, which the JDK dropped and this library does not register. Each `iya` row records the release expected to move it, so moving one is a change to that row once the vectors pass on Nimbus. The policy stays above both providers and is unchanged: the allow-list, the key fit, the RSA minimum, the `crit` refusal and the key chosen by `kid` from the published JWKS only.
- **Runtime:** the iya algorithms run on Bouncy Castle's lightweight API, `org.bouncycastle:bcprov-jdk18on` 1.87 (Bouncy Castle Licence, MIT-style), and on the JDK (EdDSA), so no security provider is registered: the JDK no longer has secp256k1, has ML-DSA only from JDK 24 and without the context string the composites need, and has no SLH-DSA. The bytecode is Java 17, so the library runs on Java 17 or later; the test image is `maven:3.10.2-eclipse-temurin-27`.
- **Interop:** `SignatureVectorsTest` runs every vector in `library/src/test/resources/sig-interop-vectors` (made by iya-sts's own signer) through `Jws.verify`: every valid one verifies, every invalid one is refused, and `everyListedAlgorithmHasAPassingVector` fails if an algorithm in `JwsAlgorithms.ASYMMETRIC` has no passing vector. iya-sts never signs a JWS with the name `Ed25519`, so that row is proved with a key pair the test makes.

### Signed by the library

The library signs with one key: the client instance key (`privateKey`, with `certificate` for `mtls`), loaded by `Keys.load` through `SignerKey` and signed by `Keys.ClientKey.sign` (`SignerKey.sign`, by the provider `AlgorithmTable` names: Nimbus JOSE+JWT's `RSASSASigner` and `ECDSASigner` for RSA and ECDSA on the NIST curves, this library's own `IyaJoseProvider` on Bouncy Castle's lightweight API for `ES256K`, EdDSA, ML-DSA, SLH-DSA and the composites; no provider registered). `privateKey` is a PKCS#8 (or SEC 1 EC) PEM, or a private JWK (`RSA`, `EC`, `OKP`, `AKP`), as `file:`, `env:`, inline text or a JSON object. The algorithm follows from the key; `keyAlg` picks another one the key can make (an RSA key: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`) and is refused when the key cannot make it.

| Key | Algorithms | Default (no `keyAlg`) | iya-sts accepts it as a GNAP key proof |
|---|---|---|---|
| RSA, 2048 bits or more (an RSA key under 2048 bits is refused at load) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` | `RS256` | yes |
| EC P-256 / P-384 / P-521, named by its curve OID | `ES256` / `ES384` / `ES512` (raw `r \|\| s`) | the curve's | yes |
| EC secp256k1 | `ES256K` | `ES256K` | development mode; product mode only where the realm lists `ES256K` |
| Ed25519, Ed448 | `EdDSA` | `EdDSA` | yes |
| AKP ML-DSA | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | the key's `alg` | **no, pending [rcbj/iya-sts#2709](https://github.com/rcbj/iya-sts/issues/2709)** |
| AKP SLH-DSA | `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | the key's `alg` | **no, pending iya-sts#2709** |
| AKP composite (JWK only; -07 layout, -03 keys read too) | `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | the key's `alg` | **no, pending iya-sts#2709** |

The default stays `ES256`: the install script makes a P-256 key. An EC key on another curve (brainpool, explicit parameters) and an X25519/X448 key-agreement key are refused at load. The post-quantum algorithms are implemented and tested here; use them once iya-sts#2709 is fixed.

| What is signed | How | Config option |
|---|---|---|
| GNAP request proof, `httpsig` (HTTP Message Signatures, RFC 9421; `HttpSig.sign`) | Every algorithm above, by its JWS name (RFC 9421 section 3.3.7: the algorithm comes from the key material). The registered RFC 9421 names correspond for `ES256` (`ecdsa-p256-sha256`), `ES384` (`ecdsa-p384-sha384`), `RS256` (`rsa-v1_5-sha256`), `PS512` (`rsa-pss-sha512`) and `EdDSA` on Ed25519 (`ed25519`); the others (`ES512`, `PS256`, `ML-DSA-65`, ...) have no registered name and are identified by the JWK's `alg`, which iya-sts requires. No `alg` signature parameter is sent (iya-sts refuses one). Label `sig1`; covered components `"@method" "@target-uri"`, then `"content-digest"` (RFC 9530, `sha-256`) when the request has a body, then `"authorization"` when the request carries a token; parameters `created`, `nonce` (16 random bytes), `keyid` (the key's RFC 7638 thumbprint) and `tag="gnap"`. ECDSA signatures are raw `r \|\| s` | `keyProof` `httpsig` (the default when no `certificate` is given), `keyAlg` |
| GNAP request proof, `jwsd` (detached JWS, RFC 9635 §7.3.3; `Jwsd.detached`) | Every algorithm above. Header `typ` `gnap-binding-jwsd`, `alg`, `kid`, `htm`, `uri`, `created`, and `ath` (SHA-256 of the access token) when a token is sent; the payload is the base64url SHA-256 of the body, empty without one. Sent as `Detached-JWS` | `keyProof` `jwsd`, `keyAlg` |
| GNAP request proof, `mtls` (RFC 9635 §7.3.1) | The TLS client signature (JDK TLS stack, `Http`) with the same key: RSA, NIST EC or EdDSA only; a post-quantum or secp256k1 key is refused under `mtls` | `keyProof` `mtls` (the default when `certificate` is given) |
| Self-signed certificate (`X509Gen.createSelfSigned`, a helper the tests and demo use) | `SHA256withECDSA` on a new P-256 key; key usage `digitalSignature` only | none |
| Embedded PEP's RFC 7523 assertion and DPoP proofs (only with a `pep` section) | Signed by the optional `com.iyasec:iya-pep` package, not by this library: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more | `pep.assertionKey`; it must not be the client instance key ([docs/remote-pep.md](docs/remote-pep.md)) |

- The published `client.key.jwk` carries the key's `alg` and its thumbprint as `kid`, both of which iya-sts requires. A `cert` key (under `mtls`) has its algorithm derived by iya-sts from the certificate.
- The `jws` proof method (the request body as a compact JWS) is not implemented by this library; `keyProof` is `httpsig`, `jwsd` or `mtls`.
- The library signs no DPoP proof, no client assertion and no request object of its own: GNAP binds every request to the client instance key through the proof above.
- **Tests:** `CryptoProvidersTest` checks that every Nimbus signature verifies with the JDK alone (raw `r || s` for ECDSA, PSS salt = hash length), and signs and verifies Nimbus and iya algorithms from sixteen threads started together. `SigningAlgorithmsTest` signs an `httpsig` and a `jwsd` request with every algorithm `SignerKey.ALGORITHMS` names and verifies each with the library's own verifier (`JwsAlgorithms.verify`); it fails when an offered algorithm has no passing test. It also covers `keyAlg` (every RSA algorithm), the curve by OID, the RSA minimum, X25519/X448 and Ed448.
- **Interop with iya-sts:** with `OUTBOUND_ARTIFACTS=<dir>` the same test writes each signed request in iya-sts's harness format; iya-sts's own verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`, development and product mode) accepts all 26 classical requests (`ES256K` only in development mode) and refuses all 24 post-quantum ones, each marked `known_defect` iya-sts#2709. CI cannot run it.

## Encryption algorithms

This library performs no encryption or decryption. It sends and accepts no JWE, and it has no encryption key: GNAP grant and token responses reach it over TLS, unencrypted, so there is no ML-KEM, ECDH-ES or HPKE algorithm to offer and no HPKE suite is left out. TLS on the back channel is the JDK's (`javax.net.ssl`, `Http`); the library only supplies the trust anchors (`tlsCa`) and, under `mtls`, the client certificate.

**Other cryptography:** RFC 7638 JWK thumbprints (SHA-256) as the key's `kid`; the `mtls` key's SHA-256 certificate thumbprint; the RFC 9635 §4.2.3 interaction finish hash (SHA-256 of the two nonces, `interact_ref` and the grant endpoint; `Hashes.interactionHash`), compared in constant time (`MessageDigest.isEqual`), with each used hash refused a second time; the client finish nonce (24 bytes) and the `httpsig` nonce (16 bytes) from `java.security.SecureRandom`; RFC 9530 `Content-Digest` `sha-256`; `jwsd`'s `ath` (SHA-256).
