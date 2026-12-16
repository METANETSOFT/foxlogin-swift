# Vendored: mldsa-native (ML-DSA-44, portable C)

Origin: [mldsa-native](https://github.com/pq-code-package/mldsa-native) **v2.1.0** (release of
2026-11-26, commit `c9999d7`), from the Post-Quantum Cryptography Alliance's pq-code-package
(Linux Foundation). License: Apache-2.0 OR ISC OR MIT — see `LICENSE` in this folder (copied
unchanged; every source file keeps its SPDX line).

Copied: the library folder `mldsa/` (`mldsa_native.c`, `mldsa_native.h`,
`mldsa_native_config.h`, `src/`) without the optional native backends (`src/native/`,
`src/fips202/native/`) and `mldsa_native_asm.S`. No file was edited.

Fox Login's build (`../foxlogin_mldsa44.c`) compiles `mldsa_native.c` as one unit with
ML-DSA-44, all upstream functions `static`, and no randomized API (no `randombytes()` needed),
and exports three functions (`../include/foxlogin_mldsa44.h`): pure ML-DSA-44 verification with
an empty context, and for the tests only, key generation from a seed and deterministic signing.

Why vendored: CryptoKit (iOS 26 / macOS 26) and swift-crypto offer ML-DSA-65 and ML-DSA-87 but
not ML-DSA-44, and Fox Login SDKs do not depend on less established packages. Checked with the
RFC 9964 ML-DSA-44 example the other SDKs use, the example's seed-to-key derivation, and a
signature made by BouncyCastle 1.87 (`Tests/FoxLoginTests/TokenVerifierTests.swift`).

To update: copy the same files from a newer release and run `swift test`.
