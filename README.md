# Final Identity Plan v1 - Core Reference Implementation

Website: [finalidentityplan.org](https://finalidentityplan.org)

This directory is the self-contained core reference implementation of the
Final Identity Plan. It implements only the core protocol: mnemonic, key
derivation, four SLH-DSA variants, certificate, active signatures, and
challenge-response.

Trust-store integration is outside this library.

## Build and test

```sh
git clone --recursive https://github.com/finalidentityplan/v1-core-reference-implementation
# existing clone:
git submodule update --init

make                # libfip1.a
make test           # API self-test + deterministic K=0 vectors
make check-vectors  # diff this build's vector against v1-core-spec
make embed          # regenerate tests/fip1_vectors.h from the submodule
make sanitize       # ASan + UBSan
```

Requirements: C11 compiler, POSIX random source (`getrandom` or `/dev/urandom`).

## Public API

The only public header is [`include/fip1.h`](include/fip1.h). It exposes 17
functions:

- identity: create, import/export entropy, import/export mnemonic, destroy,
  sign, respond;
- certificate: create, import, export, get info, metadata count/at, verify
  signature, verify challenge, destroy.

The normative specification, API manual, and test vectors live in the separate
spec repository:

https://github.com/finalidentityplan/v1-core-spec

That repository is consumed as a git submodule at `spec/core-spec`, pinned by
commit. The normative test vector is therefore **not copied** here: this
implementation embeds it into `tests/fip1_vectors.h` at build time and
`make check-vectors` proves that this build reproduces it byte for byte.

## Layout

```text
include/fip1.h          public API
internal/fip1_internal.h private structures and test hooks
src/fip1.c              API + protocol composition
backend/slhdsa/         four SLH-DSA backends (copied, self-contained)
backend/id/            44-word mnemonic codec backend
backend/slh_kdf.c       four-slot KDF
backend/secure_mem.c    best-effort wipe/locking helpers
tests/                  API and vector tests
spec/core-spec/         v1-core-spec submodule (normative vector)
```

## Fixed decisions

- H remains the 128-byte certificate hash/index:
  `H = MultiHash("FIP01CRT" || Z)`.
- No I and no optional C are introduced.
- D uses plain Skein for `PRF_msg`, not HMAC-Skein.
- Certificate H is not signed; active and challenge signatures cover the
  data/domain message, and the package H is matched against the certificate.
- Public API uses `fip1_`; domain strings remain `FIP01CRT`, `FIP01SIG`,
  `FIP01CHA`.

## Security notes

- The identity object holds the root secret and all four secret keys. It is
  wiped on destroy, but caller-provided entropy/mnemonic buffers remain the
  caller's responsibility.
- A certificate is not self-authenticating. H is an index, not an
  authentication tag. Registration or an independent trusted channel is still
  required.
- Certificate validity enforcement and challenge nonce replay management are
  outside this library.
- This implementation has no formal security proof and has not been audited.

## License

Copyright 2026 Final Identity Plan contributors.

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE)
and [NOTICE](NOTICE).
