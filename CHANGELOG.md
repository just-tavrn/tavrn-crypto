# Changelog

Changes of `tavrn-crypto` (crates.io) and `@tavrn/crypto` (npm, the same code compiled to WebAssembly), newest
first. Both carry the same version; the tags of this repository are `vX.Y.Z`. The protocol behind the formats is
versioned separately in [tavrn-protocol](https://github.com/just-tavrn/tavrn-protocol/blob/main/CHANGELOG.md).

## Unreleased

Dependency updates with upstream security fixes. No API or format changes; the protocol test vectors pass natively
and in WebAssembly.

### Security

- curve25519-dalek 5.1.0 (from 5.0.0): scalar multiplication on the AVX-512 backend could give wrong results for an
  attacker-chosen point ([RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)). Tavrn's builds
  never selected that backend: 5.x selects it only when compiled with `avx512ifma`/`avx512vl` target features (or
  `--cfg curve25519_dalek_backend="avx512"`), which no Tavrn build sets, and 5.x comes in only through x25519-dalek 3
  (X-Wing), whose x-only X25519 the advisory names as unaffected. curve25519-dalek 4.1.3 (Ed25519, X25519 and
  `crypto_box` through ed25519-dalek 2, x25519-dalek 2 and crypto_box 0.9) has no fixed 4.x release; it compiles its
  AVX-512 code only on a nightly compiler, and the WebAssembly package never contains it.
- serde_json 1.0.157 (from 1.0.154): RawValue nesting-depth bypass and two other deserializer bugs
  ([RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649),
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650),
  [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659)).
- Known and temporarily excepted until 2027-02-28 (owner decision 2026-12-10): RUSTSEC-2026-0620 for curve25519-dalek 4.1.3 (reasons above), and
  [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387) for crypto-bigint 0.5.5, extended from
  2026-12-26 ([#24](https://github.com/just-tavrn/tavrn-crypto/issues/24)). Both come in through the OpenMLS 0.9
  crypto provider (and crypto_box 0.9); OpenMLS 0.10, which drops them, is still a release candidate.
- Development only: vite 7.3.8 (from 7.3.6, via vitest) for its dev-server advisories; vite is not part of the
  published package.

### Changed

- Dependency updates: sha2 0.11.3, zeroize 1.9.2, serde 1.0.230 and pin-project-lite 0.2.19 (the previous versions
  were yanked); the package's development dependencies vitest 5.1.2, @types/node 26.6.11 and vite 7.3.8 (now a
  direct development dependency, to keep the patched 7.x line).

## 0.1.2

The first npm release after 0.1.0: **0.1.1 exists only on crates.io** (its npm publication failed), so `@tavrn/crypto`
goes from 0.1.0 directly to 0.1.2. The code is identical to 0.1.1; see the [0.1.1 notes](#011) for the changes since
0.1.0. Only the release workflow changed:

- npm publishes through trusted publishing (OIDC, with provenance) instead of an npm token; the publish job checks
  that its npm supports it (11.5.1 or later).
- A rerun of the publish job skips a version that is already on crates.io or npm, so a partial publication can be
  completed.

## 0.1.1

A maintenance release: dependency updates with upstream security fixes. No API or format changes; the exported
device state of 0.1.0 imports unchanged.

### Security

- OpenMLS 0.9.2 (from 0.9.1): removed leaves no longer reappear when an external commit truncates and regrows the
  ratchet tree ([GHSA-94v4-rg25-x625](https://github.com/openmls/openmls/security/advisories/GHSA-94v4-rg25-x625));
  a rejected private message no longer advances the sender ratchet and blocks later messages from that sender
  ([GHSA-p276-g3f3-wwgh](https://github.com/openmls/openmls/security/advisories/GHSA-p276-g3f3-wwgh)).
- ctutils 0.4.8 (from 0.4.3): constant-time mask generation and `u128` comparisons
  ([RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385)).
- Known and temporarily excepted: [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387) (timing
  variability of crypto-bigint 0.5.5, which comes in only through the NIST curves of openmls_rust_crypto 0.6 and
  hpke-rs-rust-crypto 0.7). Tavrn uses only the MLS ciphersuite 0x0001 (X25519/Ed25519), so these curves only verify
  public data. No compatible fix is released yet; the exception expires on 2026-12-26
  ([#24](https://github.com/just-tavrn/tavrn-crypto/issues/24)).

### Changed

- Dependency updates: wasm-bindgen 0.2.130 and js-sys 0.3.107 (the WebAssembly package is rebuilt with them),
  serde_json 1.0.154, serde_json_canonicalizer 0.4.1, sha2 0.11.1, ml-kem 0.3.4 and further compatible patch
  releases; the package's development dependencies vitest 5.1.0 and @types/node 26.6.6.
- With wasm-bindgen 0.2.130 the WebAssembly module passes JavaScript values through an `externref` table (the
  reference-types feature, which every current browser and Node.js support), and the TypeScript declarations accept
  `Uint8Array | number[]` for the byte arguments that the generated code copies into the module, as that code already
  did at run time. The arguments that cross through wiped buffers still take only a `Uint8Array`.
- The protocol's test vectors at tavrn-protocol `79fd064` (whisper permissions and components).
- `build-wasm.sh` calls the wasm-bindgen CLI of the version in Cargo.lock by its path (a stale `wasm-bindgen` earlier
  on `PATH` is never used) and installs it into `$RUNNER_TEMP/tools` in GitHub Actions; the built package is the same.

## 0.1.0

First public release, published to crates.io and npm.

- **MLS client** on OpenMLS 0.9 (RFC 9420): key packages, groups, external joins and welcomes, two-phase commits,
  handshake processing in epoch order, rosters, the whole device state as one exportable byte string.
- **Delivery-service checks** for nodes: commits and GroupInfos validated against the public group state, without
  secrets.
- **Keys and identity**: the account master secret (key file, BIP-39 words), identity signing key, backup key,
  device storage keys and attestations; identity key rotation with continuity statements; safety numbers and the QR
  verification payload; device signatures on plaintext messages (RFC 8785).
- **Secret storage** under a recovery key or a passkey's WebAuthn PRF output.
- **Encrypted formats**: message content with a signed context (thread and reply), attachments, history backups,
  whiteboard scenes, voice frame keys.
- **Sealed boxes**: write-only webhooks into encrypted channels (strict inbox-key signatures) and history shares of
  format 2, sealed to the share key every device derives next to its device key.
- **Test vectors** of the protocol checked natively and through the WebAssembly package.

### Changed

- The MLS client keeps the groups it loaded (OpenMLS writes every change through to the storage, so the exported
  state stays the same): `has_group`, `current_epoch`, `roster`, `encrypt_content` and `decrypt_content` no longer
  parse the whole group from the storage on every call (100 members: `has_group` 359 µs → under 1 µs).
- `decrypt_content` with the attested key of the author device compares it with the device's leaf in the local group
  itself (`unknown_sender` on a mismatch, ENCRYPTION.md §3.3), so clients need one call per message instead of
  `hasGroup`, `roster` and `decryptContent`.
- `encrypt_content_with_epoch` (WebAssembly: `encryptContentWithEpoch`) returns the content with the epoch it was
  encrypted for; `encryptShare` takes the epoch from the encryption instead of decoding its own output again.
- `continuity_keys` (WebAssembly: `continuityKeys`): every key that leads to the current one through a continuity
  chain, verifying each statement at most once (one walk per key verified O(n²) statements).
- `import_state` loads every group once and refuses a state whose MLS values do not load with `state_malformed`;
  such a state used to import and then panic (a trap in WebAssembly) on first use of the group.
- `export_state` writes into a buffer of the exact size (no reallocation leaving partial copies behind).
- Secrets cross the WebAssembly boundary without plain copies in the module's memory: `importState`, the key inputs
  and the secret outputs (`exportState`, `toBytes`, `backupKey`, `exportEpochKey`, `exportVoiceKey`, …) go through
  buffers that are wiped, and a dropped client wipes its MLS storage.
- `CommitOutput`, `RosterEntry` and `EncryptedFile` copy their bytes once per property read (no clone inside the
  module first); the ciphertext of `encryptFile` is moved, not cloned and wiped.
- Whiteboard scene ids must be canonical ULIDs (first character at most `7`), as everywhere else.
- Redundant weak-key checks before strict Ed25519 verification removed (`verify_strict` refuses small-order keys).

### Security

- A member commit whose update path gives the committer's leaf another identity is refused by the delivery-service
  checks and by clients (a leaf never changes its identity).
- The delivery-service checks refuse a commit after which two leaves share a signature key (an external rejoin must
  replace the device's old leaf).
- `CommitSummary::removed_leaves` reports the signature key of every removed leaf, so a node can tell a leaf whose
  key does not match the device it names.
- `Client::remove_leaves` (WebAssembly: `removeLeaves`) removes leaves by identity and signature key, so a client
  can remove exactly the leaf whose key does not match the device it names, also when the genuine leaf is present.
- `Client::remove_members` refuses an identity that names several leaves (`invalid_input`): such leaves are removed
  by key with `remove_leaves`.
- The crates.io and npm tokens and the provenance permission live only in a publish job of a protected `release`
  environment, which installs and builds nothing and publishes the packages the credential-free build job tested.
- The release workflow no longer pushes tags; only organization owners create release tags.
- The publication check prints only file and line of a private match, never the matching text.

