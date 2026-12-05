# PE-18 evidence: ed25519-dalek 3.0.0 migration with zeroize

Root-workspace comparison of base `92b68f85d7a1ccd1718ca6548a6c44b135869c5c` and migration commit `9d2117148d440aaaef377fad153cd1830bfc8357`. The comparison harnesses ran only in disposable trees outside this checkout and are not committed. This directory records outputs, inventories, the lockfile diff, and the resolved-feature table.

Verify file integrity with `sha256sum -c SHA256SUMS` from this directory.

## Identity

| Item | Value |
|---|---|
| Base commit | `92b68f85d7a1ccd1718ca6548a6c44b135869c5c` |
| Comparison head | `9d2117148d440aaaef377fad153cd1830bfc8357` |
| Base `Cargo.lock` sha256 | `0451d1c32515e22da3d4a289a1308e1e799647b3099288e2dbe13e78864cfcc4` |
| Head `Cargo.lock` sha256 | `cb2a69d381c894f993709e4f3f14cd54f92c9e3c53e4fe1af4793a11abaf830b` |
| Stable toolchain | rustc 1.100.1 (20ddd0171 2026-11-25), cargo 1.100.1 (3acc79c0c 2026-11-05) |
| MSRV toolchain | rustc 1.88.0 (6b00bc388 2025-06-23), cargo 1.88.0 (873a06493 2025-05-10) |
| Host | Linux x86_64 |
| Lock update | `cargo update -p ed25519-dalek --precise 3.0.0` only |

The evidence commit that adds this folder does not change crate sources, the root lock, or scripts. The comparison head above is the migration commit. Declared `rust-version` remains 1.88.

## Harnesses (not committed)

Copied only into disposable comparison trees, then removed with those trees.

| Name | Where it was copied | sha256 |
|---|---|---|
| `zz_pe18_bytes_compare.rs` | `crates/pask-wire/examples/` | `831c69d809863f6893b9edc6223a25d323864ad6cb20897f8532534e09e9cfdb` |
| `zz_pe18_cross_verify.rs` | `crates/pask-wire/examples/` | `cd5913980a0282988519b67bd58811872ba16e7d4a0bbc1a2d22b5ef04255ad4` |
| `zz_pe18_attest_compare.rs` | `crates/pask-attest/examples/` | `cea2ffb985a8aa845b2cc7903f1df828936179017fbaf15bebfd4ae6811658ef` |

Build commands, in each disposable tree:

```
cargo build --locked -p pask-wire --features alloc,es256 --example zz_pe18_bytes_compare
cargo build --locked -p pask-wire --features alloc,es256 --example zz_pe18_cross_verify
cargo build --locked -p pask-attest --example zz_pe18_attest_compare
```

The same three commands were repeated with `cargo +1.88.0` and a separate target directory.

## Fixed inputs

Bytes and cross-verification use the raw seed `17` repeated 32 times. The attestation harness and the receipt transparency-service key use the raw seed `7` repeated 32 times. The ES256 control uses the P-256 scalar `7` repeated 32 times. The raw cross-verification message is the UTF-8 string `PE-18 cross-verification fixed message`. Receipt and transparent-statement consumers use the pinned phase2 and phase3 fixture bytes already in the tree. No fixture or expected output was regenerated.

## Comparison result

| Proof | Stable 1.100.1 | Rust 1.88.0 |
|---|---|---|
| Bytes harness, 160 items | 160 of 160 identical, output sha256 `164a0bc139891e68c38258747255110659a5fbb15c56d1c600a0a32c8ba4b044` on both sides | same 160 lines, same sha256 |
| Attestation harness, 8 items | 8 of 8 identical, output sha256 `e964b24008b4ee5baaf126444d230c6aff831fc757ba7c7d2746258cf27654af` | same 8 lines, same sha256 |
| Cross-verification, both directions | 6 emitted files byte-identical; 12 of 12 checks true each way | same 6 files, same 12 of 12 checks true each way |
| Fixture inventory | 193 files, manifest sha256 `54c4045d13964429cb61316ca05d62f4d4e7b453a68e9cbb78861279a943b589` both sides | same files |
| Existing `evidence/` tree | 36 files, byte-identical | same files |

Differences: none. A recursive diff of the two disposable trees, ignoring `.git`, `target`, and the three harness copies, lists only the allowlisted migration files.

The fixture inventory is every tracked file under a `fixtures/` directory plus `crates/pask-wire/pask_67_independent_signed_vectors.json`. That set is 193 files on this tree. The earlier box note of 239 files used a set this run did not reconstruct. Equality of this inventory, plus the recursive tree diff, is the check that no fixture or expected output changed.

## Resolved features

`cargo tree --locked -e features -i ed25519-dalek`, once with `--edges normal,build` and once with `--edges normal,build,dev`, for every configuration in the section 7 matrix. Full table: `results/resolved-features.tsv`.

On this head, `zeroize` is on wherever ed25519-dalek is compiled. `pask-wire` with no default features, and `pask-wire` with default features, have no ed25519-dalek in the normal/build graph. It appears there only through the dev-dependency, and that copy has `zeroize` on.

## Locked checks on the comparison head

All commands used `--locked` on Linux x86_64. macOS and Windows were not run here. CI runs those.

| Check | Stable 1.100.1 | Rust 1.88.0 |
|---|---|---|
| `cargo fmt --all -- --check` | pass | NOT_RUN on 1.88.0 |
| `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` | pass | NOT_RUN on 1.88.0 |
| `cargo build --locked --workspace --all-features` | pass | covered by `cargo +1.88.0 check --locked --workspace --all-targets --all-features`, pass |
| `cargo test --locked --workspace` | 751 passed, 0 failed, 2 ignored | 751 passed, 0 failed, 2 ignored |
| `cargo test --locked --workspace --features es256` | 758 passed, 0 failed, 2 ignored | 758 passed, 0 failed, 2 ignored |
| `cargo test --locked --workspace --all-features` | 761 passed, 0 failed, 2 ignored | 761 passed, 0 failed, 2 ignored |
| Isolated feature checks (20) | 20 pass | not re-run |
| `python3 scripts/audit_evidence.py self-test` | pass, 33 of 33 (27 audit-fact, 6 provenance) | n/a |
| `python3 scripts/audit_evidence.py audit --evidence-dir audit-evidence` | pass, exit 0 | n/a |
| `bash scripts/license_guard.sh` | pass | n/a |
| `bash scripts/compliance_grep.sh` | pass | n/a |
| `bash scripts/revision_guard.sh` | pass | n/a |
| `bash scripts/name_guard.sh --self-test` | pass | n/a |
| `bash scripts/name_guard.sh --files` | pass on migration commit `9d2117148d440aaaef377fad153cd1830bfc8357` (485 tracked files, exit 0) before that commit was pushed. This evidence commit is scanned the same way before it is pushed. | n/a |

Audit tool: cargo-audit 0.22.2. Advisory database last-commit `7720381ba9643c278c87f0a39c94c5e129d1522d`, 1617 advisories, last-updated 2026-12-05T00:15:37+01:00. Vulnerabilities: count 0, empty list. `RUSTSEC-2026-0620` is absent. Three warnings remain: unsound `RUSTSEC-2026-0486` (rustix 1.1.4), unsound `RUSTSEC-2026-0386` (tokio 1.52.3), and yanked pin-project-lite 0.2.17. Head `Cargo.lock` sha256 recorded by the wrapper: `cb2a69d381c894f993709e4f3f14cd54f92c9e3c53e4fe1af4793a11abaf830b`.

Historical evidence-tool lockfiles, byte-identical to base:

| Path | sha256 |
|---|---|
| `evidence/issue-100/2026-09-28/tool/Cargo.lock` | `0e775c9204f6484258216ad5765c9a09df48a701e11571def1e9fcdd5fc5d50c` |
| `evidence/sev-snp-witness/2026-09-28/tool/Cargo.lock` | `381aaa7d5e632f08419186fa89958e4f2c58f9dd7d5f5e61645d712c353f05ef` |

Both still contain curve25519-dalek 4.1.3. This change is root-workspace remediation only.

## Lockfile packages

The root lock sha256 matches the expected precise-update result. Removed packages are block-buffer 0.10.4, const-oid 0.9.6, cpufeatures 0.2.17, crypto-common 0.1.6, der 0.7.10, digest 0.10.7, generic-array 0.14.9, sha2 0.10.9, signature 2.2.0, and version_check 0.9.5. curve25519-dalek is exactly 5.1.0 and is the only curve25519-dalek version in the root lock. Direct sha2 0.11.1, time 0.3.55, and p256 0.14.0 are unchanged. The diff is `results/Cargo.lock.diff`.

## Result files

| File | What it is |
|---|---|
| `results/bytes-base.tsv`, `results/bytes-head.tsv` | Stable bytes harness output |
| `results/attest-base.tsv`, `results/attest-head.tsv` | Stable attestation harness output |
| `results/bytes188-*.tsv`, `results/attest188-*.tsv` | The same outputs from Rust 1.88.0 |
| `results/cross-*.txt`, `results/cross188-*.txt` | Cross-verification, both directions, both toolchains |
| `results/emit-compare.txt` | sha256 of the six emitted files |
| `results/fixtures-*.sha256`, `results/fixtures-compare.txt` | Fixture inventory |
| `results/evidence-dir-*.sha256` | Existing evidence tree inventory (36 files) |
| `results/resolved-features.tsv` | Section 7 resolved-feature table |
| `results/Cargo.lock.diff` | Root lock diff, base to comparison head |
| `results/tree-diff.txt` | Recursive diff, harness copies excluded |
| `results/summary.txt` | Exit codes of the locked checks |
| `results/historical-lock-hashes.txt` | Historical tool lock hashes on both trees |
