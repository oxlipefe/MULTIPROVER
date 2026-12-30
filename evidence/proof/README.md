# Proof evidence

Each log is the output of one run of `scripts/prove-block.sh`. It names the guest
ELFs that ran, by size and sha256. The logs are never edited: when a guest
changes, its evidence is produced again by a new run.

`bash scripts/check-proof-evidence.sh` checks this directory without proving
anything: pins, journals, verdicts, the tables below and the sha256 of every file
(`SHA256SUMS`). **It checks consistency, not authenticity.** Someone who rewrote a
log together with the manifest would pass, and the proofs are not here to be
verified. For certainty, prove the blocks again with the same scripts.

## What these runs show

**None of these runs used a guest pinned today.** The guest changed after them, and
the guests that `scripts/prove-block.sh` and `cmd/conformance/src/level3.rs` pin now
have no proof. They have been executed but not proved: each one published the
journal of the native run for the 13 869 cases of level 3 and for 3 mainnet blocks.
Those logs are not versioned; [`evidence/execution`](../execution/README.md) has a
summary with the sha256 of each.

Everything below is about the four guests that were proved, built from the sources
of `b77c8e5` and pinned by `bf572a6`:

| Guest | Bytes | sha256 |
|---|---:|---|
| sp1 | 1 699 816 | `1928d89961205ea0935c554a6bdbb0a9bd055167832cb1ac9bb76fe62581d72c` |
| openvm | 9 226 760 | `b4b0270ca53ba03a4a06fb25d38801c8b61a64601a153e33ba8c83426affd542` |
| zisk | 1 579 032 | `6f75a2d708ee61a90cf4a43f1fcffd8b3488892aa315e4618ba8748c7ddb237e` |
| pico | 1 610 696 | `06c8037f8e25d2ff47e9d925b6ac12d8d6f68ee890d4150ef1014124fdf45e16` |

They carry the engine with Amsterdam. Later the engine changed in what it does when
the account of a precompile holds code or an EIP-7702 delegation, and the mainnet
schedule was reviewed only up to an earlier date. No account of a mainnet precompile
holds code, so the first change is only reachable from a made-up initial state.

`prove-block.sh --verificar-log` compares with the guests of today, so on its own it
rejects these logs. `check-proof-evidence.sh` runs it with the four ELFs above.

Runs of 2026-12-29, `ere` 0.20.2 images `4d21321`, SP1 v6.9.0, OpenVM v2.1.0-preview,
ZisK v1.4.0-alpha, Pico v3.1.5.

- **GPU box:** one NVIDIA A100 40 GB, 12 vCPU, 83 GiB of RAM, 75 GiB per container.
- **CPU box:** 32 vCPU, 251 GiB of RAM, 243 GiB per container.

Each cell is the time to prove and the peak host memory charged to the container.
That peak includes page cache, so it is not the minimum the prover needs.

| Block | Fork | Gas | Hardware | SP1 | ZisK | OpenVM | Pico | Log |
|---|---|---:|---|---|---|---|---|---|
| frozen test block | Osaka | n/a | GPU | 4.3 s, 12.89 GiB | 385.7 s, 62.03 GiB (1) | not run | not run | `multiproof-gpu.txt` |
| frozen test block | Osaka | n/a | CPU | 103.6 s, 27.79 GiB | 764.3 s, 61.44 GiB | 4 806.9 s, 27.29 GiB | 290.6 s, 124.95 GiB | `multiproof.txt` |
| mainnet 26 235 156 | BPO2 | 5.44 M | GPU | 126.3 s, 24.16 GiB | 148.1 s, 44.65 GiB | not run | not run | `multiproof-0xa953374498688824-gpu.txt` |
| mainnet 26 235 168 | BPO2 | 29.1 M | GPU | 609.9 s, 25.00 GiB | 401.7 s, 63.98 GiB | not run | not run | `multiproof-0x07cddb3b33def263-gpu.txt` |
| mainnet 26 235 168 | BPO2 | 29.1 M | CPU | executed | executed | executed | executed | `multiproof-0x07cddb3b33def263-execute.txt` |
| test block, 1 tx | Amsterdam | 127 349 | CPU | 107.9 s, 30.72 GiB | 760.4 s, 61.42 GiB | 5 137.2 s, 27.28 GiB | 294.1 s, 124.01 GiB | `multiproof-0x774719ff2206a369.txt` |
| test block, 5 txs | Amsterdam | 524 790 | GPU | 5.9 s, 13.68 GiB | 87.7 s, 39.19 GiB | not run | not run | `multiproof-0xcbbf46f8e7e22145-gpu.txt` |
| test block, 5 txs | Amsterdam | 524 790 | CPU | 128.3 s, 33.60 GiB (2) | 824.6 s, 63.78 GiB (2) | not run | **refused to prove** | `multiproof-0xcbbf46f8e7e22145-pico-refused.txt` |
| test block, 8 txs | Amsterdam | 120.0 M | GPU | 50.6 s, 22.85 GiB | 110.9 s, 45.04 GiB | not run | not run | `multiproof-0x28878d4c8626267d-gpu.txt` |
| test block, 20 txs | Amsterdam | 212.4 M | GPU | 1 666.9 s, 25.27 GiB (2) | **out of memory at 75 GiB** | not run | not run | `multiproof-0x8478160a9dc1ba67-gpu-zisk-oom.txt` |
| test block, 20 txs | Amsterdam | 212.4 M | CPU | executed | executed | executed | not run | `multiproof-0x8478160a9dc1ba67-execute.txt` |

(1) Includes writing ZisK's proving key, which later runs reuse.

(2) Verified inside the run only, with no separate verification. The run is red.

In every green run all backends publish the same 171-byte journal, equal to the
one computed natively. Every proof of a green run was verified again on its own,
and stopped verifying after one bit of the journal inside it was flipped. That
output is in `verify/`, under the name of its log. The driver always prints its
default case in the `entrada` line there; the block verified is the one in the
journal.

## The two red runs

They are kept as they came out. `failures/` has what the driver printed about
the backend that failed.

- **ZisK, 212.4 M gas, on the GPU box.** The kernel killed the prover at the
  75 GiB limit of its container. How much memory it needs was not measured. No
  other run here proves this block with ZisK.
- **Pico, the 5-transaction Amsterdam block.** It returned an error instead of a
  proof: one chunk of the execution selects its "catch-all whitelist shape
  (m = 31), which is too large to prove". Memory was not the limit: it peaked at
  5.84 GiB. The same guest proves the 1-transaction block, so this depends on
  the instruction mix of the block, and other blocks may hit it.

SP1 proved in both runs and ZisK in the second. Those proofs passed the checks
inside the run, but the separate verification and the altered-journal check only
follow a green run, so they were not done for them.

## What these runs do not show

- **Mainnet does not accept the Amsterdam blocks.** They are cases of the official
  test suite, and each log says so. The mainnet policy refuses them because they
  are block 1 of a test chain, and it only takes blocks from the Paris upgrade on.
  Each one is judged against its own journal, computed with the full state.
- No mainnet block has been proved with OpenVM or Pico; they only
  executed them.
- Gas does not predict proving time: the 120 M block proves faster than the
  mainnet block with 5.44 M. These are test blocks, not typical load.
- Times belong to one program on one box, one run each. They do not rank the
  backends, and OpenVM's guest is built without optimizations.
- **OpenVM costs only compare at the same segment size.** The log counts trace
  cells, and tables of fixed height are paid once per segment. All these runs set
  `ERE_OPENVM_SEGMENT_MEMORY` to 4 GiB. With the default of `ere`, 14.5 GiB, the
  same guest and block 26 235 156 give 1 143 920 816 090 cells instead of
  1 360 928 901 590.
- A ZisK proof is a vote in a multiproof, not an anchor of trust. The logs say
  ZisK has open soundness advisories; that needs a correction, checked on
  2026-12-29. The one that lets a prover forge an output, `GHSA-3j5v-j2rm-9c5f`,
  lists no patched version, but the notes of v1.3.2-alpha say it is fixed there,
  and these runs used v1.4.0-alpha. The notes of v1.5.0-alpha list later
  soundness fixes, which these runs do not have.
- The backends are not claimed to be independent.
- GPU memory figures in the logs are sampled, so they are lower bounds.

## Reproducing and checking

The proofs are not versioned; `proofs.sha256` lists the sha256 and size of each.

The logs cite commit `9b13d0f`, which is not in this history. Compared with
`00f6834`, which is, `git diff` over `cmd/`, `crates/` and `scripts/` gives two
files: an added test, `crates/interpreter/tests/huge_shifts.rs`, and
`scripts/check-crypto-config.sh`. Neither takes part in a run. Outside those
directories only the root `Cargo.lock` differs, by one patch version of `tokio`,
which the driver links. The guests build from their own lockfiles, which did not
change.

The Amsterdam logs name their inputs `blk/ams-1tx`, `blk/ams-medio` and
`blk/ams-cargado`. They are versioned as `cmd/conformance/fixtures/guest-amsterdam-1tx`,
`-medio` and `-cargado`, with the same sha256; the README there says how to
extract them. The two mainnet inputs are not versioned; the logs give their sha256.

## Logs of earlier guests

These name at least one ELF older than the four above. They remain a record of what
those binaries did and say nothing about later guests. `--verificar-log` rejects
all of them, with the pins of today and with those of the logs above.

| File | ELFs cited | Replaced in |
|---|---|---|
| `multiproof-0xa953374498688824.txt` | sp1, openvm, zisk, pico | `bf572a6` |
| `multiproof-0x07cddb3b33def263-pico-oom.txt` | sp1, openvm, zisk, pico | `bf572a6` |
| `multiproof-sp1-openvm.txt` | sp1, openvm | `975aa6e` |
| `sp1.txt` | sp1 | `975aa6e` |
| `sp1-memoria.txt` | sp1 | `975aa6e` |

`multiproof-0x07cddb3b33def263-pico-oom.txt` records a failed run and never
verified. `sp1.txt` and `sp1-memoria.txt` also lack assertions the check requires.
