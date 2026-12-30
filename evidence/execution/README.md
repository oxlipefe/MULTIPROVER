# Execution of the pinned guests

**EXECUTION ONLY: none of these runs produced or verified a proof.** The proofs in
[`evidence/proof`](../proof/README.md) belong to earlier guests and say nothing about
these.

`summary.txt` has one line per run of the four guests pinned today. It says that each
guest, inside its backend, published the same journal bytes as the native execution:

| Step | Cases | What it is |
|---|---:|---|
| `kat` | 22 | known answers of the consensus arithmetic; not run on ZisK |
| `blocks` | 12 | whole blocks, 3 of them from mainnet; the others are test blocks |
| `newer-cases` | 3 496 | cases filled with `execution-specs` `2ccb5439`, later than the fixtures: 2 118 calls to a precompile whose account holds code or a delegation, written for this, and 1 378 of its own tests around precompiles |
| `level3` | 13 869 | the official cases that run a cryptographic precompile |
| `level3-outside` | 233 | the official cases that only delegate to one |

`refused` lines are inputs that have to be turned down: a forged signature, a
truncated input, an empty one, and a test-chain block that the mainnet policy does not
accept.

SP1, OpenVM and Pico ran in the `ere` 0.20.2 server, emulated on an ARM Mac. **ZisK ran
only in its emulator, not in the `ere` server.** The two lines of ZisK that share a log
come from one run of 14 102 cases. Times are not reported: the machine was shared.

`zkvm` and `conformance` are `cargo run --release -p zkvm --` and
`cargo run --release -p conformance --` in this repository; `conformance --level3` needs
the official fixtures (`scripts/fetch-eest.sh`). `lote` and `zisk-lote` are small
runners that are not versioned: they send a list of inputs to the backend and compare
the bytes it publishes. The lists between `<` and `>` are not versioned either.

## What can be checked here

The whole logs are not versioned, as the proofs are not; the summary has the sha256 of
each. `scripts/check-proof-evidence.sh` checks that the summary names the guests pinned
today and that the READMEs give its numbers. **It cannot check that the runs
happened.** For that, compile the guests and run them again.
