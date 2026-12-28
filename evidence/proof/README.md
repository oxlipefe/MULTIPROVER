# Proof evidence

Each file is the log of one run and names the guest ELFs that ran, by size and
sha256. The logs are never edited: when a guest changes, its evidence is
produced again by a new run.

## None of these logs cites the pinned ELFs

The pins live in `scripts/prove-block.sh` and `cmd/conformance/src/level3.rs`.
Every log below names ELFs that a later commit replaced:

| File | ELFs cited | Replaced in |
|---|---|---|
| `multiproof.txt` | sp1, openvm, zisk, pico | `bf572a6` |
| `multiproof-0xa953374498688824.txt` | sp1, openvm, zisk, pico | `bf572a6` |
| `multiproof-0xa953374498688824-gpu.txt` | sp1, openvm, zisk, pico | `bf572a6` |
| `multiproof-0x07cddb3b33def263.txt` | sp1, openvm, zisk | `bf572a6` |
| `multiproof-0x07cddb3b33def263-pico-oom.txt` | sp1, openvm, zisk, pico | `bf572a6` |
| `multiproof-gpu.txt` | sp1, zisk | `bf572a6` |
| `multiproof-sp1-openvm.txt` | sp1, openvm | `975aa6e` |
| `sp1.txt` | sp1 | `975aa6e` |
| `sp1-memoria.txt` | sp1 | `975aa6e` |

They remain a record of what those binaries proved. They say nothing about the
guest pinned today, which has been executed but not proved.

`bash scripts/prove-block.sh --verificar-log <file>` exits non-zero on all of
them until the runs are repeated with the pinned ELFs. For the `multiproof`
logs it names the cause: the ELF row does not cite the pin of the recipe.
`multiproof-0x07cddb3b33def263-pico-oom.txt` records a failed run and never
verified. `sp1.txt` and `sp1-memoria.txt` were already rejected before the ELFs
changed, because they lack assertions the check requires.
