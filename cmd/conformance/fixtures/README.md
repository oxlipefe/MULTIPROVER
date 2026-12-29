# Fixtures vendoreados (EF tests)

Subconjunto mínimo de fixtures de conformance vendoreado para el gate. El
estado global se mide contra el set completo de EEST (`--eest`).

## Procedencia
- `GeneralStateTests/NonZeroValue_TransactionCALL_ToNonNonZeroBalance.json`
  - Origen: `ethereum/tests` (branch `develop`, `fixtures_general_state_tests.tgz`,
    2025-06), path original `GeneralStateTests/stNonZeroCallsTest/`.
  - Licencia: MIT (ethereum/tests). Sin modificaciones.
  - Por qué este: transferencia pura legacy (destino sin código, calldata
    vacía, tip 0, un solo index, mismo post-root en Cancun y Prague) — el
    test EF más simple que ejercita validación de tx, gas
    intrínseco, transfer y post-state root real, sin arrastrar SSTORE/Host.

- `guest-amsterdam-1tx/`, `guest-amsterdam-medio/`, `guest-amsterdam-cargado/`
  - Tres bloques de Amsterdam que se probaron en zkVM (`evidence/proof/`): el input del
    guest y el journal esperado, computado con el estado completo.
  - Fuente: `ethereum/execution-specs`, release `tests@v21.0.3` (`fixtures.tar.gz`).
    Licencia: CC0 1.0 Universal (`LICENSE.md` del repo en ese tag). Los archivos no
    son los del release: el input y el journal los deriva el harness del fixture.
  - Origen: `tests@v21.0.3`, bloque 1 de cada test:
    - `1tx` (127 349 gas): `tests/amsterdam/eip7928_block_level_access_lists/test_block_access_lists_opcodes.py::test_bal_storage_write_read_cross_frame[fork_Amsterdam-blockchain_test-call]`
    - `medio` (119 999 636 gas): `tests/amsterdam/eip8282_builder_execution_requests/test_request_predeploys.py::test_requests_exhaust_block_gas[fork_Amsterdam-request_class_WithdrawalRequest-blockchain_test-full_block]`
    - `cargado` (212 415 105 gas): `tests/prague/eip6110_deposits/test_deposits.py::test_deposit_high_count[fork_Amsterdam-blockchain_test-over_consensus_layer_payload_maximum]`
  - Se vuelven a extraer, byte a byte, con el corpus de `scripts/fetch-eest.sh`:
    ```sh
    REPO_B_GUEST_DUMP_DIR=<salida> REPO_B_GUEST_DUMP_CASE="<test> #1" \
      cargo run --release -p conformance -- --witness-blocks
    ```
  - `sha256` de cada `block-input.bin`:
    - `1tx` `c2a4b97777e6e31154cc10faeb973108923dcdfa7ee0e9eeb2f419e9fb4b85c7`
    - `medio` `fda1e352b2e7f5a9798ad171fb4052c441f1e353e281646f614d50f2f024c23f`
    - `cargado` `51bbb3094042de7b24bed312c4c29b1231532fcc3a47e6c960e18089163ed359`

## Regla
El set completo NO se vendorea: el runner lo consume desde un release externo
pineado por `sha256` (`scripts/fetch-eest.sh`, cache gitignoreado). Acá solo
viven los casos mínimos que gatean fases tempranas.

El release es **`ethereum/execution-specs` `tests@v21.0.3`** (`fixtures.tar.gz`,
~945 MB, de Frontier a Amsterdam). Sobre él, el scope Paris..Osaka son
**48 138 `state_test` + 56 191 `blockchain_test`** (seis redes de transición
incluidas). Contra `tests@v20.0.2` (47 016 + 55 189) el scope sube por
reorganización upstream y cobertura nueva, ningún caso cambió de fork.
Antes de eso era `ethereum/execution-spec-tests` `v5.4.0`
(**39 025 + 42 017**), repo que quedó **archivado**; el scope baja porque la
suite estática se portó a Python y porque el release dejó de traer el
directorio de tests lentos — la cobertura por EIP, en cambio, creció. El tag y
el `sha256` están pineados en el script, en el código y en los baselines, y un
test exige que los cinco coincidan.

*(Las cifras "≈32999 + 8338" que figuraban acá eran del set legacy
`ethereum/tests`, que está incluido dentro de EEST como `ported_static/`.)*
