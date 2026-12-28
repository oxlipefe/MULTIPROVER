//! EIP-7928 — la lista de accesos que construye el motor: qué entra, con qué
//! índice y con qué valor.

mod support;

use repo_b_common::access_list::AccessListItem;
use repo_b_common::authorization::{Authorization, delegation_designator};
use repo_b_common::block_access_list::{
    AccountChanges, BalanceChange, BlockAccessList, CodeChange, NonceChange, SlotChanges,
    StorageChange,
};
use repo_b_common::primitives::{Address, B256, Bytes, U256, keccak256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_common::withdrawal::Withdrawal;
use repo_b_evm::error::{InternalError, VmError};
use repo_b_evm::types::{SYSTEM_ADDRESS, Spec};
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, COINBASE, CONTRACT, MemState, SENDER, env};

/// Una cuenta con código (`STOP`), fría al empezar.
const COLD: Address = Address::new([0x81; 20]);
/// Delegada a `COLD`.
const DELEGATED: Address = Address::new([0x82; 20]);
const FRESH: Address = Address::new([0x83; 20]);
const SYSTEM_A: Address = Address::new([0x91; 20]);
const SYSTEM_B: Address = Address::new([0x92; 20]);
const RICH: u64 = 1_000_000_000_000;
/// Lo que paga una tx sin value a una cuenta existente antes de ejecutar.
const INTRINSIC: u64 = 15_000;
/// El primer acceso a una cuenta.
const COLD_ACCOUNT: u64 = 3_000;
/// Escribir una cuenta que todavía no se había escrito.
const ACCOUNT_WRITE: u64 = 9_000;

fn base_state() -> MemState {
    MemState::new()
        .with_eoa(SENDER, RICH, 0)
        .with_contract(COLD, &[0x00], 0)
        .with_contract(DELEGATED, &delegation_designator(COLD), 0)
}

fn tx(nonce: u64, to: Option<Address>, value: u64, input: &[u8], gas_limit: u64) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce,
        to,
        value: U256::from(value),
        input: Bytes::copy_from_slice(input),
        gas_limit,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

fn call(nonce: u64, to: Address) -> Transaction {
    tx(nonce, Some(to), 0, &[], 2_000_000)
}

/// Un bloque de Amsterdam, en el orden en que lo corre un cliente.
#[derive(Default)]
struct Block<'a> {
    opening: &'a [Address],
    txs: Vec<Transaction>,
    withdrawals: Vec<Withdrawal>,
    closing: &'a [Address],
}

impl Block<'_> {
    #[track_caller]
    fn run(self, state: &MemState) -> BlockAccessList {
        match self.try_run(state) {
            Ok(list) => list,
            Err(err) => panic!("el bloque tenía que correr: {err}"),
        }
    }

    fn try_run(self, state: &MemState) -> Result<BlockAccessList, VmError> {
        let mut vm = OwnVm::new();
        vm.begin_block_with_withdrawals(&env(Spec::Amsterdam), state, self.withdrawals)?;
        for address in self.opening {
            vm.system_call_in_block(*address, Bytes::new())?;
        }
        for tx in &self.txs {
            vm.transact_in_block(tx, tx.sender)?;
        }
        vm.settle_withdrawals_in_block()?;
        for address in self.closing {
            vm.system_call_in_block(*address, Bytes::new())?;
        }
        vm.finish_block()?;
        vm.block_access_list()
            .cloned()
            .ok_or_else(|| VmError::Internal(InternalError::EvmInternal("sin lista".into())))
    }
}

/// La lista de un bloque con una tx que corre `code` en `CONTRACT`.
#[track_caller]
fn running(code: &[u8], gas_limit: u64) -> BlockAccessList {
    let state = base_state()
        .with_contract(CONTRACT, code, 0)
        .with_slot(CONTRACT, 0, 5);
    Block {
        txs: vec![tx(0, Some(CONTRACT), 0, &[], gas_limit)],
        ..Block::default()
    }
    .run(&state)
}

fn entry(list: &BlockAccessList, address: Address) -> Option<&AccountChanges> {
    list.0.iter().find(|account| account.address == address)
}

#[track_caller]
fn expect_entry(list: &BlockAccessList, address: Address) -> &AccountChanges {
    match entry(list, address) {
        Some(account) => account,
        None => panic!("{address} no está en la lista: {list:?}"),
    }
}

/// Una cuenta que solo se leyó.
fn untouched(address: Address) -> AccountChanges {
    AccountChanges {
        address,
        ..AccountChanges::default()
    }
}

fn balances(changes: &[(u32, u64)]) -> Vec<BalanceChange> {
    changes
        .iter()
        .map(|(index, wei)| BalanceChange {
            index: *index,
            post_balance: U256::from(*wei),
        })
        .collect()
}

fn slot_changes(slot: u64, changes: &[(u32, u64)]) -> SlotChanges {
    SlotChanges {
        slot: U256::from(slot),
        changes: changes
            .iter()
            .map(|(index, value)| StorageChange {
                index: *index,
                new_value: U256::from(*value),
            })
            .collect(),
    }
}

fn slots(keys: &[u64]) -> Vec<U256> {
    keys.iter().copied().map(U256::from).collect()
}

fn withdrawal(address: Address, gwei: u64) -> Withdrawal {
    Withdrawal {
        index: 0,
        validator_index: 0,
        address,
        amount: gwei,
    }
}

/// `value` en el slot `slot`.
fn sstore(slot: u8, value: u8) -> [u8; 5] {
    [0x60, value, 0x60, slot, 0x55]
}

fn push20(address: Address) -> Vec<u8> {
    let mut code = vec![0x73];
    code.extend(address.as_slice());
    code
}

// ------------------------------------------------------- forma e índices

#[test]
fn a_block_that_touches_nothing_commits_to_the_empty_list() {
    let list = Block::default().run(&base_state());
    assert_eq!(list, BlockAccessList::default());
    assert_eq!(list.hash(), keccak256([0xc0]));
}

#[test]
fn a_transfer_lists_sender_recipient_and_coinbase_under_its_index() {
    let state = base_state().with_eoa(FRESH, 7, 0);
    let list = Block {
        txs: vec![
            tx(0, Some(FRESH), 3, &[], 100_000),
            tx(1, Some(FRESH), 4, &[], 100_000),
        ],
        ..Block::default()
    }
    .run(&state);
    // En orden de dirección, no de ejecución.
    let order: Vec<Address> = list.0.iter().map(|account| account.address).collect();
    assert_eq!(order, [FRESH, SENDER, COINBASE]);
    let sender = expect_entry(&list, SENDER);
    assert_eq!(
        sender.nonce_changes,
        [
            NonceChange {
                index: 1,
                new_nonce: 1
            },
            NonceChange {
                index: 2,
                new_nonce: 2
            }
        ]
    );
    let indices: Vec<u32> = sender.balance_changes.iter().map(|c| c.index).collect();
    assert_eq!(indices, [1, 2]);
    assert_eq!(
        expect_entry(&list, FRESH).balance_changes,
        balances(&[(1, 10), (2, 14)])
    );
    // Sin tip el coinbase no cobra nada, y se lo lee igual.
    assert_eq!(*expect_entry(&list, COINBASE), untouched(COINBASE));
}

#[test]
fn the_list_is_ordered_whatever_the_execution_order() {
    // Escribe los slots 3, 1, 2 y lee 9, 7.
    let mut code = Vec::new();
    for slot in [3, 1, 2] {
        code.extend(sstore(slot, 1));
    }
    code.extend([0x60, 9, 0x54, 0x60, 7, 0x54]);
    let list = running(&code, 2_000_000);
    let contract = expect_entry(&list, CONTRACT);
    let changed: Vec<U256> = contract.storage_changes.iter().map(|s| s.slot).collect();
    assert_eq!(changed, slots(&[1, 2, 3]));
    assert_eq!(contract.storage_reads, slots(&[7, 9]));
}

#[test]
fn the_same_block_gives_the_same_bytes() {
    let mut code = sstore(3, 1).to_vec();
    code.extend(push20(COLD));
    code.push(0x31);
    let first = running(&code, 2_000_000);
    assert_eq!(first, running(&code, 2_000_000));
    assert_eq!(first.hash(), running(&code, 2_000_000).hash());
}

#[test]
fn opening_calls_txs_and_closing_calls_have_their_own_index() {
    // Cada llamada suma uno al slot 0.
    let bump = [0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55];
    let state = base_state().with_contract(SYSTEM_A, &bump, 0);
    let list = Block {
        opening: &[SYSTEM_A],
        txs: vec![call(0, SYSTEM_A), call(1, SYSTEM_A)],
        closing: &[SYSTEM_A],
        ..Block::default()
    }
    .run(&state);
    let expected = [slot_changes(0, &[(0, 1), (1, 2), (2, 3), (3, 4)])];
    assert_eq!(expect_entry(&list, SYSTEM_A).storage_changes, expected);
    // Sin txs, el cierre es el índice 1 y no el 0.
    let empty = Block {
        opening: &[SYSTEM_A],
        closing: &[SYSTEM_A],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(
        expect_entry(&empty, SYSTEM_A).storage_changes,
        [slot_changes(0, &[(0, 1), (1, 2)])]
    );
    // Quien llama no se lee nunca.
    assert_eq!(entry(&list, SYSTEM_ADDRESS), None);
}

// ----------------------------------------------------------- storage

#[test]
fn a_write_that_changes_nothing_is_a_read() {
    // El slot 0 vale 5: escribirle 5, o llevarlo a 9 y devolverlo.
    for code in [sstore(0, 5).to_vec(), [sstore(0, 9), sstore(0, 5)].concat()] {
        let list = running(&code, 2_000_000);
        let contract = expect_entry(&list, CONTRACT);
        assert!(contract.storage_changes.is_empty(), "{contract:?}");
        assert_eq!(contract.storage_reads, slots(&[0]));
    }
}

#[test]
fn a_changed_slot_is_not_also_a_read() {
    let mut code = vec![0x5f, 0x54];
    code.extend(sstore(0, 8));
    code.extend(sstore(0, 9));
    let list = running(&code, 2_000_000);
    let contract = expect_entry(&list, CONTRACT);
    assert_eq!(contract.storage_changes, [slot_changes(0, &[(1, 9)])]);
    assert!(contract.storage_reads.is_empty());
}

#[test]
fn a_slot_read_in_one_tx_and_changed_in_another_is_only_a_change() {
    // Con calldata escribe 9; sin calldata lee.
    let mut code = vec![0x36, 0x60, 7, 0x57, 0x5f, 0x54, 0x00, 0x5b];
    code.extend(sstore(0, 9));
    let state = base_state()
        .with_contract(CONTRACT, &code, 0)
        .with_slot(CONTRACT, 0, 5);
    for order in [[0usize, 1], [1, 0]] {
        let list = Block {
            txs: order
                .iter()
                .zip(0u64..)
                .map(|(len, nonce)| tx(nonce, Some(CONTRACT), 0, &vec![1; *len], 2_000_000))
                .collect(),
            ..Block::default()
        }
        .run(&state);
        let contract = expect_entry(&list, CONTRACT);
        let index = if order[0] == 1 { 1 } else { 2 };
        assert_eq!(contract.storage_changes, [slot_changes(0, &[(index, 9)])]);
        assert!(contract.storage_reads.is_empty(), "{contract:?}");
    }
}

/// Un slot que vuelve en otra tx al valor con el que arrancó el bloque cambió dos
/// veces: el neto es por índice y no por bloque.
#[test]
fn a_slot_restored_by_a_later_tx_lists_both_changes() {
    // SSTORE(0, CALLDATALOAD(0)).
    let state = base_state().with_contract(CONTRACT, &[0x5f, 0x35, 0x5f, 0x55], 0);
    let write = |nonce, value: u64| {
        let word = U256::from(value).to_be_bytes::<32>();
        tx(nonce, Some(CONTRACT), 0, &word, 2_000_000)
    };
    let list = Block {
        txs: vec![write(0, 5), write(1, 0)],
        ..Block::default()
    }
    .run(&state);
    let contract = expect_entry(&list, CONTRACT);
    assert_eq!(
        contract.storage_changes,
        [slot_changes(0, &[(1, 5), (2, 0)])]
    );
    assert!(contract.storage_reads.is_empty());
}

#[test]
fn a_reverted_frame_leaves_its_reads_and_none_of_its_writes() {
    // Escribe el slot 1, lee COLD y revierte.
    let mut code = sstore(1, 1).to_vec();
    code.extend(push20(COLD));
    code.extend([0x31, 0x5f, 0x5f, 0xfd]);
    let list = running(&code, 2_000_000);
    assert_eq!(*expect_entry(&list, COLD), untouched(COLD));
    let contract = expect_entry(&list, CONTRACT);
    assert!(contract.storage_changes.is_empty());
    assert_eq!(contract.storage_reads, slots(&[1]));
}

// ------------------------------------------- lo que no se pagó no se tocó

/// Corre `code` con el gas justo y con uno menos: `address` está en la lista solo
/// si el acceso se pagó entero.
#[track_caller]
fn assert_paid_access(code: &[u8], cost: u64, address: Address) {
    let exact = running(code, INTRINSIC + cost);
    assert!(entry(&exact, address).is_some(), "con {cost} se leyó");
    let short = running(code, INTRINSIC + cost - 1);
    assert_eq!(entry(&short, address), None, "con uno menos no");
    assert!(entry(&short, CONTRACT).is_some());
}

/// `zeros` PUSH0, la dirección y el opcode.
fn on_account(address: Address, zeros: usize, op: u8) -> Vec<u8> {
    let mut code = vec![0x5f; zeros];
    code.extend(push20(address));
    code.push(op);
    code
}

#[test]
fn an_account_whose_access_was_not_paid_is_not_listed() {
    // BALANCE, EXTCODEHASH, EXTCODESIZE y SELFDESTRUCT.
    for (op, cost) in [(0x31, 3_000), (0x3f, 3_000), (0x3b, 3_100), (0xff, 8_000)] {
        assert_paid_access(&on_account(COLD, 0, op), 3 + cost, COLD);
    }
}

#[test]
fn extcodecopy_pays_the_copy_and_the_memory_before_reading() {
    let mut code = vec![0x60, 32, 0x5f, 0x5f];
    code.extend(on_account(COLD, 0, 0x3c));
    // Acceso, código, una palabra copiada y una de memoria.
    assert_paid_access(&code, 10 + 3_100 + 3 + 3, COLD);
}

/// Una call a `target`: `value` si lleva el argumento, y una palabra de retorno.
fn call_code(op: u8, target: Address, value: Option<u8>) -> (Vec<u8>, u64) {
    let mut code = vec![0x60, 32, 0x5f, 0x5f, 0x5f];
    let mut pushes = 9;
    if let Some(value) = value {
        code.extend([0x60, value]);
        pushes += 3;
    }
    code.extend(push20(target));
    code.extend([0x5f, op]);
    (code, pushes + 5)
}

const CALLS: [(u8, Option<u8>); 4] = [(0xf1, Some(0)), (0xf2, Some(0)), (0xf4, None), (0xfa, None)];

#[test]
fn a_call_pays_access_and_memory_before_reading_its_target() {
    for (op, value) in CALLS {
        let (code, pushes) = call_code(op, COLD, value);
        assert_paid_access(&code, pushes + 3_000 + 3, COLD);
    }
    // El value también va antes.
    for op in [0xf1, 0xf2] {
        let (code, pushes) = call_code(op, COLD, Some(1));
        assert_paid_access(&code, pushes + 3_000 + 11_300 + 3, COLD);
    }
}

#[test]
fn a_call_reads_the_delegate_only_after_paying_for_it() {
    for (op, value) in CALLS {
        let (code, pushes) = call_code(op, DELEGATED, value);
        let target = pushes + 3_000 + 3;
        assert_paid_access(&code, target, DELEGATED);
        assert_paid_access(&code, target + 3_000, COLD);
    }
}

#[test]
fn a_call_without_funds_still_read_its_target_and_its_delegate() {
    for op in [0xf1, 0xf2] {
        let (code, _) = call_code(op, DELEGATED, Some(1));
        let list = running(&code, 2_000_000);
        assert_eq!(*expect_entry(&list, DELEGATED), untouched(DELEGATED));
        assert_eq!(*expect_entry(&list, COLD), untouched(COLD));
    }
}

#[test]
fn a_slot_whose_access_was_not_paid_is_not_listed() {
    let reads = |code: &[u8], gas| {
        expect_entry(&running(code, INTRINSIC + gas), CONTRACT)
            .storage_reads
            .clone()
    };
    let sload = [0x5f, 0x54];
    assert_eq!(reads(&sload, 2 + 2_100), slots(&[0]));
    assert!(reads(&sload, 2 + 2_099).is_empty());
    // SSTORE exige más que el stipend, y no terminar de pagar la escritura no
    // borra la lectura.
    let write = [0x60, 9, 0x5f, 0x55];
    assert_eq!(reads(&write, 5 + 2_301), slots(&[0]));
    assert!(reads(&write, 5 + 2_300).is_empty());
}

#[test]
fn declaring_an_access_is_not_making_it() {
    let mut declared = call(0, CONTRACT);
    declared.tx_type = TxType::Eip2930;
    declared.access_list = vec![AccessListItem {
        address: COLD,
        storage_keys: vec![B256::ZERO],
    }];
    let state = base_state().with_contract(CONTRACT, &[0x00], 0);
    let list = Block {
        txs: vec![declared],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(entry(&list, COLD), None);
    assert_eq!(*expect_entry(&list, CONTRACT), untouched(CONTRACT));
}

// ------------------------------------------------ creación y destrucción

/// `CREATE2(value, initcode, salt = 0)` con hasta 32 bytes de initcode.
fn create2(value: u8, init: &[u8]) -> Vec<u8> {
    let len = u8::try_from(init.len()).unwrap_or(0);
    let mut code = vec![0x60 + len - 1];
    code.extend(init);
    code.extend([
        0x5f,
        0x52,
        0x5f,
        0x60,
        len,
        0x60,
        32 - len,
        0x60,
        value,
        0xf5,
    ]);
    code
}

/// Despliega un byte de código, `0x00`.
const DEPLOY_STOP: [u8; 5] = [0x60, 1, 0x5f, 0xf3, 0x00];

fn target_of(init: &[u8]) -> Address {
    CONTRACT.create2(B256::ZERO, keccak256(init))
}

#[test]
fn a_created_account_lists_nonce_and_code() {
    let list = running(&create2(0, &DEPLOY_STOP), 2_000_000);
    let created = expect_entry(&list, target_of(&DEPLOY_STOP));
    assert_eq!(
        created.nonce_changes,
        [NonceChange {
            index: 1,
            new_nonce: 1
        }]
    );
    assert_eq!(
        created.code_changes,
        [CodeChange {
            index: 1,
            new_code: Bytes::from_static(&[0x00])
        }]
    );
    assert!(created.balance_changes.is_empty());
}

#[test]
fn a_creation_lists_its_target_only_if_it_got_to_look_at_it() {
    let target = target_of(&DEPLOY_STOP);
    // Sin fondos no se llega a mirar el destino.
    let list = running(&create2(1, &DEPLOY_STOP), 2_000_000);
    assert_eq!(entry(&list, target), None);
    // Con el nonce agotado, tampoco.
    let state = base_state()
        .with_contract(CONTRACT, &create2(0, &DEPLOY_STOP), 0)
        .with_nonce(CONTRACT, u64::MAX);
    let run = |state: &MemState| {
        Block {
            txs: vec![call(0, CONTRACT)],
            ..Block::default()
        }
        .run(state)
    };
    assert_eq!(entry(&run(&state), target), None);
    // Una colisión sí lo miró, y le sube el nonce solo al creador.
    let state = base_state()
        .with_contract(CONTRACT, &create2(0, &DEPLOY_STOP), 0)
        .with_contract(target, &[0xfe], 0);
    let list = run(&state);
    assert_eq!(*expect_entry(&list, target), untouched(target));
    assert_eq!(expect_entry(&list, CONTRACT).nonce_changes.len(), 1);
    // Un initcode que revierte también, sin dejar cambios.
    let reverts = [0x5f, 0x5f, 0xfd];
    let list = running(&create2(0, &reverts), 2_000_000);
    let target = target_of(&reverts);
    assert_eq!(*expect_entry(&list, target), untouched(target));
}

#[test]
fn an_account_born_and_destroyed_in_a_tx_lists_only_reads() {
    // Escribe su slot 1 y se destruye hacia COLD.
    let mut init = sstore(1, 1).to_vec();
    init.extend(on_account(COLD, 0, 0xff));
    let list = running(&create2(0, &init), 2_000_000);
    let created = expect_entry(&list, target_of(&init));
    assert_eq!(
        *created,
        AccountChanges {
            storage_reads: slots(&[1]),
            ..untouched(created.address)
        }
    );
    assert_eq!(*expect_entry(&list, COLD), untouched(COLD));
}

/// Crear sobre una dirección con storage lo borra, y la lista no lo dice: solo
/// aparecen los slots que el initcode tocó. Los que escribió se comparan contra lo
/// que valían al abrir el índice, no contra el cero con que arrancó la creación.
#[test]
fn a_creation_over_leftover_storage_lists_only_the_slots_it_touched() {
    // Slots 0..=5 con un 5: lee el 0, repite el valor del 1, pone el 2 en cero, cambia
    // el 3, escribe el 4 y lo vuelve a cero, y del 5 ni se entera.
    let mut init = vec![0x60, 0, 0x54, 0x50];
    for (slot, value) in [(1, 5), (2, 0), (3, 7), (4, 8), (4, 0)] {
        init.extend(sstore(slot, value));
    }
    let target = target_of(&init);
    let mut state = base_state()
        .with_contract(CONTRACT, &create2(0, &init), 0)
        .with_eoa(target, 3, 0);
    for slot in 0..=5 {
        state = state.with_slot(target, slot, 5);
    }
    let list = Block {
        txs: vec![call(0, CONTRACT)],
        ..Block::default()
    }
    .run(&state);
    let created = expect_entry(&list, target);
    assert_eq!(created.storage_reads, slots(&[0, 1]));
    let written: Vec<(U256, Vec<StorageChange>)> = created
        .storage_changes
        .iter()
        .map(|slot| (slot.slot, slot.changes.clone()))
        .collect();
    let wrote = |slot: u64, value: u64| {
        let change = StorageChange {
            index: 1,
            new_value: U256::from(value),
        };
        (U256::from(slot), vec![change])
    };
    assert_eq!(written, [wrote(2, 0), wrote(3, 7), wrote(4, 0)]);
    assert_eq!(created.nonce_changes.len(), 1);
    assert_eq!(created.balance_changes, []);
}

/// Si la escritura en cero se deshizo, o la cuenta se destruyó, no hay escritura.
#[test]
fn an_undone_write_over_leftover_storage_is_a_read() {
    let mut reverts = sstore(2, 0).to_vec();
    reverts.extend([0x5f, 0x5f, 0xfd]);
    let mut destroyed = sstore(2, 0).to_vec();
    destroyed.extend([0x30, 0xff]);
    for init in [reverts, destroyed] {
        let target = target_of(&init);
        let state = base_state()
            .with_contract(CONTRACT, &create2(0, &init), 0)
            .with_eoa(target, 3, 0)
            .with_slot(target, 2, 5);
        let list = Block {
            txs: vec![call(0, CONTRACT)],
            ..Block::default()
        }
        .run(&state);
        assert_eq!(
            *expect_entry(&list, target),
            AccountChanges {
                storage_reads: slots(&[2]),
                ..untouched(target)
            }
        );
    }
}

/// Una dirección que recibe fondos y después se crea: cada tx lista lo suyo, y el
/// balance que ya tenía no es un cambio de la creación.
#[test]
fn an_account_credited_and_then_created_lists_each_change_once() {
    let target = target_of(&DEPLOY_STOP);
    let run = |value: u8| {
        let state = base_state().with_contract(CONTRACT, &create2(value, &DEPLOY_STOP), 9);
        let list = Block {
            txs: vec![tx(0, Some(target), 7, &[], 2_000_000), call(1, CONTRACT)],
            ..Block::default()
        }
        .run(&state);
        let created = expect_entry(&list, target);
        assert_eq!(created.nonce_changes.len(), 1);
        assert_eq!(created.nonce_changes[0].index, 2);
        assert_eq!(created.code_changes[0].index, 2);
        created.balance_changes.clone()
    };
    assert_eq!(run(0), balances(&[(1, 7)]));
    assert_eq!(run(2), balances(&[(1, 7), (2, 9)]));
}

// ------------------------------------------ cuentas con un papel especial

/// El beneficiario se mira con el acceso pagado; lo que se cobra después si no existe
/// —escribirlo y crearlo— depende de lo que se vio, y quedarse sin gas ahí
/// no lo borra de la lista.
#[test]
fn a_selfdestruct_that_cannot_pay_the_transfer_still_read_its_beneficiary() {
    let run = |beneficiary, gas| {
        let state = base_state().with_contract(CONTRACT, &on_account(beneficiary, 0, 0xff), 1);
        Block {
            txs: vec![tx(0, Some(CONTRACT), 0, &[], INTRINSIC + gas)],
            ..Block::default()
        }
        .run(&state)
    };
    let access = 3 + 8_000;
    let write = access + ACCOUNT_WRITE;
    for (beneficiary, short, enough) in [
        (COLD, vec![], access),
        (FRESH, vec![access, write - 1, write], 1_000_000),
    ] {
        assert_eq!(entry(&run(beneficiary, access - 1), beneficiary), None);
        for gas in short {
            let list = run(beneficiary, gas);
            assert_eq!(
                *expect_entry(&list, beneficiary),
                untouched(beneficiary),
                "{gas}"
            );
            assert_eq!(*expect_entry(&list, CONTRACT), untouched(CONTRACT), "{gas}");
        }
        let list = run(beneficiary, enough);
        assert_eq!(
            expect_entry(&list, beneficiary).balance_changes,
            balances(&[(1, 1)])
        );
        assert_eq!(
            expect_entry(&list, CONTRACT).balance_changes,
            balances(&[(1, 0)])
        );
    }
}

/// Una precompile es una cuenta como cualquier otra: entra si se la llama, desde una
/// tx o desde un contrato, y no por estar caliente desde el principio.
#[test]
fn a_precompile_is_listed_when_it_is_called() {
    let precompile = |byte: u8| Address::with_last_byte(byte);
    let (code, _) = call_code(0xf1, precompile(2), Some(0));
    let state = base_state().with_contract(CONTRACT, &code, 0);
    let list = Block {
        txs: vec![
            tx(0, Some(precompile(4)), 0, &[1, 2, 3], 2_000_000),
            call(1, CONTRACT),
            tx(2, Some(precompile(4)), 6, &[], 2_000_000),
        ],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(
        *expect_entry(&list, precompile(4)),
        AccountChanges {
            balance_changes: balances(&[(3, 6)]),
            ..untouched(precompile(4))
        }
    );
    assert_eq!(
        *expect_entry(&list, precompile(2)),
        untouched(precompile(2))
    );
    for byte in [1, 3, 5] {
        assert_eq!(entry(&list, precompile(byte)), None);
    }
}

/// Una tx que paga `tip` por gas y cuesta el intrínseco.
fn tipping(sender_nonce: u64, tip: u64) -> Transaction {
    Transaction {
        gas_price: Some(u128::from(BASE_FEE + tip)),
        ..tx(sender_nonce, Some(COLD), 0, &[], INTRINSIC)
    }
}

/// El coinbase entra siempre, y con cambio de balance solo en las txs que le pagan.
#[test]
fn the_coinbase_lists_the_tips_it_received() {
    let list = Block {
        txs: vec![tipping(0, 0), tipping(1, 2), tipping(2, 0), tipping(3, 1)],
        ..Block::default()
    }
    .run(&base_state());
    assert_eq!(
        *expect_entry(&list, COINBASE),
        AccountChanges {
            balance_changes: balances(&[(2, 2 * INTRINSIC), (4, 3 * INTRINSIC)]),
            ..untouched(COINBASE)
        }
    );
}

/// El remitente que es también el coinbase: una sola entrada, con el saldo neto.
#[test]
fn a_sender_that_is_the_coinbase_lists_its_net_balance() {
    let state = base_state().with_eoa(COINBASE, RICH, 0);
    let transaction = Transaction {
        sender: COINBASE,
        ..tipping(0, 2)
    };
    let list = Block {
        txs: vec![transaction],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(list.0.iter().filter(|a| a.address == COINBASE).count(), 1);
    assert_eq!(
        *expect_entry(&list, COINBASE),
        AccountChanges {
            // El tip vuelve; se pierde el base fee.
            balance_changes: balances(&[(1, RICH - INTRINSIC * BASE_FEE)]),
            nonce_changes: vec![NonceChange {
                index: 1,
                new_nonce: 1
            }],
            ..untouched(COINBASE)
        }
    );
}

/// La dirección de sistema no entra por originar las system calls, y sí cuando una
/// tx la toca.
#[test]
fn the_system_address_is_listed_only_when_a_tx_touches_it() {
    let state = base_state()
        .with_contract(CONTRACT, &on_account(SYSTEM_ADDRESS, 0, 0x31), 0)
        .with_contract(SYSTEM_A, &[0x00], 0);
    let run = |txs| {
        Block {
            opening: &[SYSTEM_A],
            txs,
            closing: &[SYSTEM_A],
            ..Block::default()
        }
        .run(&state)
    };
    assert_eq!(entry(&run(vec![]), SYSTEM_ADDRESS), None);
    let read = run(vec![call(0, CONTRACT)]);
    assert_eq!(
        *expect_entry(&read, SYSTEM_ADDRESS),
        untouched(SYSTEM_ADDRESS)
    );
    let paid = run(vec![tx(0, Some(SYSTEM_ADDRESS), 4, &[], 2_000_000)]);
    assert_eq!(
        expect_entry(&paid, SYSTEM_ADDRESS).balance_changes,
        balances(&[(1, 4)])
    );
}

// ------------------------------------------------------------- EIP-7702

fn authorizing(authorizations: &[Authorization], gas_limit: u64) -> Transaction {
    Transaction {
        tx_type: TxType::Eip7702,
        gas_price: None,
        max_fee_per_gas: Some(u128::from(BASE_FEE)),
        max_priority_fee_per_gas: Some(0),
        authorization_list: authorizations.to_vec(),
        ..tx(0, Some(CONTRACT), 0, &[], gas_limit)
    }
}

#[test]
fn an_authority_is_listed_once_its_signature_was_recovered() {
    let authority = |byte: u8| Address::new([byte; 20]);
    let state = base_state()
        .with_contract(CONTRACT, &[0x00], 0)
        .with_eoa(authority(1), 1, 0)
        .with_eoa(authority(2), 1, 0)
        .with_eoa(authority(3), 1, 0);
    let authorization = |chain_id: u64, nonce, authority| Authorization {
        chain_id: U256::from(chain_id),
        address: COLD,
        nonce,
        authority,
    };
    let list = Block {
        txs: vec![authorizing(
            &[
                authorization(1, 0, Some(authority(1))),
                // Nonce equivocado: se la miró y no se aplicó.
                authorization(1, 4, Some(authority(2))),
                // Otra cadena, y una firma que no recupera: no se miró a nadie.
                authorization(9, 0, Some(authority(3))),
                // Ni con un nonce que ya no se puede subir.
                authorization(1, u64::MAX, Some(authority(4))),
                authorization(1, 0, None),
            ],
            5_000_000,
        )],
        ..Block::default()
    }
    .run(&state);
    let applied = expect_entry(&list, authority(1));
    assert_eq!(
        applied.code_changes,
        [CodeChange {
            index: 1,
            new_code: delegation_designator(COLD)
        }]
    );
    assert_eq!(applied.nonce_changes.len(), 1);
    assert_eq!(*expect_entry(&list, authority(2)), untouched(authority(2)));
    assert_eq!(entry(&list, authority(3)), None);
    assert_eq!(entry(&list, authority(4)), None);
    // Delegar en COLD no es leerla.
    assert_eq!(entry(&list, COLD), None);
}

#[test]
fn an_authority_that_changes_code_in_two_txs_lists_both_in_order() {
    let authority = Address::new([1; 20]);
    let state = base_state()
        .with_contract(CONTRACT, &[0x00], 0)
        .with_eoa(authority, 1, 0);
    let delegate = |tx_nonce, nonce, address| Transaction {
        nonce: tx_nonce,
        ..authorizing(
            &[Authorization {
                chain_id: U256::from(1),
                address,
                nonce,
                authority: Some(authority),
            }],
            5_000_000,
        )
    };
    let list = Block {
        txs: vec![delegate(0, 0, COLD), delegate(1, 1, FRESH)],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(
        expect_entry(&list, authority).code_changes,
        [(1, COLD), (2, FRESH)].map(|(index, address)| CodeChange {
            index,
            new_code: delegation_designator(address),
        })
    );
}

/// Las autorizaciones se cobran antes de mirar al destinatario: si el gas se acaba
/// ahí, el destinatario no entra, y la autoridad queda leída y sin cambios.
#[test]
fn running_out_of_gas_in_the_authorizations_never_reaches_the_recipient() {
    let authority = Address::new([1; 20]);
    let state = base_state().with_contract(CONTRACT, &[0x00], 0);
    let run = |gas_limit| {
        Block {
            txs: vec![authorizing(
                &[Authorization {
                    chain_id: U256::from(1),
                    address: COLD,
                    nonce: 0,
                    authority: Some(authority),
                }],
                gas_limit,
            )],
            ..Block::default()
        }
        .try_run(&state)
    };
    // El primer límite que paga el intrínseco no paga la cuenta nueva.
    let Some(short) = (INTRINSIC..200_000)
        .step_by(500)
        .find_map(|gas| run(gas).ok())
    else {
        panic!("algún límite paga el intrínseco");
    };
    assert_eq!(entry(&short, CONTRACT), None);
    assert_eq!(*expect_entry(&short, authority), untouched(authority));
    assert_eq!(expect_entry(&short, SENDER).nonce_changes.len(), 1);
    let Ok(paid) = run(5_000_000) else {
        panic!("con gas de sobra corre");
    };
    assert_eq!(*expect_entry(&paid, CONTRACT), untouched(CONTRACT));
}

/// El delegado del destinatario se lee recién cuando se pagó su acceso.
#[test]
fn the_delegate_of_the_recipient_is_read_once_paid() {
    let run = |gas| {
        Block {
            txs: vec![tx(0, Some(DELEGATED), 0, &[], gas)],
            ..Block::default()
        }
        .run(&base_state())
    };
    let list = run(INTRINSIC + COLD_ACCOUNT);
    assert_eq!(*expect_entry(&list, COLD), untouched(COLD));
    let list = run(INTRINSIC + COLD_ACCOUNT - 1);
    assert_eq!(entry(&list, COLD), None);
    assert_eq!(*expect_entry(&list, DELEGATED), untouched(DELEGATED));
}

// ------------------------------------------- withdrawals y system calls

#[test]
fn a_withdrawal_lists_its_account_even_when_it_pays_nothing() {
    let state = base_state().with_eoa(FRESH, 7, 0);
    let list = Block {
        withdrawals: vec![
            withdrawal(COLD, 0),
            withdrawal(FRESH, 1),
            withdrawal(FRESH, 2),
        ],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(*expect_entry(&list, COLD), untouched(COLD));
    // Dos withdrawals a la misma cuenta son un cambio: el del final.
    assert_eq!(
        expect_entry(&list, FRESH).balance_changes,
        balances(&[(1, 3_000_000_007)])
    );
    // Una cuenta que no existe y sigue sin existir también se miró.
    let absent = Block {
        withdrawals: vec![withdrawal(FRESH, 0)],
        ..Block::default()
    }
    .run(&base_state());
    assert_eq!(*expect_entry(&absent, FRESH), untouched(FRESH));
}

#[test]
fn a_withdrawal_to_a_system_contract_survives_the_call_that_follows() {
    // El contrato lee su propio balance y escribe un slot.
    let code = [0x47, 0x50, 0x60, 1, 0x5f, 0x55];
    let state = base_state().with_contract(SYSTEM_A, &code, 0);
    let list = Block {
        withdrawals: vec![withdrawal(SYSTEM_A, 1)],
        closing: &[SYSTEM_A],
        ..Block::default()
    }
    .run(&state);
    let contract = expect_entry(&list, SYSTEM_A);
    assert_eq!(contract.balance_changes, balances(&[(1, 1_000_000_000)]));
    assert_eq!(contract.storage_changes, [slot_changes(0, &[(1, 1)])]);
}

/// Cerrar el bloque sin haber liquidado antes los withdrawals los pone en el mismo
/// índice que liquidarlos aparte: el que sigue a las system calls de apertura.
#[test]
fn closing_the_block_settles_the_withdrawals_under_their_own_index() -> Result<(), VmError> {
    let state = base_state().with_contract(SYSTEM_A, &[0x00], 0);
    let list = |settle_apart: bool| {
        let mut vm = OwnVm::new();
        vm.begin_block_with_withdrawals(&env(Spec::Amsterdam), &state, vec![withdrawal(FRESH, 1)])?;
        vm.system_call_in_block(SYSTEM_A, Bytes::new())?;
        if settle_apart {
            vm.settle_withdrawals_in_block()?;
        }
        vm.finish_block()?;
        Ok::<_, VmError>(vm.block_access_list().cloned().unwrap_or_default())
    };
    let at_the_end = list(false)?;
    assert_eq!(
        expect_entry(&at_the_end, FRESH).balance_changes,
        balances(&[(1, 1_000_000_000)])
    );
    assert_eq!(at_the_end, list(true)?);
    Ok(())
}

/// Dos llamadas del mismo índice que se anulan no dejan un cambio: la primera mueve un
/// slot y la segunda lo repone.
#[test]
fn calls_that_share_an_index_are_netted_together() {
    // SYSTEM_B: con caller de sistema pone el slot 0 en 5; con otro, en 9.
    let mut target = vec![0x33];
    target.extend(push20(SYSTEM_ADDRESS));
    target.extend([0x14, 0x60, 32, 0x57]);
    target.extend(sstore(0, 9));
    target.extend([0x00, 0x5b]);
    target.extend(sstore(0, 5));
    // SYSTEM_A: llama a SYSTEM_B.
    let mut caller = vec![0x5f; 5];
    caller.extend(push20(SYSTEM_B));
    caller.extend([0x5a, 0xf1]);
    let state = base_state()
        .with_contract(SYSTEM_A, &caller, 0)
        .with_contract(SYSTEM_B, &target, 0)
        .with_slot(SYSTEM_B, 0, 5);

    let alone = Block {
        closing: &[SYSTEM_A],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(
        expect_entry(&alone, SYSTEM_B).storage_changes,
        [slot_changes(0, &[(1, 9)])]
    );

    let undone = Block {
        closing: &[SYSTEM_A, SYSTEM_B],
        ..Block::default()
    }
    .run(&state);
    let contract = expect_entry(&undone, SYSTEM_B);
    assert!(contract.storage_changes.is_empty(), "{contract:?}");
    assert_eq!(contract.storage_reads, slots(&[0]));

    // En índices distintos son dos cambios.
    let apart = Block {
        opening: &[SYSTEM_A],
        closing: &[SYSTEM_B],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(
        expect_entry(&apart, SYSTEM_B).storage_changes,
        [slot_changes(0, &[(0, 9), (1, 5)])]
    );
}

#[test]
fn a_system_call_lists_its_target_even_without_code_or_success() {
    let reverts = [0x5f, 0x54, 0x5f, 0x5f, 0xfd];
    let state = base_state().with_contract(SYSTEM_A, &reverts, 0);
    let list = Block {
        opening: &[SYSTEM_A, FRESH],
        ..Block::default()
    }
    .run(&state);
    assert_eq!(
        *expect_entry(&list, SYSTEM_A),
        AccountChanges {
            storage_reads: slots(&[0]),
            ..untouched(SYSTEM_A)
        }
    );
    assert_eq!(*expect_entry(&list, FRESH), untouched(FRESH));
}

// ------------------------------------------------------- el ciclo de vida

#[test]
fn before_amsterdam_there_is_no_list() {
    let state = base_state();
    let mut vm = OwnVm::new();
    assert!(vm.begin_block(&env(Spec::Osaka), &state).is_ok());
    assert!(vm.transact_in_block(&call(0, COLD), SENDER).is_ok());
    // El orden de cierre tampoco se exige.
    assert!(vm.system_call_in_block(COLD, Bytes::new()).is_ok());
    assert!(vm.finish_block().is_ok());
    assert_eq!(vm.block_access_list(), None);
}

#[test]
fn the_list_exists_only_once_the_block_is_closed() {
    let state = base_state();
    let mut vm = OwnVm::new();
    assert!(vm.begin_block(&env(Spec::Amsterdam), &state).is_ok());
    assert!(vm.transact_in_block(&call(0, COLD), SENDER).is_ok());
    assert_eq!(vm.block_access_list(), None);
    assert!(vm.finish_block().is_ok());
    assert!(vm.block_access_list().is_some());
    assert!(vm.begin_block(&env(Spec::Osaka), &state).is_ok());
    assert_eq!(
        vm.block_access_list(),
        None,
        "la del bloque anterior no queda"
    );
}

/// Los índices los fija el orden del bloque: una llamada que no se sabe en cuál cae
/// no se le asigna a ninguno.
#[test]
fn an_access_without_a_defined_index_fails_closed() {
    let state = base_state();
    let mut vm = OwnVm::new();
    assert!(vm.begin_block(&env(Spec::Amsterdam), &state).is_ok());
    assert!(vm.transact_in_block(&call(0, COLD), SENDER).is_ok());
    assert!(vm.system_call_in_block(COLD, Bytes::new()).is_err());
    assert!(vm.settle_withdrawals_in_block().is_ok());
    assert!(vm.system_call_in_block(COLD, Bytes::new()).is_ok());
    assert!(vm.transact_in_block(&call(1, COLD), SENDER).is_err());
    // El bloque sigue abierto y se puede cerrar.
    assert!(vm.finish_block().is_ok());
}

/// Una tx que el bloque no admite no deja rastro.
#[test]
fn a_rejected_tx_leaves_nothing_in_the_list() {
    let state = base_state();
    let mut vm = OwnVm::new();
    assert!(vm.begin_block(&env(Spec::Amsterdam), &state).is_ok());
    assert!(vm.transact_in_block(&call(7, COLD), SENDER).is_err());
    assert!(vm.finish_block().is_ok());
    assert_eq!(vm.block_access_list(), Some(&BlockAccessList::default()));
}
