//! **Un bloque válido de Amsterdam, de un fixture oficial, de punta a punta en el
//! guest**, y el mismo bloque comprometiendo otra lista de accesos.
//!
//! El caso trae una tx de cada tipo. Su header —con el `blockAccessListHash` que
//! publica el fixture— no pasó por este motor, y el journal esperado lo computó el
//! driver con el estado completo.

use repo_b_common::block_access_list::{AccountChanges, BlockAccessList};
use repo_b_common::primitives::{Address, B256, U256};
use repo_b_common::spec::Spec;
use repo_b_guest::block::requests::requests_hash;
use repo_b_guest::block::{BlockError, decode_block, encode_block, expected_base_fee};
use repo_b_guest::codec::{BlockInput, decode_block_input};
use repo_b_guest::journal::{Journal, Mode};
use repo_b_guest::{GuestError, Header, check_block, run_block, run_block_input, run_bytes};

use super::dump::{CASE_INPUT, CASE_JOURNAL, journal_lines};

fn read(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/guest-amsterdam")
        .join(name);
    match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) => panic!("no se pudo leer {}: {e}", path.display()),
    }
}

fn input() -> BlockInput {
    match decode_block_input(&read(CASE_INPUT)) {
        Ok(input) => input,
        Err(e) => panic!("el caso congelado decodifica: {e:?}"),
    }
}

fn header_of(input: &BlockInput) -> Header {
    match decode_block(&input.block) {
        Ok(block) => block.header.clone(),
        Err(e) => panic!("el bloque del caso decodifica: {e}"),
    }
}

/// El caso con el header cambiado, y nada más.
fn with_header(input: &BlockInput, header: &Header) -> BlockInput {
    let block = match decode_block(&input.block) {
        Ok(block) => block,
        Err(e) => panic!("el bloque del caso decodifica: {e}"),
    };
    let txs: Vec<Vec<u8>> = block.transactions.iter().map(|tx| tx.to_vec()).collect();
    BlockInput {
        block: encode_block(header, &txs, block.withdrawals.as_deref()).into(),
        ..input.clone()
    }
}

fn committing_to(hash: B256) -> Result<Journal, GuestError> {
    let input = input();
    let header = Header {
        block_access_list_hash: Some(hash),
        ..header_of(&input)
    };
    run_block_input(Mode::Full, &with_header(&input, &header))
}

/// La lista que construye el guest.
fn built() -> BlockAccessList {
    let input = input();
    let output = check_block(&input).and_then(|checked| {
        let calls = checked.system_calls()?;
        run_block(&checked.lifecycle(&input.witness, &calls)?)
    });
    match output.map(|output| output.block_access_list) {
        Ok(Some(list)) => list,
        other => panic!("el bloque ejecuta y da una lista: {other:?}"),
    }
}

#[test]
fn an_official_amsterdam_block_is_accepted_end_to_end() {
    let input = input();
    assert_eq!(input.fork, Spec::Amsterdam);
    // Por el mismo camino de bytes que corre el zkVM.
    let mut bytes = vec![Mode::Full.as_byte()];
    bytes.extend(read(CASE_INPUT));
    let journal = match run_bytes(&bytes) {
        Ok(journal) => journal,
        Err(e) => panic!("el bloque es válido: {e:?}"),
    };
    let expected = String::from_utf8_lossy(&read(CASE_JOURNAL)).into_owned();
    assert!(
        expected.ends_with(&journal_lines(&journal)),
        "{journal:?}\n{expected}"
    );
    let header = header_of(&input);
    assert_eq!(journal.block_hash, header.hash());
    assert_eq!(journal.post_state_root, header.state_root);
    assert_eq!(Some(built().hash()), header.block_access_list_hash);
    // La lista del caso no es trivial.
    let list = built();
    assert!(list.0.iter().any(|a| !a.storage_changes.is_empty()));
    assert!(list.0.iter().any(|a| !a.storage_reads.is_empty()));
    assert!(list.0.iter().any(|a| !a.balance_changes.is_empty()));
    assert!(list.0.iter().any(|a| !a.nonce_changes.is_empty()));
    assert!(list.0.iter().any(|a| !a.code_changes.is_empty()));
}

#[track_caller]
fn assert_refused(declared: B256, computed: B256, what: &str) {
    assert_ne!(declared, computed, "{what}: no cambia la lista");
    assert_eq!(
        committing_to(declared),
        Err(GuestError::Block(BlockError::BlockAccessListHash {
            declared,
            computed
        })),
        "{what}"
    );
}

/// Un hash con un bit de otro, y el de la lista vacía.
#[test]
fn another_hash_is_refused() {
    let computed = built().hash();
    let mut flipped = computed;
    flipped.0[31] ^= 1;
    assert_refused(flipped, computed, "un bit");
    assert_refused(B256::ZERO, computed, "cero");
    assert_refused(BlockAccessList::default().hash(), computed, "lista vacía");
}

/// Una cuenta o un slot que nadie tocó.
#[test]
fn an_entry_too_many_is_refused() {
    let list = built();
    let computed = list.hash();
    let mut account = list.clone();
    account.0.push(AccountChanges {
        address: Address::repeat_byte(0xff),
        ..AccountChanges::default()
    });
    assert_refused(account.hash(), computed, "una cuenta de más");
    for index in 0..list.0.len() {
        let mut read = list.clone();
        if let Some(account) = read.0.get_mut(index) {
            account.storage_reads.push(U256::MAX);
        }
        assert_refused(
            read.hash(),
            computed,
            &format!("una lectura de más en {index}"),
        );
    }
}

/// Cualquier cuenta que falte, y cualquier cambio o lectura que falte en ella.
#[test]
fn an_entry_too_few_is_refused() {
    type Drop = fn(&mut AccountChanges) -> bool;
    let drops: [(&str, Drop); 5] = [
        ("storage", |a| a.storage_changes.pop().is_some()),
        ("lectura", |a| a.storage_reads.pop().is_some()),
        ("balance", |a| a.balance_changes.pop().is_some()),
        ("nonce", |a| a.nonce_changes.pop().is_some()),
        ("código", |a| a.code_changes.pop().is_some()),
    ];
    let list = built();
    let computed = list.hash();
    for index in 0..list.0.len() {
        let mut without = list.clone();
        without.0.remove(index);
        assert_refused(without.hash(), computed, &format!("sin la cuenta {index}"));
        for (what, drop) in drops {
            let mut short = list.clone();
            if short.0.get_mut(index).is_some_and(drop) {
                assert_refused(
                    short.hash(),
                    computed,
                    &format!("{what} de menos en {index}"),
                );
            }
        }
    }
}

/// Las mismas entradas en otro orden no son la misma lista.
#[test]
fn the_same_entries_in_another_order_are_refused() {
    let list = built();
    let computed = list.hash();
    let mut accounts = list.clone();
    accounts.0.reverse();
    assert_refused(accounts.hash(), computed, "cuentas al revés");
    let mut swapped = 0u32;
    for index in 0..list.0.len() {
        let mut reads = list.clone();
        if let Some(account) = reads.0.get_mut(index)
            && account.storage_reads.len() > 1
        {
            account.storage_reads.swap(0, 1);
            assert_refused(reads.hash(), computed, &format!("lecturas de {index}"));
            swapped = swapped.saturating_add(1);
        }
    }
    assert!(swapped > 0, "el caso tiene una cuenta con dos lecturas");
}

/// El mismo bloque sin txs y con un `gasLimit` que no paga los accesos de sus
/// propias system calls: el tope se aplica antes que cualquier compromiso.
#[test]
fn a_list_the_gas_limit_does_not_pay_for_is_refused() {
    const GAS_LIMIT: u64 = 5_000;
    let mut input = input();
    let parent = match input
        .witness
        .headers
        .first()
        .map(|raw| Header::decode_exact(raw))
    {
        Some(Ok(parent)) => Header {
            gas_limit: GAS_LIMIT,
            gas_used: 0,
            ..parent
        },
        other => panic!("el witness trae al padre: {other:?}"),
    };
    let mut header = Header {
        parent_hash: parent.hash(),
        gas_limit: GAS_LIMIT,
        gas_used: 0,
        blob_gas_used: Some(0),
        transactions_root: repo_b_common::primitives::EMPTY_ROOT_HASH,
        ..header_of(&input)
    };
    header.base_fee_per_gas = match expected_base_fee(
        parent.gas_limit,
        parent.gas_used,
        parent.base_fee_per_gas.unwrap_or_default(),
    ) {
        Ok(fee) => Some(fee),
        Err(e) => panic!("el padre da un baseFee: {e}"),
    };
    if let Some(raw) = input.witness.headers.first_mut() {
        *raw = parent.rlp().into();
    }
    input.block = encode_block::<Vec<u8>>(&header, &[], Some(&[])).into();
    match run_block_input(Mode::Full, &input) {
        Err(GuestError::Block(BlockError::BlockAccessListTooLarge { items, max })) => {
            assert_eq!(max, 2);
            assert!(items > max, "{items}");
        }
        other => panic!("esperaba el tope de la lista: {other:?}"),
    }
}

/// **Un fork que hace más system calls y no conocemos falla cerrado en el guest.** Este
/// bloque, publicado como lo publicaría un fork con dos predeploys más: si su cola trae
/// algo lo delata el `requestsHash`; si está vacía, los requests y el estado son los
/// mismos y lo delatan solo sus lecturas, por la lista de accesos.
#[test]
fn a_block_of_a_fork_with_more_system_calls_is_refused() {
    let input = input();
    let header = header_of(&input);
    let list = built();
    let mut longer = list.clone();
    longer
        .0
        .extend([0x84, 0x85].map(|predeploy| AccountChanges {
            address: Address::repeat_byte(predeploy),
            storage_reads: vec![U256::ZERO, U256::from(2), U256::from(3)],
            ..AccountChanges::default()
        }));
    longer.0.sort_by_key(|account| account.address);
    assert_refused(
        longer.hash(),
        list.hash(),
        "las lecturas de otros predeploys",
    );

    let unknown_type = 0x05;
    let declared = requests_hash(&[vec![unknown_type, 0xaa]]);
    let more = Header {
        requests_hash: Some(declared),
        ..header.clone()
    };
    let refused = run_block_input(Mode::Full, &with_header(&input, &more));
    assert!(
        matches!(
            refused,
            Err(GuestError::Block(BlockError::RequestsHash { declared: d, computed }))
                if d == declared && Some(computed) == header.requests_hash
        ),
        "{refused:?}"
    );
}
