//! El guest con el formato de la EF, sobre cinco bloques de su release.
//!
//! Los vectores salen de `ethereum/execution-specs`, tag `tests-zkevm@v21.0.7`
//! (`statelessInputBytes` y `statelessOutputBytes`): uno con blobs, uno con
//! requests, uno con withdrawals, uno que lee un ancestro y uno cuyo
//! witness trae tres. El corpus entero lo
//! corre el harness; acá está lo que se le hace a una entrada buena para que deje
//! de serlo.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use libssz::SszEncode;
use libssz_types::{ProgressiveList, SszList};
use repo_b_block::validate::MAX_RLP_BLOCK_SIZE;
use repo_b_block::{BlockError, Header, encode_block};
use repo_b_common::primitives::Address;
use repo_b_common::withdrawal::Withdrawal;
use repo_b_guest::GuestError;
use repo_b_guest_stateless::ssz::{
    MAX_BLOB_COMMITMENTS_PER_BLOCK, MAX_BYTES_PER_CODE, MAX_BYTES_PER_HEADER,
    MAX_BYTES_PER_WITNESS_NODE, MAX_EXTRA_DATA_BYTES, MAX_WITNESS_HEADERS, StatelessInput,
};
use repo_b_guest_stateless::{
    OUTPUT_LEN, Reject, SCHEMA_ID, SENTINEL, Unreadable, Verdict, judge, run,
};

macro_rules! vector {
    ($name:literal) => {
        (
            include_bytes!(concat!("vectors/", $name, ".input.bin")).as_slice(),
            include_bytes!(concat!("vectors/", $name, ".output.bin")).as_slice(),
        )
    };
}

type Vector = (&'static [u8], &'static [u8]);

const BLOBS: Vector = vector!("blobs");
const REQUESTS: Vector = vector!("requests");
const WITHDRAWALS: Vector = vector!("withdrawals");
const ANCESTORS: Vector = vector!("ancestors");
const THREE_ANCESTORS: Vector = vector!("three_ancestors");
const ALL: [Vector; 5] = [BLOBS, REQUESTS, WITHDRAWALS, ANCESTORS, THREE_ANCESTORS];

fn open(vector: Vector) -> StatelessInput {
    StatelessInput::decode(&vector.0[2..]).expect("el vector decodifica")
}

fn encode(input: &StatelessInput) -> Vec<u8> {
    let mut out = SCHEMA_ID.to_be_bytes().to_vec();
    input.ssz_append(&mut out);
    out
}

fn result(input: &StatelessInput) -> Result<(), Reject> {
    match judge(&encode(input)) {
        Verdict::Judged { result, .. } => result,
        Verdict::Unreadable(e) => panic!("la entrada tiene que decodificar: {e:?}"),
    }
}

/// Pone el `block_hash` que corresponde al payload, para que lo que falle sea la
/// regla que el test toca y no el hash.
fn reseal(input: &mut StatelessInput) {
    if let Err(Reject::BlockHash { computed, .. }) = result(input) {
        input.new_payload_request.execution_payload.block_hash = computed.0;
    }
}

fn assert_unreadable(input: &[u8]) {
    assert!(
        matches!(judge(input), Verdict::Unreadable(_)),
        "{:?}",
        judge(input)
    );
    assert_eq!(run(input), SENTINEL);
}

#[test]
fn the_official_vectors_give_the_official_bytes() {
    for (input, output) in ALL {
        assert_eq!(run(input), output);
        assert_eq!(output[32], 1, "los cinco son bloques válidos");
    }
}

/// El codec es una biyección sobre lo que acepta: volver a codificar da los mismos
/// bytes.
#[test]
fn a_decoded_input_encodes_back_to_the_same_bytes() {
    for vector in ALL {
        assert_eq!(encode(&open(vector)), vector.0);
    }
}

#[test]
fn only_the_known_schema_is_read() {
    let (input, _) = BLOBS;
    assert_eq!(judge(&[]), Verdict::Unreadable(Unreadable::MissingSchema));
    assert_eq!(
        judge(&input[..1]),
        Verdict::Unreadable(Unreadable::MissingSchema)
    );
    // Otra revisión, otro fork, y el mismo identificador en little-endian.
    for schema in [0x1502u16, 0x1601, 0x0115, 0] {
        let mut other = input.to_vec();
        other[..2].copy_from_slice(&schema.to_be_bytes());
        assert_eq!(
            judge(&other),
            Verdict::Unreadable(Unreadable::UnknownSchema(schema))
        );
        assert_eq!(run(&other), SENTINEL);
    }
    assert_unreadable(&input[..2]);
}

/// Los dos offsets corridos en uno y un byte de relleno: los campos siguen donde
/// estaban, pero no es la codificación canónica.
#[test]
fn a_gap_before_the_first_field_is_unreadable() {
    let mut shifted = BLOBS.0.to_vec();
    for at in [2, 6] {
        let offset = u32::from_le_bytes(shifted[at..at + 4].try_into().unwrap());
        shifted[at..at + 4].copy_from_slice(&(offset + 1).to_le_bytes());
    }
    shifted.push(0xff);
    assert_unreadable(&shifted);
}

/// Cortada en cualquier byte, la entrada no valida ni aborta.
#[test]
fn no_prefix_of_an_input_validates() {
    let (input, _) = BLOBS;
    for len in 0..input.len() {
        assert_ne!(run(&input[..len])[32], 1, "prefijo de {len} bytes");
    }
}

/// Ningún byte de la entrada, cambiado, hace abortar al guest: los hay en cada campo,
/// en cada offset y en cada nodo del witness.
#[test]
fn a_flipped_byte_never_aborts() {
    let (input, _) = WITHDRAWALS;
    for at in 0..input.len() {
        let mut flipped = input.to_vec();
        flipped[at] ^= 0xff;
        assert_eq!(run(&flipped).len(), OUTPUT_LEN, "byte {at}");
    }
}

/// Los topes son los del formato, con su número: los tests de abajo los toman de las
/// constantes, así que solos no verían una constante equivocada.
#[test]
fn the_limits_are_those_of_the_format() {
    assert_eq!(MAX_WITNESS_HEADERS, 256);
    assert_eq!(MAX_BYTES_PER_HEADER, 1024);
    assert_eq!(MAX_BYTES_PER_WITNESS_NODE, 1024);
    assert_eq!(MAX_BYTES_PER_CODE, 65_536);
    assert_eq!(MAX_EXTRA_DATA_BYTES, 32);
    assert_eq!(MAX_BLOB_COMMITMENTS_PER_BLOCK, 4096);
}

/// Los topes del witness: justo en el tope decodifica, uno más es ilegible.
#[test]
fn the_witness_limits_are_enforced() {
    let node = |len: usize| {
        let mut list = 4u32.to_le_bytes().to_vec();
        list.resize(4 + len, 0);
        list
    };
    let headers = |count: u32| {
        (0..count)
            .flat_map(|_| (4 * count).to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let witness = |state: &[u8], codes: &[u8], headers: &[u8]| {
        let request = open(BLOBS).new_payload_request;
        let mut out = SCHEMA_ID.to_be_bytes().to_vec();
        let mut body = Vec::new();
        request.ssz_append(&mut body);
        let offset = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
        out.extend(offset(16));
        out.extend(offset(16 + body.len()));
        out.extend(1u64.to_le_bytes());
        out.extend(body);
        out.extend(offset(12));
        out.extend(offset(12 + state.len()));
        out.extend(offset(12 + state.len() + codes.len()));
        out.extend(state);
        out.extend(codes);
        out.extend(headers);
        out
    };
    let count = u32::try_from(MAX_WITNESS_HEADERS).unwrap();
    for (name, fits, exceeds) in [
        (
            "state",
            witness(&node(MAX_BYTES_PER_WITNESS_NODE), &[], &[]),
            witness(&node(MAX_BYTES_PER_WITNESS_NODE + 1), &[], &[]),
        ),
        (
            "codes",
            witness(&[], &node(MAX_BYTES_PER_CODE), &[]),
            witness(&[], &node(MAX_BYTES_PER_CODE + 1), &[]),
        ),
        (
            "un header",
            witness(&[], &[], &node(MAX_BYTES_PER_HEADER)),
            witness(&[], &[], &node(MAX_BYTES_PER_HEADER + 1)),
        ),
        (
            "la lista de headers",
            witness(&[], &[], &headers(count)),
            witness(&[], &[], &headers(count + 1)),
        ),
    ] {
        assert!(matches!(judge(&fits), Verdict::Judged { .. }), "{name}");
        assert_unreadable(&exceeds);
    }
}

/// Los dos topes del payload, que no están al final de la entrada: se inserta el item
/// de más y se corren los offsets que vienen detrás.
#[test]
fn the_payload_limits_are_enforced() {
    // Dónde está cada offset en los bytes: dos del schema, 16 de la parte fija del
    // input y 44 de la del request; el payload empieza en 62.
    const WITNESS: usize = 6;
    const VERSIONED_HASHES: usize = 22;
    const REQUESTS: usize = 58;
    const TRANSACTIONS: usize = 566;
    const WITHDRAWALS: usize = 570;
    const ACCESS_LIST: usize = 590;
    let read = |bytes: &[u8], at: usize| {
        usize::try_from(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())).unwrap()
    };
    let insert = |input: &StatelessInput, end: (usize, usize), item: &[u8], later: &[usize]| {
        let mut bytes = encode(input);
        let at = end.0 + read(&bytes, end.1);
        for offset in later {
            let moved = u32::try_from(read(&bytes, *offset) + item.len()).unwrap();
            bytes[*offset..*offset + 4].copy_from_slice(&moved.to_le_bytes());
        }
        bytes.splice(at..at, item.iter().copied());
        bytes
    };

    let mut input = open(BLOBS);
    let extra_data = &mut input.new_payload_request.execution_payload.extra_data;
    *extra_data = vec![0; MAX_EXTRA_DATA_BYTES - 1].try_into().unwrap();
    let later = [
        TRANSACTIONS,
        WITHDRAWALS,
        ACCESS_LIST,
        VERSIONED_HASHES,
        REQUESTS,
        WITNESS,
    ];
    let fits = insert(&input, (62, TRANSACTIONS), &[0], &later);
    assert!(matches!(judge(&fits), Verdict::Judged { .. }));
    assert_unreadable(&insert(&input, (62, TRANSACTIONS), &[0, 0], &later));

    let mut input = open(BLOBS);
    input.new_payload_request.versioned_hashes = vec![[0; 32]; MAX_BLOB_COMMITMENTS_PER_BLOCK - 1]
        .try_into()
        .unwrap();
    let later = [REQUESTS, WITNESS];
    let fits = insert(&input, (18, REQUESTS), &[0; 32], &later);
    assert!(matches!(judge(&fits), Verdict::Judged { .. }));
    assert_unreadable(&insert(&input, (18, REQUESTS), &[0; 64], &later));
}

/// Un input decodificado que no valida publica el root de su payload, su
/// `chain_id` y el schema: la salida identifica qué se juzgó.
#[test]
fn a_failed_validation_still_identifies_the_input() {
    let (_, valid) = BLOBS;
    let mut input = open(BLOBS);
    input.witness.state = Vec::new();
    let mut expected = valid.to_vec();
    expected[32] = 0;
    assert_eq!(run(&encode(&input)), expected.as_slice());

    // Otra cadena: las firmas no son de ella.
    let mut input = open(BLOBS);
    input.chain_id = 0x0102_0304_0506_0708;
    let Err(Reject::Block(GuestError::Signature(reason))) = result(&input) else {
        panic!("lo que falla es la cadena de la tx: {:?}", result(&input));
    };
    assert!(reason.contains("el chainId de la tx no es el del bloque"));
    let output = run(&encode(&input));
    assert_eq!(output[..32], valid[..32]);
    assert_eq!(output[32], 0);
    assert_eq!(output[33..41], [8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(output[41..], [0x01, 0x15]);
}

#[test]
fn the_witness_headers_are_the_ancestors_ending_in_the_parent() {
    let mut none = open(ANCESTORS);
    none.witness.headers = SszList::new();
    assert_eq!(result(&none), Err(Reject::NoParent));

    // Del padre hacia atrás es el orden equivocado.
    let mut backwards = open(ANCESTORS);
    let mut headers = backwards.witness.headers.into_inner();
    assert_eq!(headers.len(), 2);
    headers.reverse();
    backwards.witness.headers = headers.clone().try_into().unwrap();
    assert!(matches!(result(&backwards), Err(Reject::Block(_))));

    // Sin el ancestro que el bloque lee.
    let mut only_parent = open(ANCESTORS);
    only_parent.witness.headers = vec![headers[0].clone()].try_into().unwrap();
    assert!(matches!(
        result(&only_parent),
        Err(Reject::Block(GuestError::Vm { .. }))
    ));
}

/// Los headers encadenan uno con el siguiente: ni falta uno del medio ni están
/// permutados, aunque el padre siga siendo el último.
#[test]
fn the_witness_headers_have_no_gap_and_no_other_order() {
    let headers = open(THREE_ANCESTORS).witness.headers.into_inner();
    let [oldest, middle, parent] = headers.as_slice() else {
        panic!("el vector trae tres headers");
    };
    for (name, wrong) in [
        ("falta el del medio", vec![oldest, parent]),
        ("los dos ancestros permutados", vec![middle, oldest, parent]),
        ("uno repetido", vec![oldest, middle, middle, parent]),
    ] {
        let mut input = open(THREE_ANCESTORS);
        let wrong: Vec<_> = wrong.into_iter().cloned().collect();
        input.witness.headers = wrong.try_into().unwrap();
        assert!(
            matches!(result(&input), Err(Reject::Block(GuestError::Chain(_)))),
            "{name}: {:?}",
            result(&input)
        );
    }
}

/// Un ancestro que encadena y no es un header se rechaza, lo lea el bloque o no.
/// Un ancestro por detrás de lo que el bloque lee solo lo mira esta regla.
#[test]
fn an_ancestor_that_is_not_a_header_is_refused() {
    let mut input = open(ANCESTORS);
    let mut headers = input.witness.headers.into_inner();
    headers.insert(0, vec![0xc0].try_into().unwrap());
    input.witness.headers = headers.try_into().unwrap();
    assert!(matches!(
        result(&input),
        Err(Reject::WitnessHeader { index: 0, .. })
    ));

    let mut input = open(ANCESTORS);
    let mut headers = input.witness.headers.into_inner();
    let mut trailing = headers[1].to_vec();
    trailing.push(0);
    headers[1] = trailing.try_into().unwrap();
    input.witness.headers = headers.try_into().unwrap();
    assert_eq!(
        result(&input),
        Err(Reject::WitnessHeader {
            index: 1,
            error: BlockError::HeaderTrailingBytes { trailing: 1 }
        })
    );
}

/// Un header con la forma de un fork que no es Amsterdam ni el anterior no puede
/// estar en la ventana.
#[test]
fn an_ancestor_of_an_older_fork_is_refused() {
    let mut input = open(ANCESTORS);
    let mut headers = input.witness.headers.into_inner();
    let mut old = Header::decode_exact(&headers[0]).unwrap();
    old.slot_number = None;
    old.block_access_list_hash = None;
    let previous_fork = old.rlp();
    old.requests_hash = None;
    let older = old.rlp();

    headers[0] = previous_fork.try_into().unwrap();
    input.witness.headers = headers.clone().try_into().unwrap();
    assert!(
        !matches!(result(&input), Err(Reject::WitnessHeader { .. })),
        "la forma del fork anterior se admite; lo que falla es la cadena"
    );
    headers[0] = older.try_into().unwrap();
    input.witness.headers = headers.try_into().unwrap();
    assert!(matches!(
        result(&input),
        Err(Reject::WitnessHeader { index: 0, .. })
    ));
}

#[test]
fn the_declared_block_hash_is_the_one_of_the_payload() {
    let mut input = open(BLOBS);
    input.new_payload_request.execution_payload.block_hash[0] ^= 1;
    assert!(matches!(result(&input), Err(Reject::BlockHash { .. })));

    let mut input = open(BLOBS);
    input.new_payload_request.parent_beacon_block_root[0] ^= 1;
    assert!(matches!(result(&input), Err(Reject::BlockHash { .. })));
}

#[test]
fn an_empty_transaction_is_refused() {
    let mut input = open(BLOBS);
    let payload = &mut input.new_payload_request.execution_payload;
    let mut transactions = payload.transactions.clone().into_inner();
    transactions.push(ProgressiveList::new());
    payload.transactions = transactions.into();
    assert_eq!(result(&input), Err(Reject::EmptyTransaction));
}

#[test]
fn a_transaction_that_does_not_decode_is_refused() {
    let mut input = open(BLOBS);
    let payload = &mut input.new_payload_request.execution_payload;
    payload.transactions = vec![vec![0x05, 0xc0].into()].into();
    reseal(&mut input);
    assert!(matches!(
        result(&input),
        Err(Reject::Transaction { index: 0, .. })
    ));
}

/// Un `base_fee` de más de 64 bits no se trunca.
#[test]
fn a_base_fee_beyond_64_bits_is_refused() {
    let mut input = open(BLOBS);
    input.new_payload_request.execution_payload.base_fee_per_gas[8] = 1;
    assert_eq!(result(&input), Err(Reject::BaseFee));
}

/// Los `versioned_hashes` no están en el `block_hash`: solo esta regla los ata.
#[test]
fn the_versioned_hashes_are_those_of_the_transactions_in_order() {
    let declared = open(BLOBS)
        .new_payload_request
        .versioned_hashes
        .into_inner();
    assert_eq!(declared.len(), 3);
    let mut swapped = declared.clone();
    swapped.swap(1, 2);
    let mut extra = declared.clone();
    extra.push(declared[0]);
    for wrong in [swapped, extra, declared[1..].to_vec(), Vec::new()] {
        let mut input = open(BLOBS);
        input.new_payload_request.versioned_hashes = wrong.try_into().unwrap();
        assert_eq!(result(&input), Err(Reject::VersionedHashes));
    }
}

/// La lista de accesos y los requests declarados se contrastan con los que produce
/// la ejecución, aunque el `block_hash` los comprometa.
#[test]
fn what_the_block_declares_is_what_it_executes() {
    let mut input = open(BLOBS);
    let payload = &mut input.new_payload_request.execution_payload;
    payload.block_access_list = vec![0xc0].into();
    reseal(&mut input);
    assert!(matches!(
        result(&input),
        Err(Reject::Block(GuestError::Block(
            BlockError::BlockAccessListHash { .. }
        )))
    ));

    let mut input = open(REQUESTS);
    let requests = &mut input.new_payload_request.execution_requests;
    assert!(!requests.builder_exits.is_empty());
    requests.builder_exits = ProgressiveList::new();
    reseal(&mut input);
    assert!(matches!(
        result(&input),
        Err(Reject::Block(GuestError::Block(
            BlockError::RequestsHash { .. }
        )))
    ));

    let mut input = open(WITHDRAWALS);
    let payload = &mut input.new_payload_request.execution_payload;
    let mut withdrawals = payload.withdrawals.clone().into_inner();
    withdrawals.pop();
    payload.withdrawals = withdrawals.into();
    reseal(&mut input);
    assert!(matches!(result(&input), Err(Reject::Block(_))));
}

/// Un nodo alterado del witness deja de encontrarse por su hash: no se valida.
#[test]
fn a_tampered_witness_does_not_validate() {
    let mut input = open(BLOBS);
    let mut state = input.witness.state;
    for node in &mut state {
        let mut bytes = node.to_vec();
        if let Some(last) = bytes.last_mut() {
            *last ^= 1;
        }
        *node = bytes.try_into().unwrap();
    }
    input.witness.state = state;
    assert!(matches!(
        result(&input),
        Err(Reject::Block(GuestError::Vm { .. }))
    ));
}

fn too_large(len: usize) -> Result<(), Reject> {
    Err(Reject::Block(GuestError::Block(
        BlockError::BlockRlpTooLarge {
            len,
            max: MAX_RLP_BLOCK_SIZE,
        },
    )))
}

/// Un payload que no entra en el tope de EIP-7934 se corta antes de mirar nada más,
/// y la salida lleva su root. Con el mínimo justo en el tope todavía no se corta.
#[test]
fn an_oversized_payload_is_cut_before_any_work() {
    let sized = |transactions: &[usize]| {
        let mut input = open(BLOBS);
        // Sin padre: si algo se mirara antes del tamaño, sería eso.
        input.witness.headers = SszList::new();
        let transactions: Vec<ProgressiveList<u8>> = transactions
            .iter()
            .map(|len| vec![0xff; *len].into())
            .collect();
        input.new_payload_request.execution_payload.transactions = transactions.into();
        input
    };
    assert_eq!(result(&sized(&[MAX_RLP_BLOCK_SIZE])), Err(Reject::NoParent));

    let input = sized(&[MAX_RLP_BLOCK_SIZE, 1]);
    assert_eq!(result(&input), too_large(MAX_RLP_BLOCK_SIZE + 1));
    let output = run(&encode(&input));
    assert_eq!(output[..32], input.new_payload_request.root());
    assert_eq!(output[32], 0);
    assert_eq!(output[33..41], input.chain_id.to_le_bytes());
    assert_eq!(output[41..], SCHEMA_ID.to_le_bytes());
}

/// Lo que se cuenta por withdrawal es exactamente lo que ocupa el más chico: ni se
/// rechaza uno que entraba ni se deja de contar.
#[test]
fn the_smallest_withdrawals_are_counted_exactly() {
    let block_len = |count: usize| {
        let header = Header::decode_exact(&open(BLOBS).witness.headers[0]).unwrap();
        let smallest = Withdrawal {
            index: 0,
            validator_index: 0,
            address: Address::ZERO,
            amount: 0,
        };
        encode_block::<Vec<u8>>(&header, &[], Some(&vec![smallest; count])).len()
    };
    // Las cabeceras de las listas miden igual en los dos: queda lo del withdrawal.
    let each = block_len(101) - block_len(100);

    let sized = |count: usize| {
        let mut input = open(WITHDRAWALS);
        input.witness.headers = SszList::new();
        let payload = &mut input.new_payload_request.execution_payload;
        payload.transactions = ProgressiveList::new();
        let mut withdrawal = payload.withdrawals[0].clone();
        withdrawal.index = 0;
        payload.withdrawals = vec![withdrawal; count].into();
        input
    };
    let fits = MAX_RLP_BLOCK_SIZE / each;
    assert_eq!(result(&sized(fits)), Err(Reject::NoParent));
    assert_eq!(result(&sized(fits + 1)), too_large((fits + 1) * each));
}
