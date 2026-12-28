//! El guest con el formato stateless de la EF: bytes de entrada con schema y
//! SSZ, 43 bytes de salida.
//!
//! **Es otro punto de entrada, no un modo del guest de `repo-b-guest`.** Aquél
//! aborta ante cualquier rechazo: sin journal no hay prueba. La especificación de
//! la EF pide lo contrario: publicar siempre una salida, también cuando la entrada
//! es ilegible. Las dos reglas no caben en un mismo binario, así que lo que se
//! comparte es el motor y la validación del bloque.
//!
//! # Las tres salidas
//!
//! - **Centinela** ([`SENTINEL`]): la entrada no se pudo decodificar. Todo en cero.
//! - `successful_validation = false`: la entrada se decodificó y **no se pudo
//!   validar**. No afirma que el bloque sea inválido: un witness incompleto da lo
//!   mismo.
//! - `successful_validation = true`: el bloque del payload es válido sobre el
//!   estado de su padre.
//!
//! En las dos últimas, `new_payload_request_root` identifica el payload juzgado.
//!
//! # Lo que esta salida no afirma
//!
//! **Que el fork corresponda al timestamp del bloque.** El schema fija Amsterdam y
//! con esas reglas se valida; la salida no lleva el timestamp ni el calendario.
//! Contrastarlo es de quien consume la prueba, que conoce el `chain_id` y el
//! payload.

#![no_std]

extern crate alloc;

pub mod ssz;

use alloc::vec::Vec;

use libssz::DecodeError;
use libssz_types::SszList;
use repo_b_block::requests::{
    BUILDER_DEPOSIT_REQUEST_TYPE, BUILDER_EXIT_REQUEST_TYPE, CONSOLIDATION_REQUEST_TYPE,
    DEPOSIT_REQUEST_TYPE, WITHDRAWAL_REQUEST_TYPE, requests_hash,
};
use repo_b_block::roots::{transactions_root, withdrawals_root};
use repo_b_block::validate::{EMPTY_OMMERS_HASH, POST_MERGE_NONCE};
use repo_b_block::{BlockError, Header, check_block_rlp_size, encode_block};
use repo_b_common::primitives::{Address, B256, Bytes, U256, keccak256};
use repo_b_common::spec::Spec;
use repo_b_common::withdrawal::Withdrawal;
use repo_b_common::witness::ExecutionWitness;
use repo_b_guest::codec::BlockInput;
use repo_b_guest::journal::Mode;
use repo_b_guest::signature::{SignatureError, decode_2718};
use repo_b_guest::{GuestError, run_block_input};

use crate::ssz::{ExecutionPayload, ExecutionRequests, NewPayloadRequest, StatelessInput};

/// El único schema que este guest lee: Amsterdam (`0x15`), revisión 1.
pub const SCHEMA_ID: u16 = 0x1501;
/// El fork que el schema fija.
pub const SCHEMA_FORK: Spec = Spec::Amsterdam;
/// Largo de la salida: root, booleano, `chain_id` y schema.
pub const OUTPUT_LEN: usize = 32 + 1 + 8 + 2;
/// La salida de una entrada que no se pudo decodificar.
pub const SENTINEL: [u8; OUTPUT_LEN] = [0; OUTPUT_LEN];

/// Por qué la entrada no se pudo decodificar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unreadable {
    /// Menos bytes que los del identificador de schema.
    MissingSchema,
    /// Un schema que este guest no conoce.
    UnknownSchema(u16),
    /// El cuerpo no es la codificación SSZ canónica del input.
    Ssz(DecodeError),
}

/// Por qué una entrada decodificada no se pudo validar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    /// El witness no trae ningún header: sin padre no hay estado de partida.
    NoParent,
    /// Un header del witness no decodifica como uno de Amsterdam ni del fork
    /// anterior. `index` cuenta como viajan, del más viejo al padre.
    WitnessHeader { index: usize, error: BlockError },
    /// El payload trae una tx de cero bytes.
    EmptyTransaction,
    /// El `base_fee_per_gas` no entra en 64 bits.
    BaseFee,
    /// El `block_hash` declarado no es el del header que el payload implica.
    BlockHash { declared: B256, computed: B256 },
    /// Una tx del payload no decodifica.
    Transaction { index: usize, error: SignatureError },
    /// Los `versioned_hashes` no son los de las txs de blobs, en orden.
    VersionedHashes,
    /// El bloque no valida o no ejecuta sobre el witness.
    Block(GuestError),
}

/// Lo que el guest concluye de una entrada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No se pudo decodificar: la salida es el centinela.
    Unreadable(Unreadable),
    /// Se decodificó; `result` dice si el payload validó.
    Judged {
        request_root: [u8; 32],
        chain_id: u64,
        result: Result<(), Reject>,
    },
}

impl Verdict {
    /// La salida pública, en SSZ. Todos los campos son de largo fijo: es su
    /// concatenación, con los enteros en little-endian.
    #[must_use]
    pub fn encode(&self) -> [u8; OUTPUT_LEN] {
        let Self::Judged {
            request_root,
            chain_id,
            result,
        } = self
        else {
            return SENTINEL;
        };
        let fields = request_root
            .iter()
            .copied()
            .chain([u8::from(result.is_ok())])
            .chain(chain_id.to_le_bytes())
            .chain(SCHEMA_ID.to_le_bytes());
        let mut out = SENTINEL;
        for (slot, byte) in out.iter_mut().zip(fields) {
            *slot = byte;
        }
        out
    }
}

/// El punto de entrada: bytes de entrada, bytes de salida.
///
/// Nada de lo que hace este crate aborta por el contenido de la entrada. Lo que hay
/// debajo aborta en un caso conocido: el witness trae, enlazado por hash desde el
/// estado del padre, un camino de trie de más de 64 nibbles. Pasa en dos lugares:
///
/// - al **leer** una cuenta o un slot, si el camino está en un solo nodo: el decoder
///   de `alloy-trie` afirma que un camino entra en 32 bytes;
/// - al **recomputar el post-state root**, si cada camino entra y la suma no: borrar
///   un hijo funde lo que queda del branch con el nodo de abajo, y `nybbles` afirma
///   que la concatenación entra en su capacidad.
///
/// Ningún estado real contiene esos nodos: las claves miden 64 nibbles. El aborto
/// deja al bloque sin prueba; no prueba nada falso.
#[must_use]
pub fn run(input: &[u8]) -> [u8; OUTPUT_LEN] {
    judge(input).encode()
}

/// Lo mismo que [`run`], con la razón de cada rechazo.
#[must_use]
pub fn judge(input: &[u8]) -> Verdict {
    let decoded = match decode(input) {
        Ok(decoded) => decoded,
        Err(error) => return Verdict::Unreadable(error),
    };
    // El root es del payload recibido, valide o no: se calcula aunque el payload no
    // entre en el tope de tamaño.
    Verdict::Judged {
        request_root: decoded.new_payload_request.root(),
        chain_id: decoded.chain_id,
        result: validate(decoded),
    }
}

/// El identificador de schema (dos bytes, big-endian) y el cuerpo SSZ.
fn decode(input: &[u8]) -> Result<StatelessInput, Unreadable> {
    let (schema, body) = input
        .split_first_chunk::<2>()
        .ok_or(Unreadable::MissingSchema)?;
    let schema = u16::from_be_bytes(*schema);
    if schema != SCHEMA_ID {
        return Err(Unreadable::UnknownSchema(schema));
    }
    StatelessInput::decode(body).map_err(Unreadable::Ssz)
}

/// Valida el payload y lo ejecuta sobre su witness.
///
/// Lo que se comprueba acá es lo que ata el payload al bloque: que cada header del
/// witness lo sea, el `block_hash` y los `versioned_hashes`. Todo lo demás —el
/// header contra el padre, el cuerpo, los requests, la lista de accesos y los
/// roots— lo exige el camino de bloque del guest contra ese mismo header.
fn validate(input: StatelessInput) -> Result<(), Reject> {
    let StatelessInput {
        new_payload_request: request,
        witness,
        chain_id,
    } = input;
    check_size(&request.execution_payload)?;
    if witness.headers.is_empty() {
        return Err(Reject::NoParent);
    }
    for (index, raw) in witness.headers.iter().enumerate() {
        check_witness_header(raw).map_err(|error| Reject::WitnessHeader { index, error })?;
    }

    let payload = &request.execution_payload;
    let transactions: Vec<&[u8]> = payload.transactions.iter().map(|tx| &**tx).collect();
    if transactions.iter().any(|tx| tx.is_empty()) {
        return Err(Reject::EmptyTransaction);
    }
    let withdrawals = withdrawals(payload);
    let header = header(&request, &transactions, &withdrawals)?;
    let declared = B256::new(payload.block_hash);
    let computed = header.hash();
    if declared != computed {
        return Err(Reject::BlockHash { declared, computed });
    }
    check_versioned_hashes(&request, &transactions)?;

    let block = encode_block(&header, &transactions, Some(&withdrawals));
    let block_input = BlockInput {
        fork: SCHEMA_FORK,
        chain_id,
        block: Bytes::from(block),
        witness: ExecutionWitness {
            state: preimages(witness.state),
            codes: preimages(witness.codes),
            keys: Vec::new(),
            // El camino de bloque los pide del padre hacia atrás.
            headers: preimages(witness.headers.into_iter().rev()),
        },
    };
    run_block_input(Mode::Full, &block_input)
        .map(|_| ())
        .map_err(Reject::Block)
}

/// Lo mínimo que ocupa un withdrawal en el RLP del bloque: la cabecera de su lista,
/// un byte por cada entero y los 21 de la dirección.
const MIN_WITHDRAWAL_RLP: usize = 1 + 3 + 21;

/// Corta un payload que no puede entrar en el tope de EIP-7934 antes de calcular
/// roots, decodificar txs o volver a armar el bloque.
///
/// Mide de menos a propósito: los bytes de cada tx, sin la cabecera que los envuelva,
/// y el mínimo de cada withdrawal. Si ese mínimo pasa del tope, el RLP del bloque
/// también, así que no se rechaza nada que la regla exacta acepte; ésa la aplica
/// después el camino de bloque, sobre el RLP armado. La lista de accesos y los
/// requests no cuentan: el bloque solo lleva su hash.
fn check_size(payload: &ExecutionPayload) -> Result<(), Reject> {
    let withdrawals = payload.withdrawals.len().saturating_mul(MIN_WITHDRAWAL_RLP);
    let at_least = payload
        .transactions
        .iter()
        .fold(withdrawals, |sum, tx| sum.saturating_add(tx.len()));
    check_block_rlp_size(SCHEMA_FORK, at_least)
        .map_err(|error| Reject::Block(GuestError::Block(error)))
}

/// Los pre-images en el tipo del witness del motor, sin copiarlos.
fn preimages<const N: usize>(items: impl IntoIterator<Item = SszList<u8, N>>) -> Vec<Bytes> {
    items
        .into_iter()
        .map(|item| Bytes::from(item.into_inner()))
        .collect()
}

/// Un header del witness tiene la forma de Amsterdam o la del fork anterior: al
/// cruzar la activación, los ancestros son del viejo.
fn check_witness_header(raw: &[u8]) -> Result<(), BlockError> {
    let header = Header::decode_exact(raw)?;
    repo_b_block::validate_fork_fields(&header, SCHEMA_FORK)
        .or_else(|_| repo_b_block::validate_fork_fields(&header, Spec::Osaka))
}

fn withdrawals(payload: &ExecutionPayload) -> Vec<Withdrawal> {
    payload
        .withdrawals
        .iter()
        .map(|w| Withdrawal {
            index: w.index,
            validator_index: w.validator_index,
            address: Address::new(w.address),
            amount: w.amount,
        })
        .collect()
}

/// El header que el payload implica: lo que trae se copia y lo que el header
/// compromete se computa.
fn header(
    request: &NewPayloadRequest,
    transactions: &[&[u8]],
    withdrawals: &[Withdrawal],
) -> Result<Header, Reject> {
    let payload = &request.execution_payload;
    let base_fee = u64::try_from(U256::from_le_bytes(payload.base_fee_per_gas))
        .map_err(|_| Reject::BaseFee)?;
    Ok(Header {
        parent_hash: B256::new(payload.parent_hash),
        ommers_hash: EMPTY_OMMERS_HASH,
        beneficiary: Address::new(payload.fee_recipient),
        state_root: B256::new(payload.state_root),
        transactions_root: transactions_root(transactions),
        receipts_root: B256::new(payload.receipts_root),
        logs_bloom: payload.logs_bloom.into(),
        difficulty: U256::ZERO,
        number: payload.block_number,
        gas_limit: payload.gas_limit,
        gas_used: payload.gas_used,
        timestamp: payload.timestamp,
        extra_data: Bytes::copy_from_slice(&payload.extra_data),
        mix_hash: B256::new(payload.prev_randao),
        nonce: POST_MERGE_NONCE,
        base_fee_per_gas: Some(base_fee),
        withdrawals_root: Some(withdrawals_root(withdrawals)),
        blob_gas_used: Some(payload.blob_gas_used),
        excess_blob_gas: Some(payload.excess_blob_gas),
        parent_beacon_block_root: Some(B256::new(request.parent_beacon_block_root)),
        requests_hash: Some(requests_hash(&encode_requests(&request.execution_requests))),
        block_access_list_hash: Some(keccak256(&*payload.block_access_list)),
        slot_number: Some(payload.slot_number),
    })
}

/// Los requests en la forma de EIP-7685: por tipo ascendente, el byte de tipo y la
/// concatenación de los items. Una lista vacía no se emite.
fn encode_requests(requests: &ExecutionRequests) -> Vec<Vec<u8>> {
    use libssz::SszEncode;

    fn typed<T: SszEncode>(request_type: u8, items: &[T]) -> Option<Vec<u8>> {
        if items.is_empty() {
            return None;
        }
        let mut out = alloc::vec![request_type];
        for item in items {
            item.ssz_append(&mut out);
        }
        Some(out)
    }

    [
        typed(DEPOSIT_REQUEST_TYPE, &requests.deposits),
        typed(WITHDRAWAL_REQUEST_TYPE, &requests.withdrawals),
        typed(CONSOLIDATION_REQUEST_TYPE, &requests.consolidations),
        typed(BUILDER_DEPOSIT_REQUEST_TYPE, &requests.builder_deposits),
        typed(BUILDER_EXIT_REQUEST_TYPE, &requests.builder_exits),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Los `versioned_hashes` declarados son los de las txs de blobs, en orden y sin
/// agrupar por tx. No están en el header: el `block_hash` no los cubre.
fn check_versioned_hashes(
    request: &NewPayloadRequest,
    transactions: &[&[u8]],
) -> Result<(), Reject> {
    let mut computed: Vec<[u8; 32]> = Vec::new();
    for (index, raw) in transactions.iter().enumerate() {
        let tx = decode_2718(raw).map_err(|error| Reject::Transaction { index, error })?;
        computed.extend(tx.payload().blob_versioned_hashes.iter().map(|hash| hash.0));
    }
    if computed.as_slice() == &*request.versioned_hashes {
        Ok(())
    } else {
        Err(Reject::VersionedHashes)
    }
}
