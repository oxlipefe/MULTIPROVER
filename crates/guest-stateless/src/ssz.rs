//! Los contenedores SSZ del formato stateless de la EF (schema `0x1501`).
//!
//! El orden de los campos es el de `execution-specs` y es parte del formato: lo
//! fijan tanto los bytes como el `hash_tree_root`. Los que la especificación
//! declara progresivos (EIP-7495) llevan todos los campos activos.
//!
//! **Decodificar acá es exigir la codificación canónica.** Los offsets tienen que
//! ser contiguos desde el final de la parte fija y no puede sobrar un byte, así
//! que un mismo valor no tiene dos entradas distintas.

use alloc::vec::Vec;

use libssz::{DecodeError, SszDecode};
use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Sha256Hasher};
use libssz_types::{ProgressiveList, SszList};
use repo_b_common::crypto::Crypto;
use repo_b_evm::crypto::Active;

/// Tope de headers del witness: los que alcanza `BLOCKHASH`.
pub const MAX_WITNESS_HEADERS: usize = 256;
/// Tope de bytes de un bytecode del witness.
pub const MAX_BYTES_PER_CODE: usize = 1 << 16;
/// Tope de bytes de un header del witness.
pub const MAX_BYTES_PER_HEADER: usize = 1 << 10;
/// Tope de bytes de un nodo de trie del witness.
pub const MAX_BYTES_PER_WITNESS_NODE: usize = 1 << 10;
/// Tope de `extra_data`.
pub const MAX_EXTRA_DATA_BYTES: usize = 32;
/// Tope de `versioned_hashes`.
pub const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;

type Hash = [u8; 32];
type Address = [u8; 20];
type Pubkey = [u8; 48];
type Signature = [u8; 96];

/// SHA-256 por el seam criptográfico del motor.
struct SeamHasher;

impl Sha256Hasher for SeamHasher {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        Active::sha256(data)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: Address,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct ExecutionPayload {
    pub parent_hash: Hash,
    pub fee_recipient: Address,
    pub state_root: Hash,
    pub receipts_root: Hash,
    pub logs_bloom: [u8; 256],
    pub prev_randao: Hash,
    pub block_number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: SszList<u8, MAX_EXTRA_DATA_BYTES>,
    /// `uint256` en little-endian: sus 32 bytes son también su root.
    pub base_fee_per_gas: [u8; 32],
    pub block_hash: Hash,
    pub transactions: ProgressiveList<ProgressiveList<u8>>,
    pub withdrawals: ProgressiveList<Withdrawal>,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub block_access_list: ProgressiveList<u8>,
    pub slot_number: u64,
}

/// EIP-6110.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct DepositRequest {
    pub pubkey: Pubkey,
    pub withdrawal_credentials: Hash,
    pub amount: u64,
    pub signature: Signature,
    pub index: u64,
}

/// EIP-7002.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct WithdrawalRequest {
    pub source_address: Address,
    pub validator_pubkey: Pubkey,
    pub amount: u64,
}

/// EIP-7251.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ConsolidationRequest {
    pub source_address: Address,
    pub source_pubkey: Pubkey,
    pub target_pubkey: Pubkey,
}

/// EIP-8282.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderDepositRequest {
    pub pubkey: Pubkey,
    pub withdrawal_credentials: Hash,
    pub amount: u64,
    pub signature: Signature,
}

/// EIP-8282.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderExitRequest {
    pub source_address: Address,
    pub pubkey: Pubkey,
}

#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct ExecutionRequests {
    pub deposits: ProgressiveList<DepositRequest>,
    pub withdrawals: ProgressiveList<WithdrawalRequest>,
    pub consolidations: ProgressiveList<ConsolidationRequest>,
    pub builder_deposits: ProgressiveList<BuilderDepositRequest>,
    pub builder_exits: ProgressiveList<BuilderExitRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct NewPayloadRequest {
    pub execution_payload: ExecutionPayload,
    pub versioned_hashes: SszList<Hash, MAX_BLOB_COMMITMENTS_PER_BLOCK>,
    pub parent_beacon_block_root: Hash,
    pub execution_requests: ExecutionRequests,
}

impl NewPayloadRequest {
    /// El `hash_tree_root` que el guest publica.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.hash_tree_root(&SeamHasher)
    }
}

/// Los pre-images. Los headers van **del más viejo al padre**: el orden inverso
/// al del witness del motor.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode)]
pub struct ExecutionWitness {
    pub state: Vec<SszList<u8, MAX_BYTES_PER_WITNESS_NODE>>,
    pub codes: Vec<SszList<u8, MAX_BYTES_PER_CODE>>,
    pub headers: SszList<SszList<u8, MAX_BYTES_PER_HEADER>, MAX_WITNESS_HEADERS>,
}

#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode)]
pub struct StatelessInput {
    pub new_payload_request: NewPayloadRequest,
    pub witness: ExecutionWitness,
    pub chain_id: u64,
}

impl StatelessInput {
    /// Decodifica el cuerpo SSZ, sin el identificador de schema.
    ///
    /// # Errors
    /// Los bytes no son la codificación canónica de un input, o pasan un tope.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        Self::from_ssz_bytes(body)
    }
}
