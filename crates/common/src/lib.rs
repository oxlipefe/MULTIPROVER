//! `repo-b-common` — núcleo estable de tipos del protocolo, `no_std` + `alloc`.
//!
//! Los tipos deben ser **idénticos** a los de `zeth` (Repo A) para que el
//! diferencial bit-a-bit vs `revm` no mienta. Hoy se vendorean mínimos; al
//! integrar se reconcilian con `zeth-common` (path-dep o vendoreo sincronizado).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod access_list;
pub mod account;
pub mod authorization;
pub mod block_access_list;
pub mod chainspec;
pub mod crypto;
pub mod primitives;
pub mod receipt;
pub mod spec;
pub mod transaction;
pub mod withdrawal;
pub mod witness;
