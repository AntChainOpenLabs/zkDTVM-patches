//! Standalone `#![no_std]` Guest ABI syscall bindings, hint-oracle I/O, and
//! optional ECDSA curve adapters shared by the zkDTVM guest patches.
//!
//! This crate intentionally has zero dependency on `zkDTVM`. All precompile
//! invocations emit inline `ecall` instructions (without `#[no_mangle]`
//! symbols) and `io::read_vec` links against the guest entrypoint's existing
//! `read_vec_raw` C ABI symbol on `riscv32im-risc0-zkvm-elf`.

#![no_std]

extern crate alloc;

pub mod io;
pub mod syscalls;

#[cfg(feature = "ecdsa")]
pub mod ecdsa;
#[cfg(feature = "ecdsa")]
pub mod secp256k1;
#[cfg(feature = "ecdsa")]
pub mod secp256r1;
#[cfg(feature = "ecdsa")]
pub mod utils;

pub use io::OracleId;
pub use syscalls::{
    sys_bigint, syscall_bn254_add, syscall_bn254_double, syscall_bn254_fp2_addmod,
    syscall_bn254_fp2_mulmod, syscall_bn254_fp2_submod, syscall_bn254_fp_addmod,
    syscall_bn254_fp_mulmod, syscall_bn254_fp_submod, syscall_secp256k1_add,
    syscall_secp256k1_double, syscall_secp256r1_add, syscall_secp256r1_double,
};
