//! Guest ABI hint-oracle requests and framed `read_vec` I/O.

use alloc::vec::Vec;

use crate::syscalls::syscall_hint_oracle;

/// Guest oracle selectors used by zkDTVM guest patches.
///
/// Discriminants match Guest ABI (`abi::OracleId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OracleId {
    FpInverse = 1,
    FpSqrt = 2,
    Bn254FrInverse = 7,
    Bn254FqInverse = 8,
    Bn254FqSqrt = 9,
    Bn254Fq2Inverse = 10,
    Bn254Fq2Sqrt = 11,
}

impl OracleId {
    #[inline(always)]
    pub const fn pack_arg0(self, input_len: u16) -> u32 {
        ((input_len as u32) << 8) | self as u32
    }
}

/// C-ABI result returned by the guest entrypoint's `read_vec_raw` symbol.
/// Layout matches Guest ABI (`abi::ReadVecResult`).
#[derive(Debug)]
#[repr(C)]
pub struct ReadVecResult {
    pub ptr: *mut u8,
    pub len: usize,
    pub capacity: usize,
}

#[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
extern "C" {
    fn read_vec_raw() -> ReadVecResult;
}

/// Read one complete input chunk into an owned buffer via the entrypoint's
/// `read_vec_raw` allocator contract. Panics on EOF (`ptr.is_null()`). A nonempty frame
/// transfers a guest global allocation with layout `(capacity, 1)` and `len` initialized
/// bytes. Capacity rounds up to four bytes with the bump allocator and equals `len`
/// with the embedded allocator.
#[track_caller]
pub fn read_vec() -> Vec<u8> {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    {
        let ReadVecResult { ptr, len, capacity } = unsafe { read_vec_raw() };
        if ptr.is_null() {
            panic!(
                "Tried to read from the input stream, but it was empty @ {} \n
            Was the expected input frame supplied?",
                core::panic::Location::caller()
            )
        }
        unsafe { Vec::from_raw_parts(ptr, len, capacity) }
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!("read_vec should only be called on the zkvm target.")
}

/// Request reply frames for one of the supported host hint oracles.
#[inline(always)]
pub fn hint_oracle(id: OracleId, payload: &[u8]) {
    let len = u16::try_from(payload.len()).expect("oracle payload exceeds the guest ABI");
    unsafe { syscall_hint_oracle(id.pack_arg0(len), payload.as_ptr()) };
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::{OracleId, ReadVecResult};

    #[test]
    fn read_vec_result_c_layout_matches_abi() {
        assert_eq!(offset_of!(ReadVecResult, ptr), 0);
        assert_eq!(offset_of!(ReadVecResult, len), size_of::<*mut u8>());
        assert_eq!(
            offset_of!(ReadVecResult, capacity),
            size_of::<*mut u8>() + size_of::<usize>()
        );
        assert_eq!(
            size_of::<ReadVecResult>(),
            size_of::<*mut u8>() + 2 * size_of::<usize>()
        );
        assert_eq!(align_of::<ReadVecResult>(), align_of::<usize>());
    }

    #[test]
    fn oracle_id_encoding_matches_abi() {
        assert_eq!(OracleId::FpInverse.pack_arg0(64), (64 << 8) | 1);
        assert_eq!(OracleId::FpSqrt.pack_arg0(64), (64 << 8) | 2);
        assert_eq!(OracleId::Bn254FrInverse.pack_arg0(32), (32 << 8) | 7);
        assert_eq!(OracleId::Bn254FqInverse.pack_arg0(32), (32 << 8) | 8);
        assert_eq!(OracleId::Bn254FqSqrt.pack_arg0(32), (32 << 8) | 9);
        assert_eq!(OracleId::Bn254Fq2Inverse.pack_arg0(64), (64 << 8) | 10);
        assert_eq!(OracleId::Bn254Fq2Sqrt.pack_arg0(64), (64 << 8) | 11);
    }
}
