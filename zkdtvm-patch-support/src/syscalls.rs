//! Inline Guest ABI `ecall` precompile bindings for zkDTVM guest patches.
//!
//! Every memory-writing
//! or side-effecting `ecall` intentionally omits `readonly` and `nomem` so the
//! compiler preserves memory ordering across the trap.

#[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
use core::arch::asm;

// Guest ABI syscall numbers.
pub const SECP256K1_ADD: u32 = 0x00_00_01_0A;
pub const SECP256K1_DOUBLE: u32 = 0x00_00_01_0B;
pub const BN254_ADD: u32 = 0x00_00_01_0E;
pub const BN254_DOUBLE: u32 = 0x00_00_01_0F;
pub const HINT_ORACLE: u32 = 0x00_00_00_F2;
pub const UINT256_MUL: u32 = 0x00_00_01_1D;
pub const BN254_FP_ADD: u32 = 0x00_00_01_26;
pub const BN254_FP_SUB: u32 = 0x00_00_01_27;
pub const BN254_FP_MUL: u32 = 0x00_00_01_28;
pub const BN254_FP2_ADD: u32 = 0x00_00_01_29;
pub const BN254_FP2_SUB: u32 = 0x00_00_01_2A;
pub const BN254_FP2_MUL: u32 = 0x00_00_01_2B;
pub const SECP256R1_ADD: u32 = 0x00_00_01_2C;
pub const SECP256R1_DOUBLE: u32 = 0x00_00_01_2D;

/// Adds two Secp256k1 affine points in place (`*p += *q`).
///
/// # Safety
///
/// `p` and `q` are readable, initialized, four-byte-aligned arrays of 16 words
/// encoding finite affine points as LE x and y with distinct x coordinates.
/// `p` is writable for all 16 words.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_secp256k1_add(p: *mut [u32; 16], q: *const [u32; 16]) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            in("t0") SECP256K1_ADD,
            in("a0") p,
            in("a1") q,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}

/// Doubles a Secp256k1 affine point in place.
///
/// # Safety
///
/// `p` is a readable and writable, four-byte-aligned array of 16 initialized
/// words encoding a finite affine point as LE x and y with a nonzero y coordinate.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_secp256k1_double(p: *mut [u32; 16]) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            in("t0") SECP256K1_DOUBLE,
            in("a0") p,
            in("a1") 0,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}

/// Adds two Secp256r1 affine points in place (`*p += *q`).
///
/// # Safety
///
/// `p` and `q` are readable, initialized, four-byte-aligned arrays of 16 words
/// encoding finite affine points as LE x and y with distinct x coordinates.
/// `p` is writable for all 16 words.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_secp256r1_add(p: *mut [u32; 16], q: *const [u32; 16]) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            in("t0") SECP256R1_ADD,
            in("a0") p,
            in("a1") q,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}

/// Doubles a Secp256r1 affine point in place.
///
/// # Safety
///
/// `p` is a readable and writable, four-byte-aligned array of 16 initialized
/// words encoding a finite affine point as LE x and y with a nonzero y coordinate.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_secp256r1_double(p: *mut [u32; 16]) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            in("t0") SECP256R1_DOUBLE,
            in("a0") p,
            in("a1") 0,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}

/// Adds two BN254 affine points in place (`*p += *q`).
///
/// # Safety
///
/// `p` and `q` are readable, initialized, four-byte-aligned arrays of 16 words
/// encoding finite affine points as LE x and y with distinct x coordinates.
/// `p` is writable for all 16 words.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_bn254_add(p: *mut [u32; 16], q: *const [u32; 16]) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            in("t0") BN254_ADD,
            in("a0") p,
            in("a1") q,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}

/// Doubles a BN254 affine point in place.
///
/// # Safety
///
/// `p` is a readable and writable, four-byte-aligned array of 16 initialized
/// words encoding a finite affine point as LE x and y with a nonzero y coordinate.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_bn254_double(p: *mut [u32; 16]) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            in("t0") BN254_DOUBLE,
            in("a0") p,
            in("a1") 0,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}

macro_rules! field_syscalls {
    ($($(#[$doc:meta])* $name:ident => $code:ident),* $(,)?) => {$(
        $(#[$doc])*
        ///
        /// # Safety
        /// Both operands must be initialized, four-byte-aligned, and readable for the
        /// stated number of words. `x` must also be writable. They may be identical.
        #[allow(unused_variables)]
        #[inline(always)]
        pub unsafe fn $name(x: *mut u32, y: *const u32) {
            #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
            unsafe {
                asm!("ecall", in("t0") $code, in("a0") x, in("a1") y);
            }
            #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
            unreachable!()
        }
    )*};
}

field_syscalls! {
    /// Add BN254 base-field operands (8 LE words), overwriting `x`.
    syscall_bn254_fp_addmod => BN254_FP_ADD,
    /// Subtract BN254 base-field operands (8 LE words), overwriting `x`.
    syscall_bn254_fp_submod => BN254_FP_SUB,
    /// Multiply BN254 base-field operands (8 LE words), overwriting `x`.
    syscall_bn254_fp_mulmod => BN254_FP_MUL,
    /// Add BN254 Fp2 operands (16 LE words: c0 then c1), overwriting `x`.
    syscall_bn254_fp2_addmod => BN254_FP2_ADD,
    /// Subtract BN254 Fp2 operands (16 LE words: c0 then c1), overwriting `x`.
    syscall_bn254_fp2_submod => BN254_FP2_SUB,
    /// Multiply BN254 Fp2 operands (16 LE words: c0 then c1), overwriting `x`.
    syscall_bn254_fp2_mulmod => BN254_FP2_MUL,
}

/// Multiplies two LE 256-bit integers modulo the supplied modulus, overwriting `x`.
///
/// # Safety
///
/// Both pointers must be four-byte aligned. `x` is readable and writable for
/// eight initialized words; `y_and_modulus` is readable for 16 initialized words
/// (eight for each operand). The syscall reads the inputs before overwriting `x`.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_uint256_mulmod(x: *mut [u32; 8], y_and_modulus: *const [u32; 16]) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            in("t0") UINT256_MUL,
            in("a0") x,
            in("a1") y_and_modulus,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}

/// Sets `result` to `(x * y) % modulus` (or low 256 bits when `modulus == 0`).
/// Multiplication is the only supported operation (`op == 0`).
///
/// Safe when `result` aliases `x`, `y`, or `modulus`: operands are copied
/// with overlap-safe `core::ptr::copy` before issuing `UINT256_MUL`.
///
/// # Safety
///
/// All pointers must be 4-byte aligned; `x`, `y`, and `modulus` must reference
/// 8 initialized LE `u32` words and `result` must be writable for 8 words.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn sys_bigint(
    result: *mut [u32; 8],
    op: u32,
    x: *const [u32; 8],
    y: *const [u32; 8],
    modulus: *const [u32; 8],
) {
    assert_eq!(op, 0, "unsupported sys_bigint op");
    const N: usize = 8;
    let mut concat_y_modulus = core::mem::MaybeUninit::<[u32; N * 2]>::uninit();
    unsafe {
        let result_ptr = result as *mut u32;
        let concat_ptr = concat_y_modulus.as_mut_ptr() as *mut u32;
        core::ptr::copy(y as *const u32, concat_ptr, N);
        core::ptr::copy(modulus as *const u32, concat_ptr.add(N), N);
        core::ptr::copy(x as *const u32, result_ptr, N);
        syscall_uint256_mulmod(
            result_ptr as *mut [u32; N],
            concat_ptr as *const [u32; N * 2],
        );
    }
}

/// Submit a `HINT_ORACLE` request with ABI-encoded selector and length in `packed`.
///
/// # Safety
///
/// `pointer` must address the initialized payload described by `packed`.
#[allow(unused_variables)]
#[inline(always)]
pub unsafe fn syscall_hint_oracle(packed: u32, pointer: *const u8) {
    #[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
    unsafe {
        asm!(
            "ecall",
            inout("t0") HINT_ORACLE => _,
            in("a0") packed,
            in("a1") pointer,
        );
    }
    #[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
    unreachable!()
}
