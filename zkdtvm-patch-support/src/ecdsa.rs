//! An implementation of the types needed for [`CurveArithmetic`].
//!
//! [`CurveArithmetic`] is a trait that is used in [RustCrypto ECDSA](https://github.com/RustCrypto/signatures).
//!
//! [`CurveArithmetic`] contains all the types needed to implement the ECDSA algorithm over some
//! curve.
//!
//! This implementation is specifically for use inside of zkDTVM, and internally uses zkDTVM's
//! Weierstrass precompiles.
//!
//! In summary, zkDTVM overrides curve arithmetic entirely, and patches upstream field operations
//! to be more efficient in the VM, such as `sqrt` or `inverse`.
//!
//! This curve/field adapter interface derives from SP1's zkVM library and is
//! retained for the suite's RustCrypto patches. The point modules describe the
//! subsequent zkDTVM representation and arithmetic changes. Public comparison:
//! [SP1 v5.0.0](https://github.com/succinctlabs/sp1/blob/v5.0.0/crates/zkvm/lib/src/ecdsa.rs);
//! this reference does not identify the exact historical import commit.

use crate::utils::AffinePoint as CurveAffinePointTrait;

use core::{fmt::Debug, ops::Neg};
use elliptic_curve::{
    ff, generic_array::typenum::consts::U32, subtle::CtOption, CurveArithmetic, FieldBytes,
};

#[inline]
fn be_bytes_to_le_words(bytes: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|i| {
        let offset = 28 - i * 4;
        u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
    })
}

/// The affine point type for zkDTVM.
pub mod affine;
pub use affine::AffinePoint;

/// The projective point type for zkDTVM.
pub mod projective;
pub use projective::ProjectivePoint;

/// NOTE: The only supported ECDSA curves are secp256k1 and secp256r1, which both
/// have 8 limbs in their field elements.
const POINT_LIMBS: usize = 8 * 2;

/// The number of bytes in a field element as an [`elliptic_curve::generic_array::U32`].
#[allow(non_camel_case_types)]
type FIELD_BYTES_SIZE = U32;

/// A [`CurveArithmetic`] extension for zkDTVM acceleration.
///
/// Patched crates implement this trait to take advantage of zkDTVM-specific acceleration in the
/// zkVM context.
///
/// This adapter supports the cofactor-one secp256k1 and secp256r1 curves with 32-byte
/// base-field elements. CofactorGroup relies on the full curve having cofactor one.
pub trait ECDSACurve
where
    Self: CurveArithmetic<
        FieldBytesSize = FIELD_BYTES_SIZE,
        AffinePoint = AffinePoint<Self>,
        ProjectivePoint = ProjectivePoint<Self>,
    >,
{
    type FieldElement: Field<Self> + Neg<Output = Self::FieldElement>;

    /// The underlying [`CurveAffinePointTrait`] implementation.
    type CurveAffinePoint: ECDSAPoint;

    /// Choose the numerically smaller root when decoding a compact point.
    const DECOMPACT_SMALLEST_Y: bool = Self::CurveAffinePoint::DECOMPACT_SMALLEST_Y;

    /// The `a` coefficient in the curve equation.
    const EQUATION_A: Self::FieldElement;

    /// The `b` coefficient in the curve equation.
    const EQUATION_B: Self::FieldElement;
}

/// Alias trait for the [`ff::PrimeField`] with 32 byte field elements.
///
/// Note: All bytes should be considered to be in big-endian format.
pub trait Field<C: ECDSACurve>: ff::PrimeField {
    /// Create an instance of self from a FieldBytes.
    fn from_bytes(bytes: &FieldBytes<C>) -> CtOption<Self>;

    /// Convert self to a FieldBytes.
    ///
    /// Note: Implementers should ensure these methods normalize first.
    fn to_bytes(self) -> FieldBytes<C>;

    /// Ensure the field element is normalized.
    fn normalize(self) -> Self;
}

pub type FieldElement<C> = <C as ECDSACurve>::FieldElement;

/// Alias trait for the [`CurveAffinePointTrait`] with 32 byte field elements.
pub trait ECDSAPoint:
    CurveAffinePointTrait<POINT_LIMBS> + Clone + Copy + Debug + Send + Sync
{
}

impl<P> ECDSAPoint for P where
    P: CurveAffinePointTrait<POINT_LIMBS> + Clone + Copy + Debug + Send + Sync
{
}
