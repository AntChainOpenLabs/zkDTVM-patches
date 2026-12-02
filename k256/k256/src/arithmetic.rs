//! A pure-Rust implementation of group operations on secp256k1.

#[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
pub(crate) mod affine;
mod field;
#[cfg(all(
    feature = "hash2curve",
    not(all(target_os = "zkvm", target_vendor = "risc0"))
))]
mod hash2curve;
#[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
mod mul;
#[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
pub(crate) mod projective;
pub(crate) mod scalar;

#[cfg(test)]
mod dev;

pub use field::FieldElement;

#[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
pub use self::{affine::AffinePoint, projective::ProjectivePoint, scalar::Scalar};

#[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
mod zkvm {
    use super::{scalar, FieldElement, Secp256k1};
    use elliptic_curve::{subtle::CtOption, FieldBytes};

    /// zkDTVM affine point
    pub type AffinePoint = zkdtvm_patch_support::ecdsa::AffinePoint<Secp256k1>;
    /// Projective point for the zkDTVM guest
    pub type ProjectivePoint = zkdtvm_patch_support::ecdsa::ProjectivePoint<Secp256k1>;
    /// Scalar for the zkDTVM guest
    pub type Scalar = scalar::Scalar;

    impl zkdtvm_patch_support::ecdsa::ECDSACurve for Secp256k1 {
        type FieldElement = FieldElement;
        type CurveAffinePoint = zkdtvm_patch_support::secp256k1::Secp256k1Point;

        /// a = 0
        const EQUATION_A: FieldElement = FieldElement::from_bytes_unchecked(&[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ]);

        const EQUATION_B: FieldElement = super::CURVE_EQUATION_B;
    }

    impl zkdtvm_patch_support::ecdsa::Field<Secp256k1> for FieldElement {
        fn from_bytes(bytes: &FieldBytes<Secp256k1>) -> CtOption<Self> {
            // Only parses canonical form
            Self::from_bytes(bytes)
        }

        fn to_bytes(self) -> FieldBytes<Secp256k1> {
            // internally calls `normalize`
            FieldElement::to_bytes(self)
        }

        fn normalize(self) -> Self {
            FieldElement::normalize(&self)
        }
    }
}

#[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
pub use zkvm::{AffinePoint, ProjectivePoint, Scalar};

use crate::Secp256k1;

use elliptic_curve::CurveArithmetic;

impl CurveArithmetic for Secp256k1 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

const CURVE_EQUATION_B_SINGLE: u32 = 7u32;

#[rustfmt::skip]
pub(crate) const CURVE_EQUATION_B: FieldElement = FieldElement::from_bytes_unchecked(&[
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, CURVE_EQUATION_B_SINGLE as u8,
]);

#[cfg(test)]
mod tests {
    use super::CURVE_EQUATION_B;
    use hex_literal::hex;

    const CURVE_EQUATION_B_BYTES: [u8; 32] =
        hex!("0000000000000000000000000000000000000000000000000000000000000007");

    #[test]
    fn verify_constants() {
        assert_eq!(CURVE_EQUATION_B.to_bytes(), CURVE_EQUATION_B_BYTES.into());
    }

    #[test]
    fn generate_secret_key() {
        use crate::SecretKey;
        use elliptic_curve::rand_core::OsRng;
        let key = SecretKey::random(&mut OsRng);

        // Sanity check
        assert!(!key.to_bytes().iter().all(|b| *b == 0))
    }
}
