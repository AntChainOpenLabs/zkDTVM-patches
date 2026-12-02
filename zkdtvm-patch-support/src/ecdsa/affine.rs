//! Implementation of an affine point, with acceleration for operations in the context of zkDTVM.
//!
//! The [`crate::ecdsa::ProjectivePoint`] type is mainly used in the `ecdsa-core` algorithms,
//! however, in some cases, the affine point is required.
//!
//! Note: When performing curve operations, accelerated crates for zkDTVM use affine arithmetic
//! instead of projective arithmetic for performance.
//!
//! The RustCrypto adapter structure and trait implementations derive from SP1's
//! zkVM library (see `crates/zkvm/lib/src/ecdsa/affine.rs` in SP1 v5.0.0 for a
//! public comparison, not an identified import commit). zkDTVM uses its own
//! limb-backed points and direct coordinate encoding here.

use super::{
    be_bytes_to_le_words, CurveAffinePointTrait, ECDSACurve, Field, FieldElement, POINT_LIMBS,
};

use core::ops::Neg;
use elliptic_curve::{
    ff::Field as _,
    group::GroupEncoding,
    point::{AffineCoordinates, DecompactPoint, DecompressPoint},
    sec1::{self, CompressedPoint, EncodedPoint, FromEncodedPoint, ToEncodedPoint},
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
    zeroize::DefaultIsZeroes,
    FieldBytes, PrimeField,
};

#[derive(Clone, Copy, Debug)]
pub struct AffinePoint<C: ECDSACurve> {
    pub inner: C::CurveAffinePoint,
}

impl<C: ECDSACurve> AffinePoint<C> {
    /// Create an affine point from the given field elements, without checking if the point is on
    /// the curve.
    pub fn from_field_elements_unchecked(x: FieldElement<C>, y: FieldElement<C>) -> Self {
        let mut limbs = [0; POINT_LIMBS];
        limbs[..8].copy_from_slice(&be_bytes_to_le_words(x.to_bytes().as_ref()));
        limbs[8..].copy_from_slice(&be_bytes_to_le_words(y.to_bytes().as_ref()));
        AffinePoint {
            inner: <C::CurveAffinePoint as CurveAffinePointTrait<POINT_LIMBS>>::new(limbs),
        }
    }

    /// Get the x and y field elements of the point.
    ///
    /// The returned elements are always normalized.
    pub fn field_elements(&self) -> (FieldElement<C>, FieldElement<C>) {
        if self.is_identity().into() {
            return (FieldElement::<C>::ZERO, FieldElement::<C>::ZERO);
        }

        let limbs = self.inner.limbs_ref();
        let x = FieldElement::<C>::from_bytes(&Self::coordinate_bytes(&limbs[..8])).unwrap();
        let y = FieldElement::<C>::from_bytes(&Self::coordinate_bytes(&limbs[8..])).unwrap();
        (x, y)
    }

    fn coordinate_bytes(words: &[u32]) -> FieldBytes<C> {
        let mut bytes = FieldBytes::<C>::default();
        for (word, chunk) in words.iter().rev().zip(bytes.chunks_exact_mut(4)) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        bytes
    }

    /// Get the generator point.
    pub fn generator() -> Self {
        AffinePoint { inner: C::CurveAffinePoint::GENERATOR }
    }

    /// Get the identity point.
    pub fn identity() -> Self {
        AffinePoint { inner: C::CurveAffinePoint::identity() }
    }

    /// Check if the point is the identity point.
    pub fn is_identity(&self) -> Choice {
        Choice::from(self.inner.is_identity() as u8)
    }
}

impl<C: ECDSACurve> FromEncodedPoint<C> for AffinePoint<C> {
    fn from_encoded_point(point: &EncodedPoint<C>) -> CtOption<Self> {
        match point.coordinates() {
            sec1::Coordinates::Identity => CtOption::new(Self::identity(), 1.into()),
            sec1::Coordinates::Compact { x } => Self::decompact(x),
            sec1::Coordinates::Compressed { x, y_is_odd } => {
                AffinePoint::<C>::decompress(x, Choice::from(y_is_odd as u8))
            }
            sec1::Coordinates::Uncompressed { x, y } => {
                let x = FieldElement::<C>::from_bytes(x);
                let y = FieldElement::<C>::from_bytes(y);

                x.and_then(|x| {
                    y.and_then(|y| {
                        let lhs = (y * y).normalize();
                        let rhs = (x * x * x) + (C::EQUATION_A * x) + C::EQUATION_B;

                        let point = Self::from_field_elements_unchecked(x, y);

                        CtOption::new(point, lhs.ct_eq(&rhs.normalize()))
                    })
                })
            }
        }
    }
}

impl<C: ECDSACurve> ToEncodedPoint<C> for AffinePoint<C> {
    fn to_encoded_point(&self, compress: bool) -> EncodedPoint<C> {
        if self.is_identity().into() {
            return EncodedPoint::<C>::identity();
        }

        let (x, y) = self.field_elements();
        EncodedPoint::<C>::from_affine_coordinates(&x.to_bytes(), &y.to_bytes(), compress)
    }
}

impl<C: ECDSACurve> DecompressPoint<C> for AffinePoint<C> {
    fn decompress(x_bytes: &FieldBytes<C>, y_is_odd: Choice) -> CtOption<Self> {
        FieldElement::<C>::from_bytes(x_bytes).and_then(|x| {
            let alpha = (x * x * x) + (C::EQUATION_A * x) + C::EQUATION_B;
            let beta = alpha.sqrt();

            beta.map(|beta| {
                let beta = beta.normalize();

                let y = FieldElement::<C>::conditional_select(
                    &beta.neg(),
                    &beta,
                    beta.is_odd().ct_eq(&y_is_odd),
                );

                AffinePoint::from_field_elements_unchecked(x, y.normalize())
            })
        })
    }
}

impl<C: ECDSACurve> DecompactPoint<C> for AffinePoint<C> {
    fn decompact(x_bytes: &FieldBytes<C>) -> CtOption<Self> {
        let point = Self::decompress(x_bytes, Choice::from(0));
        if C::DECOMPACT_SMALLEST_Y {
            point.map(|point| {
                let (x, y) = point.field_elements();
                let neg_y = y.neg().normalize();
                let select_neg = Choice::from((neg_y.to_bytes() < y.to_bytes()) as u8);
                let y = FieldElement::<C>::conditional_select(&y, &neg_y, select_neg);
                Self::from_field_elements_unchecked(x, y)
            })
        } else {
            point
        }
    }
}

impl<C: ECDSACurve> AffineCoordinates for AffinePoint<C> {
    type FieldRepr = FieldBytes<C>;

    fn x(&self) -> FieldBytes<C> {
        if bool::from(self.is_identity()) {
            FieldBytes::<C>::default()
        } else {
            Self::coordinate_bytes(&self.inner.limbs_ref()[..8])
        }
    }

    fn y_is_odd(&self) -> Choice {
        Choice::from((!bool::from(self.is_identity()) && self.inner.limbs_ref()[8] & 1 != 0) as u8)
    }
}

impl<C: ECDSACurve> ConditionallySelectable for AffinePoint<C> {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        if choice.into() {
            *b
        } else {
            *a
        }
    }
}

impl<C: ECDSACurve> ConstantTimeEq for AffinePoint<C> {
    fn ct_eq(&self, other: &Self) -> Choice {
        let (x1, y1) = self.field_elements();
        let (x2, y2) = other.field_elements();
        self.is_identity().ct_eq(&other.is_identity()) & x1.ct_eq(&x2) & y1.ct_eq(&y2)
    }
}

impl<C: ECDSACurve> PartialEq for AffinePoint<C> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl<C: ECDSACurve> Eq for AffinePoint<C> {}

impl<C: ECDSACurve> Default for AffinePoint<C> {
    fn default() -> Self {
        AffinePoint::identity()
    }
}

impl<C: ECDSACurve> DefaultIsZeroes for AffinePoint<C> {}

impl<C: ECDSACurve> GroupEncoding for AffinePoint<C> {
    type Repr = CompressedPoint<C>;

    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        EncodedPoint::<C>::from_bytes(bytes)
            .map(|point| CtOption::new(point, Choice::from(1)))
            .unwrap_or_else(|_| {
                let is_identity = bytes.ct_eq(&Self::Repr::default());
                CtOption::new(EncodedPoint::<C>::identity(), is_identity)
            })
            .and_then(|point| Self::from_encoded_point(&point))
    }

    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        Self::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Self::Repr {
        let encoded = self.to_encoded_point(true);
        let mut result = CompressedPoint::<C>::default();
        result[..encoded.len()].copy_from_slice(encoded.as_bytes());
        result
    }
}
