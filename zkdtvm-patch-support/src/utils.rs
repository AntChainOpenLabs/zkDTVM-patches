use alloc::vec::Vec;

/// Guest affine encoding with N total u32 words: x then y, each N/2 little-endian words.
/// Raw constructors do not validate canonical coordinates, curve membership, or subgroup order.
pub trait AffinePoint<const N: usize>: Clone + Sized {
    const DECOMPACT_SMALLEST_Y: bool = false;

    /// The generator.
    const GENERATOR: Self;

    /// Wrap raw limbs without validating coordinates or curve membership.
    fn new(limbs: [u32; N]) -> Self;

    /// Creates a new [`AffinePoint`] that corresponds to the identity point.
    fn identity() -> Self;

    /// Borrow coordinate limbs; the infinity representation has no limbs and panics.
    fn limbs_ref(&self) -> &[u32; N];

    /// Returns a mutable reference to the limbs. If the point is the infinity point, this will
    /// panic.
    fn limbs_mut(&mut self) -> &mut [u32; N];

    /// Test the point type's identity representation.
    fn is_identity(&self) -> bool;

    /// Creates a point from exactly `N * 4` little-endian bytes, x followed by y.
    fn from_le_bytes(bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), N * 4, "invalid point encoding width");
        Self::new(core::array::from_fn(|i| {
            u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
        }))
    }

    /// Encodes the coordinates as little-endian bytes, x followed by y.
    fn to_le_bytes(&self) -> Vec<u8> {
        self.limbs_ref().iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// Raw finite-point addition; Weierstrass operands require distinct x coordinates modulo p.
    fn add_assign(&mut self, other: &Self);

    /// Adds the given [`AffinePoint`] to `self` using complete addition when overridden.
    fn complete_add_assign(&mut self, other: &Self) {
        self.add_assign(other);
    }

    /// Doubles `self`.
    fn double(&mut self);

    /// Multiply by exactly N/2 little-endian u32 scalar words; panics on another width.
    fn mul_assign(&mut self, scalar: &[u32]) {
        assert_eq!(scalar.len(), N / 2, "invalid scalar width");
        if self.is_identity() {
            return;
        }

        let mut res: Self = Self::identity();
        let mut temp = self.clone();

        for &words in scalar.iter() {
            for i in 0..32 {
                if (words >> i) & 1 == 1 {
                    res.complete_add_assign(&temp);
                }
                temp.double();
            }
        }

        *self = res;
    }

    /// Compute a_scalar * a + b_scalar * b; each LE scalar must contain exactly N/2 words.
    fn double_scalar_mul(a_scalar: &[u32], a: Self, b_scalar: &[u32], b: Self) -> Self {
        assert_eq!(a_scalar.len(), N / 2, "invalid first scalar width");
        assert_eq!(b_scalar.len(), N / 2, "invalid second scalar width");
        let mut res = Self::identity();
        // A shared high-to-low accumulator needs at most one double per bit for both scalars.
        for (&a_word, &b_word) in a_scalar.iter().zip(b_scalar).rev() {
            for bit in (0..32).rev() {
                if !res.is_identity() {
                    res.double();
                }
                if (a_word >> bit) & 1 != 0 {
                    res.complete_add_assign(&a);
                }
                if (b_word >> bit) & 1 != 0 {
                    res.complete_add_assign(&b);
                }
            }
        }
        res
    }
}

#[derive(Copy, Clone, Debug)]
/// Infinity or raw affine coordinates, using N/2 little-endian u32 words per coordinate.
pub enum WeierstrassPoint<const N: usize> {
    /// Identity without an affine coordinate encoding.
    Infinity,
    /// Unvalidated x || y coordinate words.
    Affine([u32; N]),
}

/// A trait for affine points on Weierstrass curves.
pub trait WeierstrassAffinePoint<const N: usize>: AffinePoint<N> {
    /// The infinity point representation of the Weierstrass curve.
    fn infinity() -> Self;

    /// Returns true if the point is the infinity point.
    fn is_infinity(&self) -> bool;

    /// Performs complete addition of two [`AffinePoint`]s on a Weierstrass curve
    /// according to the Zcash complete addition specification.
    fn weierstrass_add_assign(&mut self, other: &Self) {
        if self.is_infinity() {
            *self = other.clone();
            return;
        }
        if other.is_infinity() {
            return;
        }

        let p1 = self.limbs_mut();
        let p2 = other.limbs_ref();

        if p1 == p2 {
            self.double();
            return;
        }
        if p1[..N / 2] == p2[..N / 2] {
            *self = Self::infinity();
            return;
        }
        self.add_assign(other);
    }
}
