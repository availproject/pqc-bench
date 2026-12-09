//! Avail's primary slot threshold, as `sc-consensus-babe` computes it.

/// Avail's BABE `c`, the probability a slot has a primary author: `PRIMARY_PROBABILITY` of the Avail runtime, (1, 4).
const AVAIL_PRIMARY_PROBABILITY: f64 = 0.25;

/// `calculate_primary_threshold` for one of `authority_count` authorities of equal weight, Avail's (`pallet_babe`
/// gives each weight 1): `p = 1 - (1 - c)^(1/n)` in `f64`, then `p · 2^128` rounded down, which Substrate takes exactly
/// through a rational. `None` for no authorities.
#[must_use]
pub fn avail_primary_threshold(authority_count: usize) -> Option<u128> {
    let count = f64::from(u32::try_from(authority_count).ok().filter(|&count| count > 0)?);
    let probability = 1.0 - (1.0 - AVAIL_PRIMARY_PROBABILITY).powf(1.0 / count);
    // A positive normal f64 below 1 is `mantissa · 2^(biased - 1075)`, so `p · 2^128` is the mantissa shifted by
    // `biased - 947`, at most 75 places up.
    let bits = probability.to_bits();
    let biased = i64::try_from((bits >> 52) & 0x7ff).ok()?;
    let mantissa = u128::from((bits & ((1 << 52) - 1)) | (1 << 52));
    let shift = biased - 947;
    let places = u32::try_from(shift.unsigned_abs()).ok()?;
    if shift >= 0 {
        mantissa.checked_shl(places)
    } else {
        Some(mantissa.checked_shr(places).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::avail_primary_threshold;

    #[test]
    fn one_authority_gets_c() {
        assert_eq!(avail_primary_threshold(1), Some(1 << 126));
    }

    #[test]
    fn more_authorities_share_c() {
        let one_in_four = avail_primary_threshold(4).unwrap_or_default();
        // 1 - 0.75^(1/4) = 0.0694...
        assert!(one_in_four > u128::MAX / 15 && one_in_four < u128::MAX / 14);
        assert!(avail_primary_threshold(1200) < avail_primary_threshold(600));
        assert_eq!(avail_primary_threshold(0), None);
    }
}
