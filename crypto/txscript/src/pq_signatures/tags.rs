use kaspa_consensus_core::mass::{Gram, ScriptUnits};

use crate::pq_signatures::{
    error::PqSignatureError,
    slh_dsa::{self, SlhDsaParams},
};

/// The signature schemes `OpCheckSigPq` can verify, selected by its tag byte.
///
/// Tags `0x01..=0x0c` are the twelve parameter sets of FIPS 205 (SLH-DSA), in the order of FIPS 205
/// Table 2. They are final and never change meaning.
///
/// Tags `0x10..=0x15` are the six limited-signature parameter sets of NIST SP 800-230 initial public
/// draft, "Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases" (April 2026, published
/// 2026-04-13), in the order of its Table 1. Their parameters follow the draft and may change when
/// SP 800-230 is final; the final sets are added under new tags rather than by redefining these.
///
/// Further schemes (for example other SP 800-230 sets, or other standardized post-quantum signature
/// schemes) are added the same way: a new tag, its verifier, and a measured cost. Any other tag is
/// rejected with an error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PqSigTag {
    SlhDsaSha2_128s = 0x01,
    SlhDsaShake128s = 0x02,
    SlhDsaSha2_128f = 0x03,
    SlhDsaShake128f = 0x04,
    SlhDsaSha2_192s = 0x05,
    SlhDsaShake192s = 0x06,
    SlhDsaSha2_192f = 0x07,
    SlhDsaShake192f = 0x08,
    SlhDsaSha2_256s = 0x09,
    SlhDsaShake256s = 0x0a,
    SlhDsaSha2_256f = 0x0b,
    SlhDsaShake256f = 0x0c,

    SlhDsaSha2_128_24 = 0x10,
    SlhDsaShake128_24 = 0x11,
    SlhDsaSha2_192_24 = 0x12,
    SlhDsaShake192_24 = 0x13,
    SlhDsaSha2_256_24 = 0x14,
    SlhDsaShake256_24 = 0x15,
}

impl TryFrom<u8> for PqSigTag {
    type Error = PqSignatureError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        PqSigTag::ALL.into_iter().find(|tag| *tag as u8 == value).ok_or(PqSignatureError::UnknownTag(value))
    }
}

impl PqSigTag {
    /// Every supported tag, in tag order.
    pub const ALL: [PqSigTag; 18] = [
        PqSigTag::SlhDsaSha2_128s,
        PqSigTag::SlhDsaShake128s,
        PqSigTag::SlhDsaSha2_128f,
        PqSigTag::SlhDsaShake128f,
        PqSigTag::SlhDsaSha2_192s,
        PqSigTag::SlhDsaShake192s,
        PqSigTag::SlhDsaSha2_192f,
        PqSigTag::SlhDsaShake192f,
        PqSigTag::SlhDsaSha2_256s,
        PqSigTag::SlhDsaShake256s,
        PqSigTag::SlhDsaSha2_256f,
        PqSigTag::SlhDsaShake256f,
        PqSigTag::SlhDsaSha2_128_24,
        PqSigTag::SlhDsaShake128_24,
        PqSigTag::SlhDsaSha2_192_24,
        PqSigTag::SlhDsaShake192_24,
        PqSigTag::SlhDsaSha2_256_24,
        PqSigTag::SlhDsaShake256_24,
    ];

    /// The SLH-DSA parameter set selected by this tag.
    pub const fn params(&self) -> &'static SlhDsaParams {
        match self {
            PqSigTag::SlhDsaSha2_128s => &slh_dsa::SLH_DSA_SHA2_128S,
            PqSigTag::SlhDsaShake128s => &slh_dsa::SLH_DSA_SHAKE_128S,
            PqSigTag::SlhDsaSha2_128f => &slh_dsa::SLH_DSA_SHA2_128F,
            PqSigTag::SlhDsaShake128f => &slh_dsa::SLH_DSA_SHAKE_128F,
            PqSigTag::SlhDsaSha2_192s => &slh_dsa::SLH_DSA_SHA2_192S,
            PqSigTag::SlhDsaShake192s => &slh_dsa::SLH_DSA_SHAKE_192S,
            PqSigTag::SlhDsaSha2_192f => &slh_dsa::SLH_DSA_SHA2_192F,
            PqSigTag::SlhDsaShake192f => &slh_dsa::SLH_DSA_SHAKE_192F,
            PqSigTag::SlhDsaSha2_256s => &slh_dsa::SLH_DSA_SHA2_256S,
            PqSigTag::SlhDsaShake256s => &slh_dsa::SLH_DSA_SHAKE_256S,
            PqSigTag::SlhDsaSha2_256f => &slh_dsa::SLH_DSA_SHA2_256F,
            PqSigTag::SlhDsaShake256f => &slh_dsa::SLH_DSA_SHAKE_256F,
            PqSigTag::SlhDsaSha2_128_24 => &slh_dsa::SLH_DSA_SHA2_128_24,
            PqSigTag::SlhDsaShake128_24 => &slh_dsa::SLH_DSA_SHAKE_128_24,
            PqSigTag::SlhDsaSha2_192_24 => &slh_dsa::SLH_DSA_SHA2_192_24,
            PqSigTag::SlhDsaShake192_24 => &slh_dsa::SLH_DSA_SHAKE_192_24,
            PqSigTag::SlhDsaSha2_256_24 => &slh_dsa::SLH_DSA_SHA2_256_24,
            PqSigTag::SlhDsaShake256_24 => &slh_dsa::SLH_DSA_SHAKE_256_24,
        }
    }

    /// Returns the cost (in script units) of one signature check with this tag.
    ///
    /// Prices are in multiples of one Schnorr signature operation at 1000 grams: the measured mean
    /// verification time relative to one Schnorr verification (`benches/pq_signatures.rs`), times 2,
    /// rounded up. As for [`ZkTag::cost`](crate::zk_precompiles::tags::ZkTag::cost), they are fixed
    /// amounts of compute rather than multiples of `mass_per_sig_op`, which prices the secp256k1
    /// signature operations only.
    ///
    /// The margin covers signers who grind the randomizer `R` for messages whose WOTS+ digits are small,
    /// which makes the verifier walk longer hash chains than the mean an ordinary signature costs.
    /// For the 128s and 128f sets, `2^40` grinding work reaches about 1.6 times the mean verification
    /// time and no message reaches more than 1.78 to 1.88 times, so twice the mean bounds both.
    pub fn cost(&self) -> ScriptUnits {
        Gram(1000 * self.schnorr_equivalents()).into()
    }

    const fn schnorr_equivalents(&self) -> u64 {
        match self {
            PqSigTag::SlhDsaSha2_128s => 34,
            PqSigTag::SlhDsaShake128s => 93,
            PqSigTag::SlhDsaSha2_128f => 102,
            PqSigTag::SlhDsaShake128f => 302,
            PqSigTag::SlhDsaSha2_192s => 49,
            PqSigTag::SlhDsaShake192s => 140,
            PqSigTag::SlhDsaSha2_192f => 137,
            PqSigTag::SlhDsaShake192f => 421,
            PqSigTag::SlhDsaSha2_256s => 67,
            PqSigTag::SlhDsaShake256s => 205,
            PqSigTag::SlhDsaSha2_256f => 141,
            PqSigTag::SlhDsaShake256f => 416,
            PqSigTag::SlhDsaSha2_128_24 => 5,
            PqSigTag::SlhDsaShake128_24 => 12,
            PqSigTag::SlhDsaSha2_192_24 => 9,
            PqSigTag::SlhDsaShake192_24 => 23,
            PqSigTag::SlhDsaSha2_256_24 => 10,
            PqSigTag::SlhDsaShake256_24 => 27,
        }
    }

    /// The highest cost among supported tags, charged by static estimates when the tag is unknown.
    pub fn max_cost() -> ScriptUnits {
        Gram(1000 * 421).into() // SLH-DSA-SHAKE-192f
    }
}

#[cfg(test)]
mod tests {
    use super::PqSigTag;
    use kaspa_consensus_core::{
        config::params::MAINNET_PARAMS,
        mass::{ComputeBudget, SCRIPT_UNITS_PER_GRAM, ScriptUnits},
    };

    #[test]
    fn tag_round_trip() {
        for tag in PqSigTag::ALL {
            assert_eq!(PqSigTag::try_from(tag as u8).unwrap(), tag);
        }
        for value in 0..=u8::MAX {
            assert_eq!(PqSigTag::try_from(value).is_ok(), PqSigTag::ALL.iter().any(|tag| *tag as u8 == value), "{value:#04x}");
        }
    }

    #[test]
    fn tags_select_the_named_parameter_set() {
        for tag in PqSigTag::ALL {
            let name = format!("{tag:?}").to_lowercase().replace('_', "");
            let params_name = tag.params().name.to_lowercase().replace(['-', '_'], "");
            assert_eq!(name, params_name, "{tag:?}");
        }
    }

    #[test]
    fn cost_fits_block_and_input_budget() {
        let block_script_units = MAINNET_PARAMS.block_mass_limits.compute * SCRIPT_UNITS_PER_GRAM;
        let input_script_units = ScriptUnits::from(ComputeBudget(u16::MAX));
        for tag in PqSigTag::ALL {
            assert!(tag.cost().0 <= block_script_units, "{tag:?}");
            assert!(tag.cost() <= input_script_units, "{tag:?}");
        }
    }

    #[test]
    fn max_cost_matches_hardcoded_value() {
        let max_cost = PqSigTag::ALL.into_iter().map(|tag| tag.cost()).max().unwrap_or(ScriptUnits(0));
        assert_eq!(PqSigTag::max_cost(), max_cost);
    }
}
