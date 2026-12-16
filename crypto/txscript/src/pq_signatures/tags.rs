use std::ops::RangeInclusive;

use kaspa_consensus_core::mass::{Gram, ScriptUnits};

use crate::pq_signatures::{
    error::PqSignatureError,
    shrincs,
    slh_dsa::{self, SlhDsaParams},
};

/// Cost of a stateless SHRINCS signature check, in Schnorr signature operations (see [`PqSigTag::cost`]).
const SHRINCS_STATELESS_SCHNORR_EQUIVALENTS: u64 = 24;
/// Cost of a stateful SHRINCS signature check, in Schnorr signature operations (see [`PqSigTag::cost`]).
const SHRINCS_STATEFUL_SCHNORR_EQUIVALENTS: u64 = 8;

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
/// Tag `0x20` is SHRINCS, BIP 363 (draft); see [`PqSigTag::Shrincs`].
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

    /// SHRINCS, BIP 363, a Bitcoin BIP in draft status (https://github.com/SHRINCS/shrincs-bip, `SHRINCS.md`
    /// and `impl/shrincs.py` at commit `c0cccc61c02ab0973f7e33aa88db2a12091b5439`, 2026-12-15), verified as
    /// the reference `shrincs_verify` does with an empty context string (see [`shrincs`](super::shrincs)). The
    /// values follow the draft and may change; a changed scheme is added under a new tag.
    ///
    /// The public key is the 48-byte SHRINCS public key `pk_seed || sl_root || sf_root` and the signature
    /// is a complete SHRINCS signature, starting with the indicator byte that selects its component:
    /// `0xff` for the stateless component (SLH-DSA with the SHRINCS parameters, 5,777 bytes) and any
    /// other value for the stateful component (a WOTS+C signature in a flexible XMSS tree, 548 to 4,615
    /// bytes depending on the leaf depth). Both sign the same transaction signature hash as the other tags.
    ///
    /// The stateful component is a one-time signature scheme: the signer must keep state, and a wallet must
    /// never sign twice with the same leaf, including after restoring a key from its seed. A signer without
    /// reliable state uses the stateless component.
    Shrincs = 0x20,
}

impl TryFrom<u8> for PqSigTag {
    type Error = PqSignatureError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        PqSigTag::ALL.into_iter().find(|tag| *tag as u8 == value).ok_or(PqSignatureError::UnknownTag(value))
    }
}

impl PqSigTag {
    /// Every supported tag, in tag order.
    pub const ALL: [PqSigTag; 19] = [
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
        PqSigTag::Shrincs,
    ];

    /// The SLH-DSA parameter set this tag verifies, or `None` for [`PqSigTag::Shrincs`], whose signatures
    /// are not plain SLH-DSA signatures (see [`PqSigTag::public_key_len`] and
    /// [`PqSigTag::signature_len_range`] for its lengths).
    pub const fn params(&self) -> Option<&'static SlhDsaParams> {
        Some(match self {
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
            PqSigTag::Shrincs => return None,
        })
    }

    /// The public key length of this tag: 48 bytes for [`PqSigTag::Shrincs`].
    pub const fn public_key_len(&self) -> usize {
        match self.params() {
            Some(params) => params.public_key_len(),
            None => shrincs::PUBLIC_KEY_LEN,
        }
    }

    /// The shortest and longest signature of this tag: 548 to 5,777 bytes for [`PqSigTag::Shrincs`], a
    /// single length for every other tag.
    pub const fn signature_len_range(&self) -> RangeInclusive<usize> {
        match self.params() {
            Some(params) => params.signature_len()..=params.signature_len(),
            None => shrincs::STATEFUL_SIGNATURE_LEN_MIN..=shrincs::STATELESS_SIGNATURE_LEN,
        }
    }

    /// The exact length `sig` must have. SHRINCS signatures are variable-length and their first byte
    /// determines the length; an empty SHRINCS signature is measured against the stateless length.
    pub fn signature_len(&self, sig: &[u8]) -> usize {
        match self.params() {
            Some(params) => params.signature_len(),
            None => shrincs::signature_len(sig.first().copied().unwrap_or(shrincs::STATELESS_INDICATOR)),
        }
    }

    /// Returns the cost (in script units) of checking `sig` with this tag, charged before it is verified.
    /// For [`PqSigTag::Shrincs`] the indicator byte selects the path and its cost; a signature without one
    /// is charged [`PqSigTag::cost`]. For every other tag it is [`PqSigTag::cost`].
    pub fn signature_cost(&self, sig: &[u8]) -> ScriptUnits {
        match (self, sig.first()) {
            (PqSigTag::Shrincs, Some(&shrincs::STATELESS_INDICATOR)) => Gram(1000 * SHRINCS_STATELESS_SCHNORR_EQUIVALENTS).into(),
            (PqSigTag::Shrincs, Some(_)) => Gram(1000 * SHRINCS_STATEFUL_SCHNORR_EQUIVALENTS).into(),
            _ => self.cost(),
        }
    }

    /// Returns the cost (in script units) of one signature check with this tag. For [`PqSigTag::Shrincs`],
    /// whose path is not known until the signature is read, it is the higher of the two path costs.
    ///
    /// Prices are in multiples of one Schnorr signature operation at 1000 grams: `ceil(2 * T / T_schnorr)`,
    /// where `T` is the mean verification time with the tag and `T_schnorr` that of one Schnorr verification
    /// (`secp256k1` `verify_schnorr`), both measured in one release run of `benches/pq_signatures.rs` on one
    /// aarch64 device, with `T_schnorr = 44.56 us`. As for
    /// [`ZkTag::cost`](crate::zk_precompiles::tags::ZkTag::cost), they are fixed amounts of compute rather
    /// than multiples of `mass_per_sig_op`, which prices the secp256k1 signature operations only.
    ///
    /// The factor 2 covers signers who grind the randomizer `R` for messages whose WOTS+ digits are small,
    /// which makes the verifier walk longer hash chains than the mean an ordinary signature costs.
    /// For the 128s and 128f sets, `2^40` grinding work reaches about 1.6 times the mean verification
    /// time and no message reaches more than 1.78 to 1.88 times, so twice the mean bounds both.
    ///
    /// SHRINCS was measured in a later run of the same bench, so each of its times is scaled by the ratio of
    /// the SLH-DSA-SHA2-128s times of the two runs (738.6 us / 602.9 us) onto the baseline above:
    /// - stateless: 463.3 us for a reference vector needing 1682 SHA-256 compressions, scaled to the mean of
    ///   about 1578 for random signatures and onto the baseline, gives `T = 532.5 us` and 24. The draft's
    ///   maximum of 2792 compressions is 1.77 times that mean.
    /// - stateful: 139.4 us at leaf depth 255, which takes the draft's maximum of 509 compressions (254 plus
    ///   one per tree level, with no other signer-controlled variance), gives `T = 170.8 us` and 8. BIP 363
    ///   (commit `c0cccc61`) keeps that maximum: it narrowed the leaf index field to 4 bytes, but the index
    ///   is still hashed as 8 bytes, and the depth limit of 255 and the WOTS+C chains are unchanged.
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
            PqSigTag::Shrincs => {
                if SHRINCS_STATELESS_SCHNORR_EQUIVALENTS > SHRINCS_STATEFUL_SCHNORR_EQUIVALENTS {
                    SHRINCS_STATELESS_SCHNORR_EQUIVALENTS
                } else {
                    SHRINCS_STATEFUL_SCHNORR_EQUIVALENTS
                }
            }
        }
    }

    /// The highest cost among supported tags, charged by static estimates when the tag is unknown.
    pub fn max_cost() -> ScriptUnits {
        Gram(1000 * 421).into() // SLH-DSA-SHAKE-192f
    }
}

#[cfg(test)]
mod tests {
    use super::{PqSigTag, SHRINCS_STATEFUL_SCHNORR_EQUIVALENTS, SHRINCS_STATELESS_SCHNORR_EQUIVALENTS};
    use kaspa_consensus_core::mass::Gram;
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
            let mut name = format!("{tag:?}").to_lowercase().replace('_', "");
            if tag == PqSigTag::Shrincs {
                name += "stateless";
            }
            let params_name = tag.params().map_or("SHRINCS-Stateless", |params| params.name).to_lowercase().replace(['-', '_'], "");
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
    fn shrincs_cost_depends_on_the_path() {
        let shrincs = PqSigTag::Shrincs;
        let stateless = shrincs.signature_cost(&[0xff]);
        assert_eq!((shrincs.public_key_len(), shrincs.signature_len_range()), (48, 548..=5_777));
        assert_eq!(PqSigTag::SlhDsaSha2_128s.signature_len_range(), 7_856..=7_856);
        for indicator in [0x00, 0x01, 0xfe] {
            assert_eq!(shrincs.signature_cost(&[indicator, 0]), Gram(1000 * SHRINCS_STATEFUL_SCHNORR_EQUIVALENTS).into());
        }
        assert_eq!(stateless, Gram(1000 * SHRINCS_STATELESS_SCHNORR_EQUIVALENTS).into());
        // Without an indicator, and wherever the path is not known, the higher cost is charged.
        assert_eq!(shrincs.signature_cost(&[]), shrincs.cost());
        assert_eq!(shrincs.cost(), stateless.max(shrincs.signature_cost(&[0x00])));
        assert_eq!(super::super::compute_pq_sig_cost(PqSigTag::Shrincs as u8), shrincs.cost());
        // Every other tag charges its fixed cost.
        for tag in PqSigTag::ALL.into_iter().filter(|tag| *tag != PqSigTag::Shrincs) {
            assert_eq!(tag.signature_cost(&[0xff]), tag.cost(), "{tag:?}");
        }
    }

    #[test]
    fn max_cost_matches_hardcoded_value() {
        let max_cost = PqSigTag::ALL.into_iter().map(|tag| tag.cost()).max().unwrap_or(ScriptUnits(0));
        assert_eq!(PqSigTag::max_cost(), max_cost);
    }
}
