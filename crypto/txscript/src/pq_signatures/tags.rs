use kaspa_consensus_core::mass::{Gram, ScriptUnits};

use crate::pq_signatures::{PqSignatureError, shrincs, slh_dsa::SLH_DSA_SHA2_128_24};

/// The signature schemes `OpCheckSigPq` can verify, selected by its tag byte.
///
/// Further schemes (for example the FIPS 205 parameter sets, or the final SP 800-230 sets) are added the
/// same way: a new tag, its verifier, and a measured cost. Any other tag is rejected with an error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PqSigTag {
    /// SLH-DSA-SHA2-128-24, a limited-signature parameter set of NIST SP 800-230 initial public draft,
    /// "Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases" (April 2026, published
    /// 2026-04-13), Table 1. Its parameters follow the draft and may change when SP 800-230 is final; the
    /// final set is added under a new tag rather than by redefining this one.
    SlhDsaSha2_128_24 = 0x10,

    /// The stateless component of SHRINCS, BIP 363 in draft status (https://github.com/SHRINCS/shrincs-bip,
    /// `SHRINCS.md` and `impl/shrincs.py` at commit `c0cccc61c02ab0973f7e33aa88db2a12091b5439`, 2026-12-15),
    /// verified as the reference `shrincs_verify` does with an empty context string (see
    /// [`shrincs`](super::shrincs)). The values follow the draft and may change; a changed scheme is added
    /// under a new tag.
    ///
    /// The public key is the 48-byte SHRINCS public key `pk_seed || sl_root || sf_root` and the signature is
    /// a 5,777-byte stateless SHRINCS signature: the indicator byte `0xff` and an SLH-DSA signature with the
    /// SHRINCS parameters over `sf_root` and the transaction signature hash. A signature with any other
    /// indicator, including the draft's stateful signatures, is malformed and an error.
    ShrincsStateless = 0x20,
}

impl TryFrom<u8> for PqSigTag {
    type Error = PqSignatureError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        PqSigTag::ALL.into_iter().find(|tag| *tag as u8 == value).ok_or(PqSignatureError::UnknownTag(value))
    }
}

impl PqSigTag {
    /// Every supported tag, in tag order.
    pub const ALL: [PqSigTag; 2] = [PqSigTag::SlhDsaSha2_128_24, PqSigTag::ShrincsStateless];

    /// The public key length of this tag.
    pub const fn public_key_len(&self) -> usize {
        match self {
            PqSigTag::SlhDsaSha2_128_24 => SLH_DSA_SHA2_128_24.public_key_len(),
            PqSigTag::ShrincsStateless => shrincs::PUBLIC_KEY_LEN,
        }
    }

    /// The signature length of this tag, without the trailing sighash type byte.
    pub const fn signature_len(&self) -> usize {
        match self {
            PqSigTag::SlhDsaSha2_128_24 => SLH_DSA_SHA2_128_24.signature_len(),
            PqSigTag::ShrincsStateless => shrincs::STATELESS_SIGNATURE_LEN,
        }
    }

    /// Returns the cost (in script units) of one signature check with this tag, charged before it is verified.
    ///
    /// Prices are in multiples of one Schnorr signature operation at 1000 grams: `ceil(2 * T / T_schnorr)`,
    /// where `T` is the mean verification time with the tag and `T_schnorr` that of one Schnorr verification
    /// (`secp256k1` `verify_schnorr`). As for [`ZkTag::cost`](crate::zk_precompiles::tags::ZkTag::cost), they
    /// are fixed amounts of compute rather than multiples of `mass_per_sig_op`, which prices the secp256k1
    /// signature operations only.
    ///
    /// The times are release runs of `benches/pq_signatures.rs` on one aarch64 device, which verifies one test
    /// vector per tag. Each vector's time is scaled by its SHA-256 compression count to the mean count over
    /// random messages:
    ///
    /// - SLH-DSA-SHA2-128-24: in one run, `T_schnorr = 44.56 us` and 93.9 us for a vector of 302 compressions;
    ///   the mean of 299.5 gives `T = 93.1 us` and 5.
    /// - SHRINCS stateless: in a later run, its vector of 1683 compressions took 6.00 times the SLH-DSA-SHA2-128-24
    ///   vector, 563.1 us on the run above; the mean of 1578.6 gives `T = 528.2 us` and 24.
    ///
    /// The factor 2 covers signers who grind the randomizer `R` for messages whose WOTS+ digits are small,
    /// which makes the verifier walk longer hash chains. The most expensive message takes 1.33 times the mean
    /// compressions for SLH-DSA-SHA2-128-24 (398) and 1.77 times for SHRINCS stateless (2793), and `2^40`
    /// grinding work reaches at most about 1.20 and 1.53 times, so twice the mean bounds both.
    pub fn cost(&self) -> ScriptUnits {
        let schnorr_equivalents = match self {
            PqSigTag::SlhDsaSha2_128_24 => 5,
            PqSigTag::ShrincsStateless => 24,
        };
        Gram(1000 * schnorr_equivalents).into()
    }

    /// The highest cost among supported tags, charged by static estimates when the tag is unknown.
    pub fn max_cost() -> ScriptUnits {
        PqSigTag::ShrincsStateless.cost()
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
    fn tag_lengths() {
        assert_eq!((PqSigTag::SlhDsaSha2_128_24.public_key_len(), PqSigTag::SlhDsaSha2_128_24.signature_len()), (32, 3_856));
        assert_eq!((PqSigTag::ShrincsStateless.public_key_len(), PqSigTag::ShrincsStateless.signature_len()), (48, 5_777));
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
    fn max_cost_is_the_highest_tag_cost() {
        let max_cost = PqSigTag::ALL.into_iter().map(|tag| tag.cost()).max().unwrap_or(ScriptUnits(0));
        assert_eq!(PqSigTag::max_cost(), max_cost);
    }
}
