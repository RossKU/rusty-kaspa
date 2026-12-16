//! Post-quantum signature verification for `OpCheckSigPq`.
//!
//! The scheme is selected by a tag byte (see [`tags::PqSigTag`]): SLH-DSA-SHA2-128-24 of the SP 800-230
//! initial public draft, verified by the in-house implementation in [`slh_dsa`], and the stateless
//! component of SHRINCS (BIP 363, draft), verified by [`shrincs`].

pub mod shrincs;
pub mod slh_dsa;
pub mod tags;
#[cfg(test)]
mod tests;

use crate::{data_stack::Stack, pq_signatures::tags::PqSigTag};
use kaspa_consensus_core::mass::ScriptUnits;
use kaspa_txscript_errors::TxScriptError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqSignatureError {
    #[error("Unknown tag: {0:#04x}")]
    UnknownTag(u8),
    #[error("Tag byte is missing")]
    MissingTag,
    #[error("Tag byte length {0} is invalid")]
    InvalidTagLength(usize),
    #[error("public key length {0} is invalid, expected {1}")]
    InvalidPublicKeyLength(usize, usize),
    #[error("signature length {0} is invalid, expected {1}")]
    InvalidSignatureLength(usize, usize),
    #[error("signature indicator {0:#04x} is not supported, expected 0xff")]
    UnsupportedSignatureIndicator(u8),
}

impl From<PqSignatureError> for TxScriptError {
    fn from(err: PqSignatureError) -> Self {
        TxScriptError::PqSignature(err.to_string())
    }
}

/// Pops the tag byte from the top of the stack and resolves it to a supported scheme.
pub(crate) fn parse_tag(dstack: &mut Stack) -> Result<PqSigTag, TxScriptError> {
    let tag_bytes = dstack.pop()?;
    match tag_bytes.as_slice() {
        [tag_byte] => Ok(PqSigTag::try_from(*tag_byte)?),
        [] => Err(PqSignatureError::MissingTag.into()),
        _ => Err(PqSignatureError::InvalidTagLength(tag_bytes.len()).into()),
    }
}

/// Verifies `sig` over `msg_hash` under `pub_key` with the scheme selected by `tag`.
///
/// Returns an error if the public key or signature does not have the exact length of the selected scheme,
/// or if a SHRINCS signature does not start with the stateless indicator, and `Ok(false)` if a well-formed
/// signature does not verify.
pub(crate) fn verify_pq_signature(tag: PqSigTag, pub_key: &[u8], sig: &[u8], msg_hash: &[u8]) -> Result<bool, TxScriptError> {
    if pub_key.len() != tag.public_key_len() {
        return Err(PqSignatureError::InvalidPublicKeyLength(pub_key.len(), tag.public_key_len()).into());
    }
    if sig.len() != tag.signature_len() {
        return Err(PqSignatureError::InvalidSignatureLength(sig.len(), tag.signature_len()).into());
    }
    match tag {
        PqSigTag::SlhDsaSha2_128_24 => Ok(slh_dsa::slh_verify(&slh_dsa::SLH_DSA_SHA2_128_24, msg_hash, sig, pub_key)),
        PqSigTag::ShrincsStateless => {
            // The length is checked above, so the signature has an indicator byte.
            let indicator = sig.first().copied().unwrap_or_default();
            if indicator != shrincs::STATELESS_INDICATOR {
                return Err(PqSignatureError::UnsupportedSignatureIndicator(indicator).into());
            }
            Ok(shrincs::verify_stateless(msg_hash, sig, pub_key))
        }
    }
}

/// Computes the cost (in script units) of a post-quantum signature check based on its tag byte.
pub fn compute_pq_sig_cost(tag: u8) -> ScriptUnits {
    PqSigTag::try_from(tag).map(|t| t.cost()).unwrap_or(PqSigTag::max_cost()) // Default to max cost for unknown tags
}
