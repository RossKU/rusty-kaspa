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
    #[error("multisig bitmap length {0} is invalid, expected {1}")]
    InvalidMultiSigBitmapLength(usize, usize),
    #[error("multisig bitmap selects key index {0}, but there are {1} keys")]
    MultiSigBitmapKeyOutOfRange(usize, usize),
    #[error("multisig bitmap selects {0} keys for {1} signatures")]
    MultiSigBitmapSignerCount(usize, usize),
}
