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
}
