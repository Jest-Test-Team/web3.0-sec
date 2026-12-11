use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidKey(String),
    InvalidSignature(String),
    VerificationFailed { kid: String },
    UnknownKey(String),
    KeyNotValid { kid: String, reason: String },
    Policy(String),
    Encoding(String),
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidKey(m) => write!(f, "invalid key: {m}"),
            Error::InvalidSignature(m) => write!(f, "invalid signature encoding: {m}"),
            Error::VerificationFailed { kid } => write!(f, "signature by {kid} does not verify"),
            Error::UnknownKey(k) => write!(f, "unknown key id {k}"),
            Error::KeyNotValid { kid, reason } => write!(f, "key {kid} not valid: {reason}"),
            Error::Policy(m) => write!(f, "policy not satisfied: {m}"),
            Error::Encoding(m) => write!(f, "encoding: {m}"),
            Error::Io(m) => write!(f, "io: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ceg_jcs::Error> for Error {
    fn from(e: ceg_jcs::Error) -> Self {
        Error::Encoding(e.to_string())
    }
}
