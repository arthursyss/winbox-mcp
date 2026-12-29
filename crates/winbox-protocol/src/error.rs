#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("operation timed out after {0:?}")]
    Timeout(std::time::Duration),

    #[error("authentication failed: {0}")]
    AuthRejected(String),

    #[error("protocol format error: {0}")]
    Format(String),

    #[error("message is not an M2 message (bad or missing magic)")]
    BadMagic,

    #[error("unexpected end of buffer: needed {needed} more bytes, {remaining} available")]
    UnexpectedEof { needed: usize, remaining: usize },

    #[error("unsupported M2 field type byte {0:#04x}")]
    UnknownType(u8),

    #[error("length mismatch: expected {expected}, got {actual}")]
    LengthMismatch { expected: usize, actual: usize },

    #[error("decrypted record HMAC verification failed")]
    HmacMismatch,

    #[error("decrypted record padding invalid")]
    BadPadding,

    #[error("router error reply: status={status:?} errno={errno:?} message={message:?}")]
    ServerError {
        status: Option<u64>,
        errno: Option<u64>,
        message: Option<String>,
    },
}

pub type Result<T> = std::result::Result<T, Error>;
