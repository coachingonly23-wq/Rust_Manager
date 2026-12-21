use std::fmt;

/// Result alias used across the whole crate.
pub type Result<T> = std::result::Result<T, RvError>;

/// The single common error type of RV-Tools.
///
/// Every fallible operation in the crate returns this type (wrapped in
/// [`Result`]) so malformed input is always reported as a value, never
/// as a panic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RvError {
    /// An underlying I/O operation failed (message preserved).
    Io(String),
    /// A required path / entry does not exist.
    NotFound(String),
    /// Caller supplied an invalid argument.
    InvalidArgument(String),
    /// Input bytes are structurally invalid (bad magic, bad offsets, ...).
    InvalidData(String),
    /// Input ended before a field could be read.
    Truncated {
        /// Byte offset at which reading was attempted.
        offset: usize,
        /// How many bytes were needed.
        needed: usize,
        /// Total input length.
        len: usize,
        /// Human-readable context (which field was being read).
        context: String,
    },
    /// The feature / variant is recognised but not supported.
    Unsupported(String),
    /// A parse error with a source offset for diagnostics.
    Parse { offset: usize, message: String },
}

impl RvError {
    pub fn invalid_data(msg: impl Into<String>) -> Self {
        RvError::InvalidData(msg.into())
    }

    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        RvError::InvalidArgument(msg.into())
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        RvError::NotFound(msg.into())
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        RvError::Unsupported(msg.into())
    }

    pub fn parse(offset: usize, msg: impl Into<String>) -> Self {
        RvError::Parse {
            offset,
            message: msg.into(),
        }
    }

    pub fn truncated(offset: usize, needed: usize, len: usize, context: impl Into<String>) -> Self {
        RvError::Truncated {
            offset,
            needed,
            len,
            context: context.into(),
        }
    }
}

impl fmt::Display for RvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RvError::Io(msg) => write!(f, "io error: {msg}"),
            RvError::NotFound(msg) => write!(f, "not found: {msg}"),
            RvError::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            RvError::InvalidData(msg) => write!(f, "invalid data: {msg}"),
            RvError::Truncated {
                offset,
                needed,
                len,
                context,
            } => write!(
                f,
                "truncated input at offset {offset}: needed {needed} byte(s) for {context}, input length is {len}"
            ),
            RvError::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            RvError::Parse { offset, message } => {
                write!(f, "parse error at offset {offset}: {message}")
            }
        }
    }
}

impl std::error::Error for RvError {}

impl From<std::io::Error> for RvError {
    fn from(e: std::io::Error) -> Self {
        RvError::Io(e.to_string())
    }
}

impl From<std::string::FromUtf8Error> for RvError {
    fn from(e: std::string::FromUtf8Error) -> Self {
        RvError::InvalidData(format!("invalid UTF-8: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_context() {
        let e = RvError::truncated(4, 8, 10, "string_id");
        let s = e.to_string();
        assert!(s.contains("offset 4"), "{s}");
        assert!(s.contains("string_id"), "{s}");
    }

    #[test]
    fn io_error_conversion() {
        let e: RvError = std::io::Error::new(std::io::ErrorKind::NotFound, "gone").into();
        assert!(matches!(e, RvError::Io(_)));
        assert!(e.to_string().contains("gone"));
    }
}
