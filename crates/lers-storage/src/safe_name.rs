use crate::storage_error::StorageError;

/// Maximum length in bytes of a single path component (`NAME_MAX` on common file systems).
const MAX_LEN: usize = 255;

/// Checks that a name can safely be used as a single directory name.
///
/// The name must not contain path separators, must not start with `.` (which rules out `.`,
/// `..` and hidden files), and may contain only ASCII letters, digits, `-`, `_` and `.`.
pub(crate) fn validate(kind: &'static str, input: &str) -> Result<(), StorageError> {
    let reject = |reason| {
        Err(StorageError::InvalidName {
            kind,
            input: input.to_owned(),
            reason,
        })
    };
    if input.is_empty() || input.len() > MAX_LEN {
        return reject("length must be between 1 and 255 bytes");
    }
    if input.starts_with('.') {
        return reject("must not start with `.`");
    }
    if !input.bytes().all(is_allowed) {
        return reject("must contain only ASCII letters, digits, `-`, `_` and `.`");
    }
    Ok(())
}

pub(crate) fn is_allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}
