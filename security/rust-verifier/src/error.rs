// SPDX-License-Identifier: MPL-2.0
//! Stable error codes, the same strings the Python reference verifier uses.

use std::fmt;

/// Why a bundle was rejected. `as_str` gives the stable code printed by the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// `manifest.sig` is malformed or too large.
    BadSignatureFile,
    /// The signing key is not trusted, is revoked, or no usable key exists.
    UnknownKey,
    /// The Ed25519 signature does not match the manifest bytes.
    BadSignature,
    /// The manifest is not valid strict JSON or breaks a schema rule.
    BadManifest,
    /// The manifest needs a newer engine API.
    UnsupportedEngine,
    /// `sequence` is not newer than the highest sequence ever applied.
    Rollback,
    /// The manifest has expired.
    Expired,
    /// The manifest is dated in the future.
    NotYetValid,
    /// The clock is behind the last time definitions were applied.
    Clock,
    /// A listed file is missing, not a regular file, or has the wrong size or hash.
    FileMismatch,
    /// The trust store holds an inconsistent key file.
    Corrupt,
    /// An operating-system error (missing directory, unreadable file).
    Io,
}

impl Code {
    /// The stable code string, for example `bad_signature`.
    pub fn as_str(self) -> &'static str {
        match self {
            Code::BadSignatureFile => "bad_signature_file",
            Code::UnknownKey => "unknown_key",
            Code::BadSignature => "bad_signature",
            Code::BadManifest => "bad_manifest",
            Code::UnsupportedEngine => "unsupported_engine",
            Code::Rollback => "rollback",
            Code::Expired => "expired",
            Code::NotYetValid => "not_yet_valid",
            Code::Clock => "clock",
            Code::FileMismatch => "file_mismatch",
            Code::Corrupt => "corrupt",
            Code::Io => "io",
        }
    }

    /// True for operational errors (CLI exit 2) rather than verdicts (CLI exit 1).
    pub fn is_operational(self) -> bool {
        matches!(self, Code::Io)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed rejection: a stable code plus a message that never echoes raw untrusted text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    code: Code,
    message: String,
}

impl VerifyError {
    /// New error with a code and message.
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        VerifyError {
            code,
            message: message.into(),
        }
    }

    /// The stable code.
    pub fn code(&self) -> Code {
        self.code
    }

    /// The human-readable message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for VerifyError {}
