//! A native Kerberos 5 GSS acceptor: what `SPNEGOAuthenticator` gets from the JDK's `GSSContext.acceptSecContext`
//! for an `Authorization: Negotiate` token, on a keytab (`KerberosServerSubjectAuthenticator`).
//!
//! The ASN.1 messages and the AES-CTS-HMAC-SHA1-96 encryption types come from the `picky-krb` crate (pure Rust);
//! the keytab file and the GSS-API / SPNEGO token envelope are plain TLV code here. Only the `aes128-cts-hmac-sha1-96`
//! and `aes256-cts-hmac-sha1-96` encryption types are supported (the crate has no RC4-HMAC or DES).

pub mod federation;
mod keytab;
mod token;

pub use keytab::{KeytabEntry, parse_keytab};
pub use token::{Accepted, accept};

/// Why a token was not accepted: the text the JDK's `GSSException` would carry is not contract, only that it failed.
#[derive(Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err<T>(what: impl Into<String>) -> Result<T, Error> {
    Err(Error(what.into()))
}

#[cfg(test)]
mod tests;
