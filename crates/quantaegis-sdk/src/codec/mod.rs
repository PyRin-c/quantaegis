//! Private codec building blocks for the RFC 9935 / RFC 9881 / RFC 9909 key-format modules:
//! a zeroize-on-drop buffer for secret intermediates ([`SecretVec`]), constant-time base64 for PEM
//! bodies ([`base64`]), and RFC 5958 `OneAsymmetricKey` framing ([`pkcs8`]).

pub(crate) mod base64;
#[cfg(any(feature = "hpke", feature = "cms"))]
pub(crate) mod hkdf_sha256;
pub(crate) mod pkcs8;
mod secret_vec;

pub(crate) use secret_vec::SecretVec;
