// Archived QAEN v1 samples. The recipient, KEM ciphertext and shared secret
// are from xwing_draft11.txt (tc=1). The v1 header, SHAKE256 KDF, bound AAD
// and AEAD payloads were constructed independently using Node's crypto module.
pub const RECIPIENT: &[u8; 32] = include_bytes!("recipient.bin");
pub const AAD: &[u8] = b"quantaegis-fuzz-aad";
pub const PLAINTEXT: &[u8] = b"archived envelope v1";
pub const AES: &[u8] = include_bytes!("corpus/aes-256-gcm.bin");
pub const CHACHA: &[u8] = include_bytes!("corpus/chacha20-poly1305.bin");
