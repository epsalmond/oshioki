//! Encryption of stored records, and the tag on the tmux setting.
//!
//! Records are sealed to an X25519 public key, so the agent can write while
//! the Ledger is locked. That also means anyone who can read the key file can
//! make a record that opens. A setting that must come from an unlocked Ledger
//! therefore carries a tag made from the secret half instead.

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead as _, KeyInit as _},
};
use hmac::{Hmac, Mac as _};
use rand::{RngCore as _, rngs::OsRng};
use sha2::Sha256;
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use super::fault::Fault;

const RECORD_DOMAIN: &[u8] = b"oshioki/ledger/record/v1\0";
const SETTINGS_KEY_DOMAIN: &[u8] = b"oshioki/ledger/settings-key/v1\0";
const ALLOW_TMUX_DOMAIN: &[u8] = b"oshioki/ledger/allow-tmux/v1\0";

const FORMAT: u8 = 1;
const PUBLIC_BYTES: usize = 32;
/// Format byte, ephemeral public key and authentication tag.
pub(super) const SEAL_OVERHEAD: usize = 1 + PUBLIC_BYTES + 16;

/// The secret half of the history keypair. It exists only while the Ledger is
/// unlocked, or for a moment while the keypair is made, and is wiped on drop.
pub(super) struct HistorySecret(StaticSecret);

impl HistorySecret {
    pub(super) fn generate() -> Result<Self, Fault> {
        Ok(Self(random_secret()?))
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(bytes.try_into().ok()?);
        Some(Self(StaticSecret::from(*bytes)))
    }

    pub(super) fn bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub(super) fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Opens one sealed record. `None` covers damage, another key and a newer
    /// format alike.
    pub(super) fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (&format, rest) = sealed.split_first()?;
        let (ephemeral, ciphertext) = rest.split_first_chunk::<PUBLIC_BYTES>()?;
        if format != FORMAT {
            return None;
        }
        let shared = self.0.diffie_hellman(&PublicKey::from(*ephemeral));
        let key = record_key(&shared, ephemeral, &self.public()).ok()?;
        ChaCha20Poly1305::new((&*key).into())
            .decrypt(&Nonce::default(), ciphertext)
            .ok()
            .map(Zeroizing::new)
    }

    /// The tag that lets `allow tmux` be believed.
    pub(super) fn tag_allow_tmux(&self) -> Result<[u8; 32], Fault> {
        Ok(self.allow_tmux_mac()?.finalize().into_bytes().into())
    }

    /// Checks the tag in constant time.
    pub(super) fn verify_allow_tmux(&self, tag: &[u8]) -> bool {
        self.allow_tmux_mac()
            .is_ok_and(|mac| mac.verify_slice(tag).is_ok())
    }

    fn allow_tmux_mac(&self) -> Result<Hmac<Sha256>, Fault> {
        let key = derive(self.bytes(), &[SETTINGS_KEY_DOMAIN])?;
        let mut mac = keyed(&*key)?;
        mac.update(ALLOW_TMUX_DOMAIN);
        Ok(mac)
    }
}

/// Seals one record to the history public key.
pub(super) fn seal(public: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, Fault> {
    let secret = random_secret()?;
    let ephemeral = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    let key = record_key(&shared, &ephemeral, public)?;
    // The key is new for every record, so the nonce has nothing to keep apart.
    let ciphertext = ChaCha20Poly1305::new((&*key).into())
        .encrypt(&Nonce::default(), plaintext)
        .map_err(|_| Fault::Seal)?;
    let mut sealed = Vec::with_capacity(1 + PUBLIC_BYTES + ciphertext.len());
    sealed.push(FORMAT);
    sealed.extend_from_slice(&ephemeral);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

fn record_key(
    shared: &SharedSecret,
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, Fault> {
    if !shared.was_contributory() {
        return Err(Fault::Seal);
    }
    derive(shared.as_bytes(), &[RECORD_DOMAIN, ephemeral, recipient])
}

fn derive(key: &[u8; 32], context: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>, Fault> {
    let mut mac = keyed(key)?;
    for part in context {
        mac.update(part);
    }
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

fn keyed(key: &[u8]) -> Result<Hmac<Sha256>, Fault> {
    <Hmac<Sha256> as hmac::Mac>::new_from_slice(key).map_err(|_| Fault::Seal)
}

/// Asks the system for randomness without the panic `rand` raises when there
/// is none: the release agent aborts on a panic, and sudo depends on it.
fn random_secret() -> Result<StaticSecret, Fault> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    OsRng.try_fill_bytes(&mut *bytes).map_err(|_| Fault::Seal)?;
    Ok(StaticSecret::from(*bytes))
}

#[cfg(test)]
mod tests {
    use super::{HistorySecret, SEAL_OVERHEAD, seal};

    #[test]
    fn a_record_opens_only_with_its_own_key_and_unchanged() {
        let secret = HistorySecret::generate().unwrap();
        let sealed = seal(&secret.public(), b"receipt").unwrap();
        assert_eq!(sealed.len(), b"receipt".len() + SEAL_OVERHEAD);
        assert_eq!(secret.open(&sealed).unwrap().as_slice(), b"receipt");
        assert!(HistorySecret::generate().unwrap().open(&sealed).is_none());
        for index in 0..sealed.len() {
            let mut damaged = sealed.clone();
            damaged[index] ^= 1;
            assert!(secret.open(&damaged).is_none(), "byte {index}");
        }
        assert!(secret.open(&sealed[..SEAL_OVERHEAD - 1]).is_none());
        assert!(secret.open(&[]).is_none());
    }

    #[test]
    fn a_tag_belongs_to_one_history_key() {
        let secret = HistorySecret::generate().unwrap();
        let tag = secret.tag_allow_tmux().unwrap();
        assert!(secret.verify_allow_tmux(&tag));
        assert!(!secret.verify_allow_tmux(&[]));
        assert!(!secret.verify_allow_tmux(&[0; 32]));
        assert!(!HistorySecret::generate().unwrap().verify_allow_tmux(&tag));
    }
}
