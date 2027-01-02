// SPDX-License-Identifier: ISC

//! KeyOS `GetAppSeed` key-derivation seam.
//!
//! Third-party apps on stock KeyOS 1.4+ do not access the raw device master
//! seed (`GetSeed`). Instead, `os/security::GetAppSeed` derives a deterministic
//! 32-byte app-scoped seed inside the secure element. In KeyOS 1.4.x, this is
//! computed as:
//!
//!   `app_seed = HMAC-SHA256(key = APP_ID_BYTES, msg = master_seed_entropy)`
//!
//! Note: per Foundation's KeyOS SDK guide, this derivation formula reflects
//! current KeyOS 1.4.x behavior rather than a formally committed public API;
//! verify across major KeyOS firmware upgrades if relying on external recovery.
//!
//! We treat `app_seed` as 256-bit BIP-39 entropy and expand it (with an
//! optional session-only BIP-39 passphrase) through `dcr-rs`, which uses dcrd's
//! exact hardened BIP-32 derivation (`m/44'/42'/account'` on Mainnet,
//! `m/44'/1'/account'` on Testnet3) and zeroizes private keys on drop.

use dcr_rs::hd::{ExtPrivKey, ExtPubKey, PubBranchDeriver};
use dcr_rs::secp256k1::{All, Secp256k1};
use passport_decred_core::protocol::{master_key_from_app_seed, WalletNetwork};

#[derive(Debug)]
pub enum KeyError {
    /// Secure element denied `GetAppSeed` (permission not granted or device locked).
    AccessDenied,
    /// `dcr-rs` key derivation failed.
    Derive(dcr_rs::Error),
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AccessDenied => f.write_str("App Seed access denied on device"),
            Self::Derive(e) => write!(f, "Key derivation failed: {e}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Load the Decred BIP-32 master private key from KeyOS `GetAppSeed`.
///
/// Both `security::AppSeed` and `dcr_rs::hd::ExtPrivKey` zeroize their secret
/// material on drop. Keep the returned key scoped tightly to the single
/// signing or account-xpub derivation call.
pub fn load_master_key(
    security: &crate::Security,
    passphrase: &str,
    network: WalletNetwork,
) -> Result<ExtPrivKey, KeyError> {
    let app_seed = security.app_seed().map_err(|_| KeyError::AccessDenied)?;
    master_key_from_app_seed(app_seed.as_bytes(), passphrase, network).map_err(KeyError::Derive)
}

/// Derive the neutered account-level `ExtPubKey` at `m/44'/coin'/account'`.
///
/// Private intermediates are dropped (and zeroized) before this returns.
pub fn derive_account_xpub(
    secp: &Secp256k1<All>,
    security: &crate::Security,
    passphrase: &str,
    network: WalletNetwork,
    account: u32,
) -> Result<ExtPubKey, KeyError> {
    let master = load_master_key(security, passphrase, network)?;
    let acct_priv = master.account_key(secp, account).map_err(KeyError::Derive)?;
    Ok(acct_priv.neuter(secp))
}

/// Derive a receive address at `m/44'/coin'/account'/0/index` from a pre-keyed
/// external-branch [`PubBranchDeriver`] — performs a single leaf EC scalar
/// multiply and touches no private key or secure element.
pub fn derive_receive_address(
    secp: &Secp256k1<All>,
    branch_deriver: &PubBranchDeriver,
    index: u32,
) -> Result<String, KeyError> {
    let pk = branch_deriver
        .derive_pubkey(secp, index)
        .map_err(KeyError::Derive)?;
    Ok(dcr_rs::Address::from_pubkey(&pk, branch_deriver.network()).encode())
}
