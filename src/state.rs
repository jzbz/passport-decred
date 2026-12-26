// SPDX-License-Identifier: ISC

//! Shared application state held behind `StoredValue<AppState>`.
//!
//! Security boundary:
//! - Session passphrase lives in `Zeroizing<String>` and is never persisted.
//! - Account `ExtPubKey`s are cached per `(network, account)` for the active
//!   passphrase session and cleared immediately whenever the passphrase changes.
//! - Pending signing payloads are consumed and cleared as soon as signing
//!   completes or is rejected.

use std::collections::BTreeMap;

use dcr_rs::hd::ExtPubKey;
use dcr_rs::secp256k1::{All, Secp256k1};
use passport_decred_core::protocol::{format_fingerprint, WalletNetwork};
use slint_keyos_platform::slint::Weak;
use zeroize::Zeroizing;

use crate::keys::{derive_account_xpub, KeyError};
use crate::storage::{ExchangeFile, PersistedStore};
use crate::AppWindow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestOrigin {
    Qr,
    Airlock,
}

impl RequestOrigin {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Qr => "QR",
            Self::Airlock => "Airlock",
        }
    }
}

pub struct PendingTx {
    pub origin: RequestOrigin,
    pub source_name: Option<String>,
    pub raw_cbor: Vec<u8>,
}

pub struct PendingMsg {
    pub origin: RequestOrigin,
    pub source_name: Option<String>,
    pub raw_cbor: Vec<u8>,
}

pub struct AppState {
    ui: Weak<AppWindow>,
    pub secp: Secp256k1<All>,
    pub security: crate::Security,
    pub fs: crate::FileSystem,
    pub haptics: crate::HapticsApi,
    pub store: PersistedStore,

    /// Session-only BIP-39 passphrase (empty = default wallet). Wiped on drop.
    passphrase: Zeroizing<String>,
    /// Draft passphrase held temporarily between Enter and Confirm steps.
    pub draft_passphrase: Zeroizing<String>,

    /// Cached neutered account xpubs for the current passphrase session.
    xpub_cache: BTreeMap<(WalletNetwork, u32), ExtPubKey>,

    /// Last listed Airlock/USB files for the picker.
    pub exchange_files: Vec<ExchangeFile>,

    /// Pending unsigned tx awaiting SlideToConfirm.
    pub pending_tx: Option<PendingTx>,
    /// Most recent signed tx bytes (for animated QR or Save to Airlock).
    pub signed_tx_bytes: Option<Vec<u8>>,
    pub signed_tx_source_name: Option<String>,
    pub signed_tx_qr_frames: Vec<String>,
    pub signed_tx_qr_cursor: usize,

    /// Pending unsigned message request awaiting SlideToConfirm.
    pub pending_msg: Option<PendingMsg>,
    /// Most recent signed message response bytes.
    pub signed_msg_cbor: Option<Vec<u8>>,
    pub signed_msg_source_name: Option<String>,
}

impl AppState {
    pub fn new(ui: Weak<AppWindow>, fs: crate::FileSystem) -> Self {
        let store = PersistedStore::load(&fs);
        Self {
            ui,
            secp: Secp256k1::new(),
            security: crate::Security::default(),
            fs,
            haptics: crate::HapticsApi::default(),
            store,
            passphrase: Zeroizing::new(String::new()),
            draft_passphrase: Zeroizing::new(String::new()),
            xpub_cache: BTreeMap::new(),
            exchange_files: Vec::new(),
            pending_tx: None,
            signed_tx_bytes: None,
            signed_tx_source_name: None,
            signed_tx_qr_frames: Vec::new(),
            signed_tx_qr_cursor: 0,
            pending_msg: None,
            signed_msg_cbor: None,
            signed_msg_source_name: None,
        }
    }

    pub fn ui(&self) -> AppWindow {
        self.ui.upgrade().expect("AppWindow dropped")
    }

    pub fn network(&self) -> WalletNetwork {
        self.store.network
    }

    pub fn active_account(&self) -> u32 {
        self.store.active_account
    }

    pub fn passphrase(&self) -> &str {
        self.passphrase.as_str()
    }

    pub fn is_passphrase_active(&self) -> bool {
        !self.passphrase.is_empty()
    }

    pub fn set_passphrase(&mut self, next: String) {
        self.passphrase = Zeroizing::new(next);
        self.draft_passphrase = Zeroizing::new(String::new());
        self.xpub_cache.clear();
        self.clear_pending_tx();
        self.clear_pending_msg();
    }

    pub fn clear_passphrase(&mut self) {
        self.set_passphrase(String::new());
    }

    /// Return the cached neutered account key for `(network, account)`,
    /// deriving it once via `GetAppSeed` if not yet cached for this session.
    pub fn account_xpub(
        &mut self,
        network: WalletNetwork,
        account: u32,
    ) -> Result<ExtPubKey, KeyError> {
        if let Some(cached) = self.xpub_cache.get(&(network, account)) {
            return Ok(*cached);
        }
        let xpub = derive_account_xpub(
            &self.secp,
            &self.security,
            self.passphrase.as_str(),
            network,
            account,
        )?;
        let fp = format_fingerprint(xpub.fingerprint());
        if !self.is_passphrase_active() {
            if let Some(acct) = self.store.account_mut(account) {
                if acct.fingerprint_for(network) != Some(fp.as_str()) {
                    acct.set_fingerprint_for(network, fp);
                    self.store.save(&self.fs);
                }
            }
        }
        self.xpub_cache.insert((network, account), xpub);
        Ok(xpub)
    }

    pub fn cached_fingerprint(&self, network: WalletNetwork, account: u32) -> Option<String> {
        if let Some(xpub) = self.xpub_cache.get(&(network, account)) {
            return Some(format_fingerprint(xpub.fingerprint()));
        }
        if !self.is_passphrase_active() {
            return self
                .store
                .account(account)
                .and_then(|a| a.fingerprint_for(network).map(str::to_string));
        }
        None
    }

    pub fn clear_pending_tx(&mut self) {
        self.pending_tx = None;
        self.signed_tx_bytes = None;
        self.signed_tx_source_name = None;
        self.signed_tx_qr_frames.clear();
        self.signed_tx_qr_cursor = 0;
    }

    pub fn clear_pending_msg(&mut self) {
        self.pending_msg = None;
        self.signed_msg_cbor = None;
        self.signed_msg_source_name = None;
    }
}
