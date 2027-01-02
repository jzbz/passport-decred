// SPDX-License-Identifier: ISC

//! Shared application state held behind `StoredValue<AppState>`.
//!
//! Security boundary:
//! - `Secp256k1<All>` is randomized at startup via Passport Prime's hardware
//!   TRNG (`getrandom`) to enable libsecp256k1 side-channel blinding.
//! - Session passphrase lives in `Zeroizing<String>` and is never persisted.
//! - When a hidden-wallet passphrase is active, network selection, active
//!   account, receive indices, and companion balances stay strictly in RAM
//!   (zero `AppData` disk writes).
//! - Account `ExtPubKey`s are cached per `(network, account)` up to a hard cap
//!   and cleared immediately whenever the passphrase changes.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use dcr_rs::airgap::SignRequest;
use dcr_rs::hd::{ExtPubKey, PubBranchDeriver, BRANCH_EXTERNAL, HARDENED};
use dcr_rs::secp256k1::{All, Secp256k1};
use fs::Location;
use passport_decred_core::protocol::{
    format_fingerprint, sanitize_text, BalancePayload, SignMessageRequest, UrFrameStream,
    WalletNetwork, MAX_ACCOUNTS,
};
use slint_keyos_platform::slint::{ComponentHandle, Image, ModelRc, VecModel, Weak};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{derive_account_xpub, derive_receive_address, KeyError};
use crate::storage::{ExchangeFile, PersistedStore};
use crate::{
    AppWindow, MsgScreenState, PairState, PassphraseState, ReceiveState, SignMsgState, SignTxState,
    TxScreenState,
};

const MAX_XPUB_CACHE: usize = 32;
const MAX_RECEIVE_INDEX: u32 = HARDENED - 1;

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
    pub source_location: Option<Location>,
    pub req: SignRequest,
    pub needs_fee_ack: bool,
}

pub struct PendingMsg {
    pub origin: RequestOrigin,
    pub source_name: Option<String>,
    pub source_location: Option<Location>,
    pub req: SignMessageRequest,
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
    /// Account #0 neutered key derived during preview, reused on activation to
    /// avoid repeating `GetAppSeed` and 2,048-round PBKDF2-HMAC-SHA512.
    pub preview_xpub: Option<(WalletNetwork, ExtPubKey)>,

    /// RAM-only session overrides when `is_passphrase_active()` (never persisted).
    session_network: WalletNetwork,
    session_active_account: u32,
    session_accounts: Vec<(u32, String)>,
    pub session_receive_indices: BTreeMap<(WalletNetwork, u32), u32>,
    pub session_balances: BTreeMap<String, BalancePayload>,

    /// Bounded cache of neutered account xpubs for the active passphrase session.
    xpub_cache: BTreeMap<(WalletNetwork, u32), ExtPubKey>,
    /// Bounded cache of pre-keyed external-branch (`m/44'/coin'/account'/0`) derivers.
    receive_branch_cache: BTreeMap<(WalletNetwork, u32), PubBranchDeriver>,

    /// Last listed Airlock/USB files for the picker.
    pub exchange_files: Vec<ExchangeFile>,

    /// Pending unsigned tx awaiting ConfirmSlider.
    pub pending_tx: Option<PendingTx>,
    /// Most recent signed tx bytes (for streaming animated QR or Save to Airlock/USB).
    pub signed_tx_bytes: Option<Vec<u8>>,
    pub signed_tx_source_name: Option<String>,
    pub signed_tx_location: Option<Location>,
    pub signed_tx_ur_stream: Option<UrFrameStream>,

    /// Pending unsigned message request awaiting ConfirmSlider.
    pub pending_msg: Option<PendingMsg>,
    /// Most recent signed message response bytes.
    pub signed_msg_cbor: Option<Vec<u8>>,
    pub signed_msg_source_name: Option<String>,
    pub signed_msg_location: Option<Location>,
}

impl AppState {
    pub fn new(ui: Weak<AppWindow>, fs: crate::FileSystem) -> Self {
        let store = PersistedStore::load(&fs);
        let initial_net = store.network;

        let mut secp = Secp256k1::new();
        let mut rng_seed = [0u8; 32];
        if getrandom::getrandom(&mut rng_seed).is_ok() {
            secp.seeded_randomize(&rng_seed);
        }
        rng_seed.zeroize();

        Self {
            ui,
            secp,
            security: crate::Security::default(),
            fs,
            haptics: crate::HapticsApi::default(),
            store,
            passphrase: Zeroizing::new(String::new()),
            draft_passphrase: Zeroizing::new(String::new()),
            preview_xpub: None,
            session_network: initial_net,
            session_active_account: 0,
            session_accounts: Vec::new(),
            session_receive_indices: BTreeMap::new(),
            session_balances: BTreeMap::new(),
            xpub_cache: BTreeMap::new(),
            receive_branch_cache: BTreeMap::new(),
            exchange_files: Vec::new(),
            pending_tx: None,
            signed_tx_bytes: None,
            signed_tx_source_name: None,
            signed_tx_location: None,
            signed_tx_ur_stream: None,
            pending_msg: None,
            signed_msg_cbor: None,
            signed_msg_source_name: None,
            signed_msg_location: None,
        }
    }

    pub fn ui(&self) -> AppWindow {
        self.ui.upgrade().expect("AppWindow dropped")
    }

    /// Persist `self.store` to `Location::AppData` (no-op during hidden sessions).
    pub fn save_store(&mut self) {
        if !self.is_passphrase_active() {
            self.store.save(&self.fs);
        }
    }

    pub fn network(&self) -> WalletNetwork {
        if self.is_passphrase_active() {
            self.session_network
        } else {
            self.store.network
        }
    }

    pub fn toggle_network(&mut self) {
        let next = match self.network() {
            WalletNetwork::Mainnet => WalletNetwork::Testnet3,
            WalletNetwork::Testnet3 => WalletNetwork::Mainnet,
        };
        if self.is_passphrase_active() {
            // Hidden-wallet mode: never touch AppData disk.
            self.session_network = next;
        } else {
            self.store.network = next;
            self.save_store();
        }
    }

    pub fn active_account(&self) -> u32 {
        if self.is_passphrase_active() {
            self.session_active_account
        } else {
            self.store.active_account
        }
    }

    pub fn has_account(&self, index: u32) -> bool {
        if self.is_passphrase_active() {
            self.session_accounts.iter().any(|(i, _)| *i == index)
        } else {
            self.store.account(index).is_some()
        }
    }

    pub fn account_name(&self, index: u32) -> String {
        if self.is_passphrase_active() {
            self.session_accounts
                .iter()
                .find(|(i, _)| *i == index)
                .map(|(_, name)| name.clone())
                .unwrap_or_else(|| {
                    if index == 0 {
                        "Default".to_string()
                    } else {
                        format!("Account #{index}")
                    }
                })
        } else {
            self.store.account_name(index)
        }
    }

    pub fn accounts_list(&self) -> Vec<(u32, String)> {
        if self.is_passphrase_active() {
            self.session_accounts.clone()
        } else {
            self.store
                .accounts
                .iter()
                .map(|a| (a.index, a.name.clone()))
                .collect()
        }
    }

    pub fn create_account(&mut self, raw_name: &str) -> Result<u32> {
        if self.is_passphrase_active() {
            if self.session_accounts.len() >= MAX_ACCOUNTS {
                return Err(anyhow!("Maximum of {MAX_ACCOUNTS} accounts reached"));
            }
            let name = sanitize_text(raw_name, 28);
            if name.is_empty() {
                return Err(anyhow!("Enter a name for the new account"));
            }
            let next_idx = self
                .session_accounts
                .iter()
                .map(|(i, _)| *i)
                .max()
                .map_or(0, |m| m.saturating_add(1));
            if next_idx >= HARDENED {
                return Err(anyhow!("Account index limit reached"));
            }
            self.session_accounts.push((next_idx, name));
            self.session_active_account = next_idx;
            Ok(next_idx)
        } else {
            let new_idx = self.store.add_account(raw_name)?;
            self.store.active_account = new_idx;
            self.save_store();
            Ok(new_idx)
        }
    }

    pub fn set_active_account(&mut self, account: u32) {
        if account >= HARDENED || !self.has_account(account) {
            return;
        }
        if self.is_passphrase_active() {
            self.session_active_account = account;
        } else if self.store.active_account != account {
            self.store.active_account = account;
            self.save_store();
        }
    }

    pub fn receive_index(&self, net: WalletNetwork, account: u32) -> u32 {
        let idx = if self.is_passphrase_active() {
            self.session_receive_indices
                .get(&(net, account))
                .copied()
                .unwrap_or(0)
        } else {
            self.store
                .account(account)
                .map(|a| a.receive_index_for(net))
                .unwrap_or(0)
        };
        idx.min(MAX_RECEIVE_INDEX)
    }

    pub fn step_receive_index(&mut self, delta: i32) {
        let net = self.network();
        let acct = self.active_account();
        if self.is_passphrase_active() {
            let cur = self
                .session_receive_indices
                .get(&(net, acct))
                .copied()
                .unwrap_or(0)
                .min(MAX_RECEIVE_INDEX);
            let next = if delta < 0 {
                cur.saturating_sub(1)
            } else {
                cur.saturating_add(1).min(MAX_RECEIVE_INDEX)
            };
            self.session_receive_indices.insert((net, acct), next);
        } else {
            let changed = if let Some(a) = self.store.account_mut(acct) {
                let cur = a.receive_index_for(net).min(MAX_RECEIVE_INDEX);
                let next = if delta < 0 {
                    cur.saturating_sub(1)
                } else {
                    cur.saturating_add(1).min(MAX_RECEIVE_INDEX)
                };
                if next != cur {
                    a.set_receive_index_for(net, next);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if changed {
                self.save_store();
            }
        }
    }

    /// Account of the active wallet whose account key has this fingerprint on
    /// `network`, if the device has derived that key before. Hidden-wallet
    /// sessions match against the RAM-only xpub cache alone.
    pub fn account_for_fingerprint(&self, network: WalletNetwork, fp: &str) -> Option<u32> {
        if let Some(acct) = self
            .xpub_cache
            .iter()
            .find(|((net, _), xpub)| *net == network && format_fingerprint(xpub.fingerprint()) == fp)
            .map(|((_, acct), _)| *acct)
        {
            return Some(acct);
        }
        if self.is_passphrase_active() {
            return None;
        }
        self.store.account_by_fingerprint(network, fp)
    }

    /// Apply a companion-reported receive index for `(net, account)` in memory
    /// without persisting `AppData` yet.
    ///
    /// Returns `None` if `index` is out of range or `account` does not exist,
    /// `Some(true)` if standard `AppData` changed and should be saved, or
    /// `Some(false)` if the index already matched (or is kept in RAM only
    /// during a hidden-wallet session).
    pub fn set_receive_index(
        &mut self,
        net: WalletNetwork,
        account: u32,
        index: u32,
    ) -> Option<bool> {
        if index >= HARDENED {
            return None;
        }
        if self.is_passphrase_active() {
            self.session_receive_indices.insert((net, account), index);
            return Some(false);
        }
        let a = self.store.account_mut(account)?;
        if a.receive_index_for(net) == index {
            Some(false)
        } else {
            a.set_receive_index_for(net, index);
            Some(true)
        }
    }

    pub fn passphrase(&self) -> &str {
        self.passphrase.as_str()
    }

    pub fn is_passphrase_active(&self) -> bool {
        !self.passphrase.is_empty()
    }

    pub fn set_passphrase(
        &mut self,
        next: Zeroizing<String>,
        prederived_acct0: Option<(WalletNetwork, ExtPubKey)>,
    ) {
        let was_active = self.is_passphrase_active();
        let cur_net = if was_active {
            self.session_network
        } else {
            self.store.network
        };
        self.passphrase = next;
        self.draft_passphrase = Zeroizing::new(String::new());
        self.preview_xpub = None;
        self.session_network = cur_net;
        self.session_active_account = 0;
        self.session_accounts = if self.passphrase.is_empty() {
            Vec::new()
        } else {
            vec![(0, "Default".to_string())]
        };
        self.session_receive_indices.clear();
        self.session_balances.clear();
        self.xpub_cache.clear();
        self.receive_branch_cache.clear();
        self.clear_pending_tx();
        self.clear_pending_msg();
        if let Some((net, xpub)) = prederived_acct0 {
            self.insert_cached_xpub(net, 0, xpub);
        }
    }

    pub fn clear_passphrase(&mut self) {
        self.set_passphrase(Zeroizing::new(String::new()), None);
    }

    pub fn insert_cached_xpub(&mut self, network: WalletNetwork, account: u32, xpub: ExtPubKey) {
        if self.xpub_cache.len() >= MAX_XPUB_CACHE
            && !self.xpub_cache.contains_key(&(network, account))
        {
            if let Some(evict_key) = self
                .xpub_cache
                .keys()
                .find(|&&(n, a)| !(n == network && a == 0))
                .copied()
            {
                self.xpub_cache.remove(&evict_key);
            }
        }
        self.xpub_cache.insert((network, account), xpub);
    }

    /// Return the cached neutered account key for `(network, account)`,
    /// deriving it once via `GetAppSeed` if not yet cached for this session.
    ///
    /// Use this for user-selected / known accounts; for untrusted incoming
    /// signing requests, call [`Self::derive_for_untrusted_account`] first so
    /// arbitrary attacker-chosen account indices cannot grow `xpub_cache`.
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
            let fp_changed = if let Some(acct) = self.store.account_mut(account) {
                if acct.fingerprint_for(network) != Some(fp.as_str()) {
                    acct.set_fingerprint_for(network, fp);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if fp_changed {
                self.save_store();
            }
        }
        self.insert_cached_xpub(network, account, xpub);
        Ok(xpub)
    }

    /// Derive a receive address at `m/44'/coin'/account'/0/index` using a
    /// cached external-branch [`PubBranchDeriver`] so repeated `Next`/`Prev`
    /// taps perform only one leaf EC scalar multiplication.
    pub fn receive_address(
        &mut self,
        network: WalletNetwork,
        account: u32,
        index: u32,
    ) -> Result<String, KeyError> {
        if !self.receive_branch_cache.contains_key(&(network, account)) {
            let xpub = self.account_xpub(network, account)?;
            let branch0 = xpub
                .derive_child(&self.secp, BRANCH_EXTERNAL)
                .map_err(KeyError::Derive)?;
            if self.receive_branch_cache.len() >= MAX_XPUB_CACHE {
                if let Some(evict_key) = self
                    .receive_branch_cache
                    .keys()
                    .find(|&&(n, a)| !(n == network && a == 0))
                    .copied()
                {
                    self.receive_branch_cache.remove(&evict_key);
                }
            }
            self.receive_branch_cache
                .insert((network, account), PubBranchDeriver::new(&branch0));
        }
        let deriver = self
            .receive_branch_cache
            .get(&(network, account))
            .expect("branch deriver just cached");
        derive_receive_address(&self.secp, deriver, index)
    }

    /// Derive (or fetch cached) account `ExtPubKey` for an untrusted incoming
    /// request WITHOUT inserting arbitrary unverified account indices into
    /// `xpub_cache` or writing to `AppData`.
    pub fn derive_for_untrusted_account(
        &self,
        network: WalletNetwork,
        account: u32,
    ) -> Result<ExtPubKey, KeyError> {
        if let Some(cached) = self.xpub_cache.get(&(network, account)) {
            return Ok(*cached);
        }
        derive_account_xpub(
            &self.secp,
            &self.security,
            self.passphrase.as_str(),
            network,
            account,
        )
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
        self.signed_tx_location = None;
        self.signed_tx_ur_stream = None;
    }

    pub fn clear_pending_msg(&mut self) {
        self.pending_msg = None;
        self.signed_msg_cbor = None;
        self.signed_msg_source_name = None;
        self.signed_msg_location = None;
    }

    /// Clear potentially sensitive cached values from Slint UI globals (called
    /// when switching or exiting hidden wallets).
    pub fn scrub_ui_globals(&self) {
        let ui = self.ui();

        let rs = ui.global::<ReceiveState>();
        rs.set_full_address("".into());
        rs.set_top_first("".into());
        rs.set_top_rest("".into());
        rs.set_bottom_rest("".into());
        rs.set_bottom_last("".into());
        rs.set_qr_image(Image::default());
        rs.set_error_message("".into());

        let ps = ui.global::<PairState>();
        ps.set_xpub_preview("".into());
        ps.set_fingerprint("".into());
        ps.set_qr_image(Image::default());
        ps.set_status_message("".into());
        ps.set_status_is_error(false);

        let st = ui.global::<SignTxState>();
        st.set_screen(TxScreenState::Idle);
        st.set_signing_account("".into());
        st.set_send_total("".into());
        st.set_fee_display("".into());
        st.set_fee_rate("".into());
        st.set_change_display("".into());
        st.set_has_change(false);
        st.set_fee_warning(false);
        st.set_fee_acknowledged(false);
        st.set_locktime_warning("".into());
        st.set_recipients(ModelRc::new(VecModel::default()));
        st.set_op_returns(ModelRc::new(VecModel::default()));
        st.set_signed_qr_image(Image::default());
        st.set_qr_frame_index(0);
        st.set_qr_frame_total(0);
        st.set_saved_filename("".into());
        st.set_save_error("".into());
        st.set_error_message("".into());

        let sm = ui.global::<SignMsgState>();
        sm.set_screen(MsgScreenState::Idle);
        sm.set_derivation_path("".into());
        sm.set_top_first("".into());
        sm.set_top_rest("".into());
        sm.set_bottom_rest("".into());
        sm.set_bottom_last("".into());
        sm.set_message_text("".into());
        sm.set_message_hex("".into());
        sm.set_message_byte_len(0);
        sm.set_has_warning(false);
        sm.set_warning_text("".into());
        sm.set_signed_qr_image(Image::default());
        sm.set_signature_b64("".into());
        sm.set_saved_filename("".into());
        sm.set_save_error("".into());
        sm.set_error_message("".into());

        let pp = ui.global::<PassphraseState>();
        pp.set_draft_passphrase("".into());
        pp.set_preview_fingerprint("".into());
        pp.set_error_message("".into());
        pp.set_reveal_passphrase(false);
    }
}
