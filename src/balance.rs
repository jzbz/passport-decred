// SPDX-License-Identifier: ISC

//! Companion-reported passive balance display (`balance.dcr` on Airlock/USB or
//! `UR:DCR-BALANCE/...` scanned via QR).
//!
//! Balance data is strictly cosmetic — signing always verifies real funding
//! transaction prefixes independently via `dcr-rs`. Hidden-wallet balance
//! imports stay strictly in RAM (`session_balances`) and never touch AppData.

use anyhow::{anyhow, Result};
use passport_decred_core::protocol::{decode_single_ur, parse_balance_text, UR_TYPE_BALANCE};
use slint_keyos_platform::slint::ComponentHandle;
use slint_keyos_platform::StoredValue;

use crate::state::AppState;
use crate::storage::PersistedStore;
use crate::WalletState;

pub fn ingest_ur_string(state: StoredValue<AppState>, ur_string: &str) -> Result<()> {
    let raw = decode_single_ur(ur_string, UR_TYPE_BALANCE).map_err(|e| anyhow!("{e}"))?;
    let text = String::from_utf8(raw).map_err(|e| anyhow!("Balance UR not UTF-8: {e}"))?;
    apply_text(state, &text, "QR")
}

pub fn apply_text(state: StoredValue<AppState>, text: &str, default_via: &str) -> Result<()> {
    let mut parsed = parse_balance_text(text, default_via).map_err(|e| anyhow!("{e}"))?;
    // Applied to the receive screen below; never stored with the snapshot.
    let next_index = parsed.next_index.take();

    let banner = {
        let mut s = state.borrow_mut();
        let active_net = s.network();
        let target_net = parsed.network.unwrap_or(active_net);
        let active_acct = s.active_account();
        let key = PersistedStore::balance_key(target_net, parsed.account_fp.as_deref());
        let dcr = parsed.dcr_display.clone();

        // Warm active account's cached fingerprint on user-initiated fingerprinted
        // balance imports so Home immediately matches and displays the update.
        if parsed.account_fp.is_some() && s.cached_fingerprint(target_net, active_acct).is_none() {
            let _ = s.account_xpub(target_net, active_acct);
        }

        // A companion that names its next receive address moves this device's
        // receive screen to it, for the account its fingerprint identifies.
        // Without a fingerprint, or with one of no known account, it is ignored.
        let mut store_dirty = false;
        let synced_index = match (parsed.account_fp.as_deref(), next_index) {
            (Some(fp), Some(idx)) => s.account_for_fingerprint(target_net, fp).and_then(|acct| {
                let dirty = s.set_receive_index(target_net, acct, idx)?;
                store_dirty |= dirty;
                Some((acct, idx))
            }),
            _ => None,
        };

        if s.is_passphrase_active() {
            // Zero disk trace during hidden-wallet sessions.
            s.session_balances.insert(key, parsed);
        } else {
            store_dirty |= s.store.upsert_balance(key, parsed);
            if store_dirty {
                s.save_store();
            }
        }
        s.haptics.click();
        match synced_index {
            Some((acct, idx)) if acct == active_acct => format!(
                "Balance updated ({}): {dcr} · receive address #{idx}",
                target_net.display_name()
            ),
            Some((acct, idx)) => format!(
                "Balance updated ({}): {dcr} · {} receive address #{idx}",
                target_net.display_name(),
                s.store.account_name(acct)
            ),
            None => format!("Balance updated ({}): {dcr}", target_net.display_name()),
        }
    };

    crate::home::refresh_home(state);
    let ui = state.borrow().ui();
    ui.global::<WalletState>().set_status_banner(banner.into());
    Ok(())
}
