// SPDX-License-Identifier: ISC

//! Companion-reported passive balance display (`balance.dcr` on Airlock/USB or
//! `UR:DCR-BALANCE/...` scanned via QR).
//!
//! Balance data is strictly cosmetic — signing always verifies real funding
//! transaction prefixes independently via `dcr-rs`.

use anyhow::{anyhow, Result};
use passport_decred_core::protocol::{
    decode_single_ur, parse_balance_text, MAX_BALANCE_BYTES, UR_TYPE_BALANCE,
};
use slint_keyos_platform::slint::ComponentHandle;
use slint_keyos_platform::StoredValue;

use crate::state::AppState;
use crate::storage::{read_exchange_file, PersistedStore};
use crate::WalletState;

/// Opportunistically read `balance.dcr` from Airlock/USB on startup.
pub fn init(state: StoredValue<AppState>) {
    let bytes = {
        let s = state.borrow();
        read_exchange_file(&s.fs, "balance.dcr", None, MAX_BALANCE_BYTES)
    };
    if let Ok(raw) = bytes {
        if let Ok(text) = String::from_utf8(raw) {
            if let Err(e) = apply_text(state, &text, "Airlock") {
                log::info!("Ignoring unusable startup balance.dcr: {e}");
            }
        }
    }
}

pub fn ingest_ur_string(state: StoredValue<AppState>, ur_string: &str) -> Result<()> {
    let raw = decode_single_ur(ur_string, UR_TYPE_BALANCE).map_err(|e| anyhow!("{e}"))?;
    let text = String::from_utf8(raw).map_err(|e| anyhow!("Balance UR not UTF-8: {e}"))?;
    apply_text(state, &text, "QR")
}

pub fn apply_text(state: StoredValue<AppState>, text: &str, default_via: &str) -> Result<()> {
    let parsed = parse_balance_text(text, default_via).map_err(|e| anyhow!("{e}"))?;

    let banner = {
        let mut s = state.borrow_mut();
        let active_net = s.network();
        let target_net = parsed.network.unwrap_or(active_net);
        let key = PersistedStore::balance_key(target_net, parsed.account_fp.as_deref());
        let dcr = parsed.dcr_display.clone();
        s.store.balances.insert(key, parsed);
        s.store.save(&s.fs);
        s.haptics.click();
        format!("Balance updated ({}): {dcr}", target_net.display_name())
    };

    crate::home::refresh_home(state);
    let ui = state.borrow().ui();
    ui.global::<WalletState>().set_status_banner(banner.into());
    Ok(())
}
