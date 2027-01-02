// SPDX-License-Identifier: ISC

//! Home dashboard wiring: network toggle, QR scan entry, Airlock picker entry,
//! and navigation to Receive, Pair, Accounts, and Passphrase screens.

use slint_keyos_platform::slint::ComponentHandle;
use slint_keyos_platform::StoredValue;

use crate::state::AppState;
use crate::storage::PersistedStore;
use crate::{Navigate, WalletState};

pub fn init(state: StoredValue<AppState>) {
    refresh_home(state);

    let ui = state.borrow().ui();
    let ws = ui.global::<WalletState>();

    ws.on_toggle_network({
        move || {
            let ui = {
                let mut s = state.borrow_mut();
                s.toggle_network();
                s.haptics.click();
                s.ui()
            };
            ui.global::<WalletState>().set_status_banner("".into());
            refresh_home(state);
        }
    });

    ws.on_scan_qr({
        move || {
            state.borrow().haptics.click();
            if let Err(e) = crate::sign_tx::begin_qr_scan(state) {
                log::error!("QR scan failed: {e:?}");
                crate::sign_tx::show_scan_error(state, &e.to_string());
            }
        }
    });

    ws.on_open_files({
        move || {
            state.borrow().haptics.click();
            crate::sign_tx::open_file_picker(state);
        }
    });

    ws.on_open_receive({
        move || {
            state.borrow().haptics.click();
            crate::receive::open(state);
        }
    });

    ws.on_open_pair({
        move || {
            state.borrow().haptics.click();
            crate::pair::open(state);
        }
    });

    ws.on_open_accounts({
        move || {
            state.borrow().haptics.click();
            crate::accounts::open(state);
        }
    });

    ws.on_open_passphrase({
        move || {
            state.borrow().haptics.click();
            crate::passphrase::open(state);
        }
    });

    ws.on_clear_passphrase({
        move || {
            {
                let mut s = state.borrow_mut();
                s.clear_passphrase();
                s.scrub_ui_globals();
                s.haptics.click();
            }
            refresh_home(state);
            let ui = state.borrow().ui();
            ui.global::<WalletState>()
                .set_status_banner("Hidden wallet exited — passphrase cleared".into());
        }
    });
}

/// Sync all Home dashboard properties from `AppState`.
pub fn refresh_home(state: StoredValue<AppState>) {
    let (ui, net, acct_idx, acct_name, acct_path, fp, pass_active, bal) = {
        let s = state.borrow();
        let net = s.network();
        let acct_idx = s.active_account();
        let acct_name = s.account_name(acct_idx);
        let acct_path = net.account_path_string(acct_idx);
        let fp = s.cached_fingerprint(net, acct_idx).unwrap_or_default();
        let pass_active = s.is_passphrase_active();

        let bal = if pass_active {
            // Hidden-wallet balances live strictly in RAM; never read standard AppData balances.
            if fp.is_empty() {
                None
            } else {
                let key = PersistedStore::balance_key(net, Some(fp.as_str()));
                s.session_balances.get(&key).cloned()
            }
        } else {
            let exact = if fp.is_empty() {
                None
            } else {
                let key = PersistedStore::balance_key(net, Some(fp.as_str()));
                s.store.balances.get(&key).cloned()
            };
            // Only fall back to the untagged network default balance on standard Account #0.
            exact.or_else(|| {
                if acct_idx == 0 {
                    s.store
                        .balances
                        .get(&PersistedStore::balance_key(net, None))
                        .cloned()
                } else {
                    None
                }
            })
        };
        (
            s.ui(),
            net,
            acct_idx,
            acct_name,
            acct_path,
            fp,
            pass_active,
            bal,
        )
    };

    let ws = ui.global::<WalletState>();
    ws.set_is_testnet(net.is_testnet());
    ws.set_network_label(net.display_name().into());
    ws.set_account_index(acct_idx as i32);
    ws.set_account_name(acct_name.into());
    ws.set_account_path(acct_path.into());
    ws.set_account_fingerprint(fp.into());
    ws.set_passphrase_active(pass_active);

    if let Some(b) = bal {
        ws.set_balance_dcr(b.dcr_display.into());
        ws.set_balance_fiat(b.fiat_display.into());
        ws.set_balance_note(b.source_note.into());
    } else {
        ws.set_balance_dcr("—".into());
        ws.set_balance_fiat("".into());
        ws.set_balance_note("Scan UR:DCR-BALANCE or load balance.dcr from Koban".into());
    }
}

pub fn go_home(state: StoredValue<AppState>) {
    refresh_home(state);
    let ui = state.borrow().ui();
    ui.global::<Navigate>().invoke_return_home();
}
