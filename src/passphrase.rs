// SPDX-License-Identifier: ISC

//! Session-only BIP-39 passphrase (hidden wallet) flow.
//!
//! 3 stages: Warning -> Enter -> Confirm Fingerprint -> Active.
//! Passphrases are held in `Zeroizing<String>` and are never written to disk.

use passport_decred_core::protocol::format_fingerprint;
use slint_keyos_platform::slint::ComponentHandle;
use slint_keyos_platform::StoredValue;
use zeroize::Zeroizing;

use crate::keys::derive_account_xpub;
use crate::state::AppState;
use crate::{Navigate, PassphraseState, PassphraseStep, WalletState};

pub fn init(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let ps = ui.global::<PassphraseState>();

    ps.on_begin_entry({
        move || {
            state.borrow_mut().draft_passphrase = Zeroizing::new(String::new());
            let ui = state.borrow().ui();
            let ps = ui.global::<PassphraseState>();
            ps.set_draft_passphrase("".into());
            ps.set_reveal_passphrase(false);
            ps.set_error_message("".into());
            ps.set_step(PassphraseStep::Enter);
        }
    });

    ps.on_preview_passphrase({
        move |draft| {
            let candidate = draft.to_string();
            if candidate.is_empty() {
                let ui = state.borrow().ui();
                ui.global::<PassphraseState>()
                    .set_error_message("Enter a non-empty passphrase".into());
                return;
            }
            let (ui, fp_res) = {
                let mut s = state.borrow_mut();
                let net = s.network();
                let res = derive_account_xpub(&s.secp, &s.security, &candidate, net, 0)
                    .map(|xpub| format_fingerprint(xpub.fingerprint()));
                if res.is_ok() {
                    s.draft_passphrase = Zeroizing::new(candidate);
                    s.haptics.click();
                } else {
                    s.haptics.strong_click();
                }
                (s.ui(), res)
            };
            let ps = ui.global::<PassphraseState>();
            // Scrub the Slint input box immediately once copied into Zeroizing draft.
            ps.set_draft_passphrase("".into());
            match fp_res {
                Ok(fp) => {
                    ps.set_error_message("".into());
                    ps.set_preview_fingerprint(fp.into());
                    ps.set_step(PassphraseStep::Confirm);
                }
                Err(e) => {
                    ps.set_error_message(e.to_string().into());
                }
            }
        }
    });

    ps.on_confirm_activate({
        move || {
            let next = {
                let mut s = state.borrow_mut();
                std::mem::replace(&mut s.draft_passphrase, Zeroizing::new(String::new()))
            };
            if next.is_empty() {
                return;
            }
            {
                let mut s = state.borrow_mut();
                let net = s.network();
                let acct = s.active_account();
                s.set_passphrase(next.to_string());
                let _ = s.account_xpub(net, acct);
                s.haptics.double_click();
            }
            crate::home::refresh_home(state);
            let ui = state.borrow().ui();
            ui.global::<WalletState>()
                .set_status_banner("Hidden wallet activated (session only)".into());
        }
    });

    ps.on_clear_passphrase({
        move || {
            {
                let mut s = state.borrow_mut();
                s.clear_passphrase();
                s.haptics.click();
            }
            crate::home::refresh_home(state);
            let ui = state.borrow().ui();
            ui.global::<WalletState>()
                .set_status_banner("Passphrase cleared — standard wallet active".into());
        }
    });

    ps.on_cancel({
        move || {
            state.borrow_mut().draft_passphrase = Zeroizing::new(String::new());
            let ui = state.borrow().ui();
            ui.global::<PassphraseState>()
                .set_draft_passphrase("".into());
        }
    });
}

pub fn open(state: StoredValue<AppState>) {
    let active = state.borrow().is_passphrase_active();
    let ui = state.borrow().ui();
    let ps = ui.global::<PassphraseState>();
    ps.set_draft_passphrase("".into());
    ps.set_error_message("".into());
    ps.set_reveal_passphrase(false);
    ps.set_step(if active {
        PassphraseStep::Active
    } else {
        PassphraseStep::Warning
    });
    ui.global::<Navigate>().invoke_passphrase(Default::default());
}
