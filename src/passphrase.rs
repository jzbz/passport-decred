// SPDX-License-Identifier: ISC

//! Session-only BIP-39 passphrase (hidden wallet) flow.
//!
//! 3 stages: Warning -> Enter -> Confirm Fingerprint -> Active.
//! Passphrases are held exclusively in `Zeroizing<String>`, never copied into
//! plain unzeroized `String`s, and never written to disk.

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
            {
                let mut s = state.borrow_mut();
                s.draft_passphrase = Zeroizing::new(String::new());
                s.preview_xpub = None;
            }
            let ui = state.borrow().ui();
            let ps = ui.global::<PassphraseState>();
            ps.set_draft_passphrase("".into());
            ps.set_preview_fingerprint("".into());
            ps.set_reveal_passphrase(false);
            ps.set_error_message("".into());
            ps.set_step(PassphraseStep::Enter);
        }
    });

    ps.on_preview_passphrase({
        move |draft| {
            // Immediately wrap in Zeroizing<String> so even early-return or
            // derivation error paths scrub heap memory on drop.
            let candidate = Zeroizing::new(draft.to_string());
            if candidate.is_empty() {
                let ui = state.borrow().ui();
                ui.global::<PassphraseState>()
                    .set_error_message("Enter a non-empty passphrase".into());
                return;
            }
            let (ui, fp_res) = {
                let mut s = state.borrow_mut();
                let net = s.network();
                let res = derive_account_xpub(&s.secp, &s.security, candidate.as_str(), net, 0);
                match res {
                    Ok(xpub) => {
                        let fp = format_fingerprint(xpub.fingerprint());
                        s.draft_passphrase = candidate;
                        s.preview_xpub = Some((net, xpub));
                        s.haptics.click();
                        (s.ui(), Ok(fp))
                    }
                    Err(e) => {
                        s.draft_passphrase = Zeroizing::new(String::new());
                        s.preview_xpub = None;
                        s.haptics.strong_click();
                        (s.ui(), Err(e))
                    }
                }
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
                    ps.set_preview_fingerprint("".into());
                    ps.set_error_message(e.to_string().into());
                }
            }
        }
    });

    ps.on_confirm_activate({
        move || {
            let (next, preview_xpub) = {
                let mut s = state.borrow_mut();
                let next =
                    std::mem::replace(&mut s.draft_passphrase, Zeroizing::new(String::new()));
                let preview = s.preview_xpub.take();
                (next, preview)
            };
            if next.is_empty() {
                return;
            }
            let res = {
                let mut s = state.borrow_mut();
                let net = s.network();
                let matched_preview = preview_xpub.filter(|&(pnet, _)| pnet == net);
                // Move Zeroizing<String> directly (zero unzeroized copy) and reuse
                // the previewed Account #0 ExtPubKey without repeating PBKDF2.
                s.set_passphrase(next, matched_preview);
                let res = s.account_xpub(net, 0);
                if res.is_ok() {
                    s.scrub_ui_globals();
                    s.haptics.double_click();
                } else {
                    s.clear_passphrase();
                    s.scrub_ui_globals();
                    s.haptics.strong_click();
                }
                res
            };
            crate::home::refresh_home(state);
            let ui = state.borrow().ui();
            match res {
                Ok(_) => {
                    ui.global::<WalletState>()
                        .set_status_banner("Hidden wallet activated (session only)".into());
                    ui.global::<Navigate>().invoke_return_home();
                }
                Err(e) => {
                    ui.global::<PassphraseState>()
                        .set_error_message(e.to_string().into());
                }
            }
        }
    });

    ps.on_clear_passphrase({
        move || {
            {
                let mut s = state.borrow_mut();
                s.clear_passphrase();
                s.scrub_ui_globals();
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
            {
                let mut s = state.borrow_mut();
                s.draft_passphrase = Zeroizing::new(String::new());
                s.preview_xpub = None;
            }
            let ui = state.borrow().ui();
            let ps = ui.global::<PassphraseState>();
            ps.set_draft_passphrase("".into());
            ps.set_preview_fingerprint("".into());
            ps.set_error_message("".into());
            ps.set_reveal_passphrase(false);
        }
    });
}

pub fn open(state: StoredValue<AppState>) {
    let (active, warmed) = {
        let mut s = state.borrow_mut();
        let active = s.is_passphrase_active();
        let warmed = if active {
            let net = s.network();
            let acct = s.active_account();
            if s.cached_fingerprint(net, acct).is_none() {
                s.account_xpub(net, acct).is_ok()
            } else {
                false
            }
        } else {
            false
        };
        (active, warmed)
    };
    if warmed {
        crate::home::refresh_home(state);
    }
    let ui = state.borrow().ui();
    let ps = ui.global::<PassphraseState>();
    ps.set_draft_passphrase("".into());
    ps.set_preview_fingerprint("".into());
    ps.set_error_message("".into());
    ps.set_reveal_passphrase(false);
    ps.set_step(if active {
        PassphraseStep::Active
    } else {
        PassphraseStep::Warning
    });
    ui.global::<Navigate>().invoke_passphrase(Default::default());
}
