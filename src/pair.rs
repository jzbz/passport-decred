// SPDX-License-Identifier: ISC

//! Watch-only pairing screen (`UR:DCR-ACCOUNT/...`, raw `dpub`/`tpub` QR, and
//! `.dcracct` JSON export to Airlock / USB for Decred Koban).

use passport_decred_core::protocol::{
    format_fingerprint, AccountExportItem, AccountExportPackage, AccountQrPayload,
};
use slint_keyos_platform::slint::{ComponentHandle, Image};
use slint_keyos_platform::StoredValue;

use crate::qr::render_qr_image;
use crate::state::AppState;
use crate::storage::write_exchange_file;
use crate::{Navigate, PairState};

pub fn init(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let ps = ui.global::<PairState>();

    ps.on_toggle_qr_mode({
        move || {
            let ui = state.borrow().ui();
            let ps = ui.global::<PairState>();
            ps.set_raw_xpub_mode(!ps.get_raw_xpub_mode());
            state.borrow().haptics.click();
            refresh(state);
        }
    });

    ps.on_save_to_airlock({
        move || {
            if let Err(e) = save_active_account(state) {
                let ui = state.borrow().ui();
                let ps = ui.global::<PairState>();
                ps.set_status_is_error(true);
                ps.set_status_message(e.to_string().into());
                state.borrow().haptics.strong_click();
            }
        }
    });

    ps.on_refresh({
        move || {
            refresh(state);
        }
    });
}

pub fn open(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let ps = ui.global::<PairState>();
    ps.set_status_message("".into());
    ps.set_status_is_error(false);
    refresh(state);
    ui.global::<Navigate>().invoke_pair(Default::default());
}

pub fn refresh(state: StoredValue<AppState>) {
    let raw_mode = state.borrow().ui().global::<PairState>().get_raw_xpub_mode();

    let (ui, res) = {
        let mut s = state.borrow_mut();
        let net = s.network();
        let acct = s.active_account();
        let name = s.account_name(acct);
        let pass_active = s.is_passphrase_active();
        let path = net.account_path_string(acct);
        let result = s.account_xpub(net, acct).map(|xpub| {
            let fp = format_fingerprint(xpub.fingerprint());
            let xpub_str = xpub.to_base58();
            let qr_text = if raw_mode {
                xpub_str.clone()
            } else {
                AccountQrPayload::from_xpub(net, acct, &name, &xpub, pass_active)
                    .to_ur_string()
                    .unwrap_or_else(|_| xpub_str.clone())
            };
            (path, fp, xpub_str, qr_text)
        });
        (s.ui(), result)
    };

    let ps = ui.global::<PairState>();
    match res {
        Ok((path, fp, xpub_str, qr_text)) => {
            let qr = render_qr_image(qr_text.as_bytes()).unwrap_or_default();
            let preview = if raw_mode || xpub_str.len() <= 28 {
                xpub_str
            } else {
                format!(
                    "{}…{}",
                    &xpub_str[..16],
                    &xpub_str[xpub_str.len() - 12..]
                )
            };
            ps.set_status_is_error(false);
            ps.set_status_message("".into());
            ps.set_derivation_path(path.into());
            ps.set_fingerprint(fp.into());
            ps.set_xpub_preview(preview.into());
            ps.set_qr_image(qr);
            crate::home::refresh_home(state);
        }
        Err(e) => {
            // Clear stale previous-wallet QR and key fields on failure.
            ps.set_xpub_preview("".into());
            ps.set_fingerprint("".into());
            ps.set_qr_image(Image::default());
            ps.set_status_is_error(true);
            ps.set_status_message(e.to_string().into());
        }
    }
}

fn save_active_account(state: StoredValue<AppState>) -> anyhow::Result<()> {
    let (ui, saved_path) = {
        let mut s = state.borrow_mut();
        let net = s.network();
        let acct = s.active_account();
        let name = s.account_name(acct);
        let pass_active = s.is_passphrase_active();
        let xpub = s.account_xpub(net, acct)?;
        let item = AccountExportItem {
            index: acct,
            name,
            path: net.account_path_string(acct),
            xpub: xpub.to_base58(),
            fingerprint: format_fingerprint(xpub.fingerprint()),
        };
        let pkg = AccountExportPackage::new(net, pass_active, vec![item]);
        let json = pkg.to_json_pretty()?;
        let filename = format!("passport-decred-{}-acct{acct}.dcracct", net.wire_name());
        let saved = write_exchange_file(&s.fs, &filename, None, json.as_bytes())?;
        s.haptics.double_click();
        (s.ui(), saved)
    };

    let ps = ui.global::<PairState>();
    ps.set_status_is_error(false);
    ps.set_status_message(format!("Saved {saved_path}").into());
    Ok(())
}
