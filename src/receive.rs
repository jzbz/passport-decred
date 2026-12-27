// SPDX-License-Identifier: ISC

//! Receive address verification screen.
//!
//! Derives `m/44'/coin'/account'/0/index` from the cached account `ExtPubKey`
//! (no private key needed after the session xpub is derived), renders a crisp
//! compact QR code, and splits the address into 5-char chunks for easy check.

use passport_decred_core::protocol::chunk_address;
use slint_keyos_platform::slint::{ComponentHandle, Image};
use slint_keyos_platform::StoredValue;

use crate::keys::derive_receive_address;
use crate::qr::render_qr_image;
use crate::state::AppState;
use crate::{Navigate, ReceiveState};

pub fn init(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let rs = ui.global::<ReceiveState>();

    rs.on_prev_address({
        move || {
            {
                let mut s = state.borrow_mut();
                s.step_receive_index(-1);
                s.haptics.click();
            }
            refresh(state);
        }
    });

    rs.on_next_address({
        move || {
            {
                let mut s = state.borrow_mut();
                s.step_receive_index(1);
                s.haptics.click();
            }
            refresh(state);
        }
    });

    rs.on_refresh({
        move || {
            refresh(state);
        }
    });
}

pub fn open(state: StoredValue<AppState>) {
    refresh(state);
    let ui = state.borrow().ui();
    ui.global::<Navigate>().invoke_receive(Default::default());
}

pub fn refresh(state: StoredValue<AppState>) {
    let (ui, res) = {
        let mut s = state.borrow_mut();
        let net = s.network();
        let acct = s.active_account();
        let idx = s.receive_index(net, acct);
        let path = net.address_path_string(acct, 0, idx);
        let result = s
            .account_xpub(net, acct)
            .and_then(|xpub| derive_receive_address(&s.secp, &xpub, idx))
            .map(|addr| (idx, path, addr));
        (s.ui(), result)
    };

    let rs = ui.global::<ReceiveState>();
    match res {
        Ok((idx, path, addr)) => {
            let chunks = chunk_address(&addr);
            let qr = render_qr_image(addr.as_bytes()).unwrap_or_default();
            rs.set_error_message("".into());
            rs.set_address_index(idx as i32);
            rs.set_derivation_path(path.into());
            rs.set_full_address(addr.into());
            rs.set_top_first(chunks.top_first.into());
            rs.set_top_rest(chunks.top_rest.into());
            rs.set_bottom_rest(chunks.bottom_rest.into());
            rs.set_bottom_last(chunks.bottom_last.into());
            rs.set_qr_image(qr);
            crate::home::refresh_home(state);
        }
        Err(e) => {
            rs.set_full_address("".into());
            rs.set_top_first("".into());
            rs.set_top_rest("".into());
            rs.set_bottom_rest("".into());
            rs.set_bottom_last("".into());
            rs.set_qr_image(Image::default());
            rs.set_error_message(e.to_string().into());
        }
    }
}
