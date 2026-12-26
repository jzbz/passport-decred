// SPDX-License-Identifier: ISC

//! Receive address verification screen.
//!
//! Derives `m/44'/coin'/account'/0/index` from the cached account `ExtPubKey`
//! (no private key needed after the session xpub is derived), renders a crisp
//! QR code, and splits the address into 5-char chunks for easy human check.

use passport_decred_core::protocol::chunk_address;
use slint_keyos_platform::slint::{Color, ComponentHandle};
use slint_keyos_platform::StoredValue;

use crate::keys::derive_receive_address;
use crate::state::AppState;
use crate::{Navigate, ReceiveState};

pub fn init(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let rs = ui.global::<ReceiveState>();

    rs.on_prev_address({
        move || {
            {
                let mut s = state.borrow_mut();
                let acct = s.active_account();
                if let Some(a) = s.store.account_mut(acct) {
                    if a.next_receive_index > 0 {
                        a.next_receive_index -= 1;
                    }
                }
                s.store.save(&s.fs);
                s.haptics.click();
            }
            refresh(state);
        }
    });

    rs.on_next_address({
        move || {
            {
                let mut s = state.borrow_mut();
                let acct = s.active_account();
                if let Some(a) = s.store.account_mut(acct) {
                    a.next_receive_index = a.next_receive_index.saturating_add(1);
                }
                s.store.save(&s.fs);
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
        let idx = s
            .store
            .account(acct)
            .map(|a| a.next_receive_index)
            .unwrap_or(0);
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
            let qr = slint_keyos_platform::qrcode::render(
                addr.as_bytes(),
                Color::from_rgb_u8(12, 18, 34),
                Color::from_rgb_u8(255, 255, 255),
            );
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
            rs.set_error_message(e.to_string().into());
        }
    }
}
