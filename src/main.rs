// SPDX-License-Identifier: ISC

//! Decred air-gapped hardware wallet for Foundation Passport Prime (KeyOS SDK).

#![feature(must_not_suspend)]
#![deny(must_not_suspend)]

use slint_keyos_platform::{
    app_ui2,
    gui_server_api::{navigation::qrscanner::MatchedQrResult, InputMessage},
    slint::ComponentHandle,
    StoredValue,
};

mod accounts;
mod balance;
mod home;
mod keys;
mod pair;
mod passphrase;
mod qr;
mod receive;
mod sign_msg;
mod sign_tx;
mod state;
mod storage;
mod theme;

use state::AppState;

// Third-party permission-checked KeyOS service bindings.
security::use_api!();
haptics::use_api!();

app_ui2!("Decred");

fn app_main(cx: AppContext, ui: AppWindow) {
    log_server::init_wait(env!("CARGO_CRATE_NAME")).unwrap();
    log::set_max_level(log::LevelFilter::Info);

    theme::init(&ui);
    cx.config.enable_swipe_back.set(false);

    let state = StoredValue::new(AppState::new(ui.as_weak(), (*cx.fs).clone()));

    home::init(state);
    receive::init(state);
    pair::init(state);
    sign_tx::init(state);
    sign_msg::init(state);
    accounts::init(state);
    passphrase::init(state);

    // Note: Do NOT probe Airlock/USB in app_main before ui.run(), because
    // GetAirlockReadAccess/GetUsbReadAccess are grantOnFirstUse modals that
    // deadlock if invoked before the GUI event loop is pumping. Balance files
    // are loaded on user action via Airlock Files or QR scan.

    // Universal-scan handoff from the KeyOS launcher QR scanner.
    cx.set_input_handler({
        let gui_api = cx.gui.clone();
        move |input| {
            if input.msg == InputMessage::NavigationFocused {
                let Ok(Some(nav_bytes)) = gui_api.navigate_pending() else {
                    return;
                };
                if let Some(matched) = MatchedQrResult::from_slice(&nav_bytes) {
                    sign_tx::reset_for_incoming_scan(state);
                    if let Err(e) = sign_tx::handle_scan_result(state, matched.scan_result) {
                        log::error!("universal QR handoff failed: {e:?}");
                        sign_tx::show_scan_error(state, &e.to_string());
                    }
                }
            }
        }
    });

    ui.run().expect("Decred UI running");
}
