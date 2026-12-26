// SPDX-License-Identifier: ISC

//! Air-gapped Decred message signing (`UR:DCR-SIGN-MESSAGE` / `*.dcrmsg` ->
//! `UR:DCR-SIGNATURE` / `*-signed.dcrmsg`).

use anyhow::{anyhow, Result};
use passport_decred_core::protocol::{
    chunk_address, encode_single_ur, review_sign_message, sign_decred_message, SignMessageRequest,
    SignMessageResponse, UR_TYPE_SIGNATURE,
};
use slint_keyos_platform::slint::{Color, ComponentHandle};
use slint_keyos_platform::StoredValue;

use crate::keys::load_master_key;
use crate::state::{AppState, PendingMsg, RequestOrigin};
use crate::storage::{safe_signed_output_name, write_exchange_file};
use crate::{MsgScreenState, Navigate, RouteOption, RouteState, SignMsgState};

pub fn init(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();

    sm.on_approve_sign({
        move || {
            if let Err(e) = approve_and_sign(state) {
                log::error!("message signing failed: {e:?}");
                show_error(state, &e.to_string());
            }
        }
    });

    sm.on_reject_cancel({
        move || {
            state.borrow_mut().clear_pending_msg();
            let ui = state.borrow().ui();
            ui.global::<SignMsgState>().set_screen(MsgScreenState::Idle);
        }
    });

    sm.on_save_signed_to_airlock({
        move || {
            if let Err(e) = save_current_signed_msg(state) {
                show_error(state, &e.to_string());
            }
        }
    });

    sm.on_show_signed_qr({
        move || {
            if let Err(e) = show_current_signed_qr(state) {
                show_error(state, &e.to_string());
            }
        }
    });
}

pub fn ingest_msg_bytes(
    state: StoredValue<AppState>,
    origin: RequestOrigin,
    source_name: Option<String>,
    bytes: &[u8],
) -> Result<()> {
    let req = SignMessageRequest::decode_cbor(bytes).map_err(|e| anyhow!("{e}"))?;

    let review = {
        let mut s = state.borrow_mut();
        let net = s.network();
        let xpub = s
            .account_xpub(net, req.account)
            .map_err(|e| anyhow!("Seed error: {e}"))?;
        let review = review_sign_message(&s.secp, net, &xpub, &req).map_err(|e| anyhow!("{e}"))?;
        s.clear_pending_msg();
        s.pending_msg = Some(PendingMsg {
            origin,
            source_name,
            raw_cbor: bytes.to_vec(),
        });
        s.haptics.click();
        review
    };

    let chunks = chunk_address(&review.address);
    let mut warnings = Vec::new();
    if review.has_control_chars {
        warnings.push("Message contains non-printable control characters.");
    }
    if review.has_non_ascii {
        warnings.push("Message contains non-ASCII Unicode characters — inspect carefully.");
    }

    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_derivation_path(review.path.into());
    sm.set_top_first(chunks.top_first.into());
    sm.set_top_rest(chunks.top_rest.into());
    sm.set_bottom_rest(chunks.bottom_rest.into());
    sm.set_bottom_last(chunks.bottom_last.into());
    sm.set_message_text(review.message.into());
    sm.set_has_warning(!warnings.is_empty());
    sm.set_warning_text(warnings.join(" ").into());
    sm.set_screen(MsgScreenState::Review);

    navigate_to_sign_msg(state);
    Ok(())
}

fn approve_and_sign(state: StoredValue<AppState>) -> Result<()> {
    let (origin, source_name, raw_cbor) = {
        let s = state.borrow();
        let pending = s
            .pending_msg
            .as_ref()
            .ok_or_else(|| anyhow!("No message awaiting signature"))?;
        (
            pending.origin,
            pending.source_name.clone(),
            pending.raw_cbor.clone(),
        )
    };

    let req = SignMessageRequest::decode_cbor(&raw_cbor).map_err(|e| anyhow!("{e}"))?;

    let resp: SignMessageResponse = {
        let s = state.borrow();
        let master = load_master_key(&s.security, s.passphrase(), s.network())
            .map_err(|e| anyhow!("Seed error: {e}"))?;
        sign_decred_message(&s.secp, &master, &req).map_err(|e| anyhow!("{e}"))?
    };

    let resp_cbor = resp.encode_cbor().map_err(|e| anyhow!("{e}"))?;
    let sig_b64 = resp.signature_base64();

    {
        let mut s = state.borrow_mut();
        s.pending_msg = None;
        s.signed_msg_cbor = Some(resp_cbor);
        s.signed_msg_source_name = source_name;
        s.haptics.double_click();
    }

    let ui = state.borrow().ui();
    ui.global::<SignMsgState>().set_signature_b64(sig_b64.into());

    match origin {
        RequestOrigin::Qr => show_current_signed_qr(state),
        RequestOrigin::Airlock => save_current_signed_msg(state),
    }
}

fn show_current_signed_qr(state: StoredValue<AppState>) -> Result<()> {
    let ur = {
        let s = state.borrow();
        let cbor = s
            .signed_msg_cbor
            .as_deref()
            .ok_or_else(|| anyhow!("No signed message available"))?;
        encode_single_ur(UR_TYPE_SIGNATURE, cbor)
    };

    let qr = slint_keyos_platform::qrcode::render(
        ur.as_bytes(),
        Color::from_rgb_u8(12, 18, 34),
        Color::from_rgb_u8(255, 255, 255),
    );
    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_signed_qr_image(qr);
    sm.set_screen(MsgScreenState::SignedQr);
    Ok(())
}

fn save_current_signed_msg(state: StoredValue<AppState>) -> Result<()> {
    let (ui, saved_path) = {
        let s = state.borrow();
        let cbor = s
            .signed_msg_cbor
            .as_deref()
            .ok_or_else(|| anyhow!("No signed message available"))?;
        let out_name = safe_signed_output_name(s.signed_msg_source_name.as_deref(), ".dcrmsg");
        let saved = write_exchange_file(&s.fs, &out_name, cbor)?;
        (s.ui(), saved)
    };
    let sm = ui.global::<SignMsgState>();
    sm.set_saved_filename(saved_path.into());
    sm.set_screen(MsgScreenState::SignedFile);
    Ok(())
}

pub fn show_error(state: StoredValue<AppState>, msg: &str) {
    state.borrow().haptics.strong_click();
    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_error_message(msg.into());
    sm.set_screen(MsgScreenState::Error);
    navigate_to_sign_msg(state);
}

fn navigate_to_sign_msg(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    if ui.global::<RouteState>().get_active() != RouteOption::SignMsg {
        ui.global::<Navigate>().invoke_sign_msg(Default::default());
    }
}
