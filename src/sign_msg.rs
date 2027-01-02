// SPDX-License-Identifier: ISC

//! Air-gapped Decred message signing (`UR:DCR-SIGN-MESSAGE` / `*.dcrmsg` ->
//! `UR:DCR-SIGNATURE` / `*-signed.dcrmsg`).

use anyhow::{anyhow, Result};
use fs::Location;
use passport_decred_core::protocol::{
    chunk_address, encode_single_ur, review_sign_message, sign_decred_message, SignMessageRequest,
    SignMessageResponse, UR_TYPE_SIGNATURE,
};
use slint_keyos_platform::slint::{ComponentHandle, Image};
use slint_keyos_platform::StoredValue;

use crate::keys::load_master_key;
use crate::qr::render_qr_image;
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
            clear_sign_msg_ui(state);
        }
    });

    sm.on_save_signed_to_airlock({
        move || {
            if let Err(e) = save_current_signed_msg(state) {
                state.borrow().haptics.strong_click();
                let ui = state.borrow().ui();
                ui.global::<SignMsgState>()
                    .set_save_error(e.to_string().into());
            }
        }
    });

    sm.on_show_signed_qr({
        move || {
            if let Err(e) = show_current_signed_qr(state) {
                state.borrow().haptics.strong_click();
                let ui = state.borrow().ui();
                ui.global::<SignMsgState>()
                    .set_save_error(e.to_string().into());
            }
        }
    });
}

fn clear_sign_msg_ui(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_screen(MsgScreenState::Idle);
    sm.set_origin_label("".into());
    sm.set_signing_account("".into());
    sm.set_derivation_path("".into());
    sm.set_top_first("".into());
    sm.set_top_rest("".into());
    sm.set_bottom_rest("".into());
    sm.set_bottom_last("".into());
    sm.set_message_text("".into());
    sm.set_message_hex("".into());
    sm.set_message_hex_truncated(false);
    sm.set_message_byte_len(0);
    sm.set_has_warning(false);
    sm.set_warning_text("".into());
    sm.set_signed_qr_image(Image::default());
    sm.set_signature_b64("".into());
    sm.set_saved_filename("".into());
    sm.set_save_error("".into());
    sm.set_error_message("".into());
}

pub fn ingest_msg_bytes(
    state: StoredValue<AppState>,
    origin: RequestOrigin,
    source_name: Option<String>,
    source_location: Option<Location>,
    bytes: &[u8],
) -> Result<()> {
    let req = SignMessageRequest::decode_cbor(bytes).map_err(|e| anyhow!("{e}"))?;

    let (review, account_label) = {
        let mut s = state.borrow_mut();
        let net = s.network();
        // Derive without inserting untrusted req.account into xpub_cache yet.
        let xpub = s
            .derive_for_untrusted_account(net, req.account)
            .map_err(|e| anyhow!("Seed error: {e}"))?;
        let review = review_sign_message(&s.secp, net, &xpub, &req).map_err(|e| anyhow!("{e}"))?;
        if s.has_account(req.account) {
            s.insert_cached_xpub(net, req.account, xpub);
        }
        let account_label = format!("{} (#{})", s.account_name(req.account), req.account);
        s.clear_pending_tx();
        s.clear_pending_msg();
        s.pending_msg = Some(PendingMsg {
            origin,
            source_name,
            source_location,
            req,
        });
        s.haptics.click();
        (review, account_label)
    };

    let chunks = chunk_address(&review.address);
    let mut warnings = Vec::new();
    if review.has_bidi_or_invisible {
        warnings.push("Message contains hidden Unicode BiDi/invisible controls (escaped below).");
    }
    if review.has_control_chars {
        warnings.push("Message contains control characters or bare CR (escaped below).");
    }
    if review.has_non_ascii {
        warnings.push("Message contains non-ASCII Unicode — verify raw hex below.");
    }

    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_origin_label(origin.label().into());
    sm.set_signing_account(account_label.into());
    sm.set_derivation_path(review.path.into());
    sm.set_top_first(chunks.top_first.into());
    sm.set_top_rest(chunks.top_rest.into());
    sm.set_bottom_rest(chunks.bottom_rest.into());
    sm.set_bottom_last(chunks.bottom_last.into());
    sm.set_message_text(review.message.into());
    sm.set_message_hex(review.message_hex.into());
    sm.set_message_hex_truncated(review.message_hex_truncated);
    sm.set_message_byte_len(review.byte_len as i32);
    sm.set_has_warning(!warnings.is_empty());
    sm.set_warning_text(warnings.join(" ").into());
    sm.set_save_error("".into());
    sm.set_screen(MsgScreenState::Review);

    navigate_to_sign_msg(state);
    Ok(())
}

fn approve_and_sign(state: StoredValue<AppState>) -> Result<()> {
    let (origin, source_name, source_location, resp) = {
        let mut s = state.borrow_mut();
        let pending = s
            .pending_msg
            .take()
            .ok_or_else(|| anyhow!("No message awaiting signature"))?;
        let resp: SignMessageResponse = {
            let master = load_master_key(&s.security, s.passphrase(), s.network())
                .map_err(|e| anyhow!("Seed error: {e}"))?;
            sign_decred_message(&s.secp, &master, &pending.req).map_err(|e| anyhow!("{e}"))?
        };
        (
            pending.origin,
            pending.source_name,
            pending.source_location,
            resp,
        )
    };

    let resp_cbor = resp.encode_cbor().map_err(|e| anyhow!("{e}"))?;
    let sig_b64 = resp.signature_base64();

    {
        let mut s = state.borrow_mut();
        s.signed_msg_cbor = Some(resp_cbor);
        s.signed_msg_source_name = source_name;
        s.signed_msg_location = source_location;
        s.haptics.double_click();
    }

    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_signature_b64(sig_b64.into());
    sm.set_save_error("".into());

    match origin {
        RequestOrigin::Qr => show_current_signed_qr(state),
        RequestOrigin::Airlock => {
            if let Err(e) = save_current_signed_msg(state) {
                state.borrow().haptics.strong_click();
                let ui = state.borrow().ui();
                let sm = ui.global::<SignMsgState>();
                sm.set_saved_filename("Not yet saved".into());
                sm.set_save_error(e.to_string().into());
                sm.set_screen(MsgScreenState::SignedFile);
            }
            Ok(())
        }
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

    let qr = render_qr_image(ur.as_bytes())
        .ok_or_else(|| anyhow!("Failed to render signature QR"))?;
    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_signed_qr_image(qr);
    sm.set_save_error("".into());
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
        let saved = write_exchange_file(&s.fs, &out_name, s.signed_msg_location, cbor)?;
        (s.ui(), saved)
    };
    let sm = ui.global::<SignMsgState>();
    sm.set_saved_filename(saved_path.into());
    sm.set_save_error("".into());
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
