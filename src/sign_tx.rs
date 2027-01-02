// SPDX-License-Identifier: ISC

//! Air-gapped Decred transaction signing (`dcr-rs` airgap v3), QR scanner
//! dispatch (for tx, message, and balance URs), and Airlock/USB file picker.

use anyhow::{anyhow, Result};
use dcr_rs::airgap::{sign_request, ReviewSummary};
use fs::Location;
use passport_decred_core::protocol::{
    chunk_address, classify_tx_outputs, decode_single_ur, decode_tx_request_checked,
    estimate_signed_tx_bytes, fee_is_worrying, format_dcr_atoms, locktime_expiry_warning,
    verify_wire_network, ClassifiedTxOutputs, UrFrameStream, UR_TYPE_BALANCE, UR_TYPE_SIGNED_TX,
    UR_TYPE_SIGN_MESSAGE, UR_TYPE_SIGN_REQUEST,
};
use slint_keyos_platform::gui_server_api::navigation::qrscanner::{ScanQrOptions, ScanQrResult};
use slint_keyos_platform::navigation::open_qr_scanner;
use slint_keyos_platform::slint::{ComponentHandle, Image, ModelRc, VecModel};
use slint_keyos_platform::StoredValue;

use crate::keys::load_master_key;
use crate::qr::render_qr_image;
use crate::state::{AppState, PendingTx, RequestOrigin};
use crate::storage::{
    list_exchange_files, read_exchange_file, safe_signed_output_name, write_exchange_file,
    ExchangeKind,
};
use crate::{
    ExchangeFileItem, MsgScreenState, Navigate, OpReturnRow, RecipientRow, RouteOption, RouteState,
    SignMsgState, SignTxState, TxScreenState,
};

const SIGNED_QR_FRAGMENT_BYTES: usize = 160;

pub fn init(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let st = ui.global::<SignTxState>();

    st.on_refresh_files({
        move || {
            refresh_file_picker(state);
        }
    });

    st.on_pick_file({
        move |idx| {
            if let Err(e) = load_picked_file(state, idx) {
                log::error!("load file #{idx} failed: {e:?}");
                let ui = state.borrow().ui();
                ui.global::<SignTxState>().set_error_return_to_picker(true);
                show_error(state, &e.to_string());
            }
        }
    });

    st.on_dismiss_error({
        move || {
            let return_to_picker = state
                .borrow()
                .ui()
                .global::<SignTxState>()
                .get_error_return_to_picker();
            state.borrow_mut().clear_pending_tx();
            clear_sign_tx_ui(state);
            if return_to_picker {
                refresh_file_picker(state);
                let ui = state.borrow().ui();
                ui.global::<SignTxState>()
                    .set_screen(TxScreenState::PickFile);
            } else {
                crate::home::go_home(state);
            }
        }
    });

    st.on_approve_sign({
        move || {
            if let Err(e) = approve_and_sign(state) {
                log::error!("tx signing failed: {e:?}");
                show_error(state, &e.to_string());
            }
        }
    });

    st.on_reject_cancel({
        move || {
            state.borrow_mut().clear_pending_tx();
            clear_sign_tx_ui(state);
        }
    });

    st.on_advance_qr_frame({
        move || {
            advance_signed_qr(state);
        }
    });

    st.on_toggle_qr_pause({
        move || {
            let ui = state.borrow().ui();
            let st = ui.global::<SignTxState>();
            st.set_qr_paused(!st.get_qr_paused());
            state.borrow().haptics.click();
        }
    });

    st.on_save_signed_to_airlock({
        move || {
            if let Err(e) = save_current_signed_tx(state) {
                // Keep the already-signed transaction intact and report save error inline
                // so the user can retry saving or fall back to Show Signed QR.
                state.borrow().haptics.strong_click();
                let ui = state.borrow().ui();
                ui.global::<SignTxState>()
                    .set_save_error(e.to_string().into());
            }
        }
    });

    st.on_show_signed_qr({
        move || {
            if let Err(e) = display_current_signed_qr(state) {
                state.borrow().haptics.strong_click();
                let ui = state.borrow().ui();
                ui.global::<SignTxState>()
                    .set_save_error(e.to_string().into());
            }
        }
    });
}

fn clear_sign_tx_ui(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let st = ui.global::<SignTxState>();
    st.set_screen(TxScreenState::Idle);
    st.set_origin_label("".into());
    st.set_signing_account("".into());
    st.set_headline_label("SENDING".into());
    st.set_send_total("".into());
    st.set_fee_display("".into());
    st.set_fee_rate("".into());
    st.set_change_display("".into());
    st.set_has_change(false);
    st.set_fee_warning(false);
    st.set_fee_acknowledged(false);
    st.set_locktime_warning("".into());
    st.set_recipients(ModelRc::new(VecModel::default()));
    st.set_op_returns(ModelRc::new(VecModel::default()));
    st.set_signed_qr_image(Image::default());
    st.set_qr_frame_index(0);
    st.set_qr_frame_total(0);
    st.set_saved_filename("".into());
    st.set_save_error("".into());
    st.set_error_message("".into());
    st.set_error_return_to_picker(false);
}

/// Open the KeyOS modal QR scanner and route the decoded payload to tx sign,
/// message sign, or companion balance.
pub fn begin_qr_scan(state: StoredValue<AppState>) -> Result<()> {
    let opts = ScanQrOptions {
        header_title: "Scan from Koban".into(),
        message: "Point the camera at a Decred transaction, message, or balance QR.".into(),
        header_left_icon: String::new(),
        header_right_icon: "close".into(),
        ..ScanQrOptions::default()
    };

    let scan = match open_qr_scanner::<crate::gui_permissions::GuiPermissions>(opts) {
        Ok(Some(s)) => s,
        Ok(None) => return Ok(()),
        Err(e) => return Err(anyhow!("QR scanner unavailable: {e:?}")),
    };

    reset_for_incoming_scan(state);
    handle_scan_result(state, scan)
}

/// Route a completed QR scan (from either in-app scan or launcher universal scan).
pub fn handle_scan_result(state: StoredValue<AppState>, scan: ScanQrResult) -> Result<()> {
    match scan {
        ScanQrResult::Ur2 { ur_type, data, .. } => match ur_type.to_ascii_lowercase().as_str() {
            UR_TYPE_SIGN_REQUEST => ingest_tx_bytes(state, RequestOrigin::Qr, None, None, &data),
            UR_TYPE_SIGN_MESSAGE => {
                crate::sign_msg::ingest_msg_bytes(state, RequestOrigin::Qr, None, None, &data)
            }
            UR_TYPE_BALANCE => {
                let text = String::from_utf8(data)
                    .map_err(|e| anyhow!("Balance QR is not valid UTF-8: {e}"))?;
                crate::balance::apply_text(state, &text, "QR")?;
                crate::home::go_home(state);
                Ok(())
            }
            other => Err(anyhow!("Unsupported Decred QR type: {other}")),
        },
        ScanQrResult::Qr { data, .. } => {
            let text = String::from_utf8_lossy(&data);
            let trimmed = text.trim();
            let upper = trimmed.to_ascii_uppercase();
            if upper.starts_with("UR:DCR-BALANCE/") {
                crate::balance::ingest_ur_string(state, trimmed)?;
                crate::home::go_home(state);
                Ok(())
            } else if upper.starts_with("UR:DCR-SIGN-REQUEST/") {
                let raw = decode_single_ur(trimmed, UR_TYPE_SIGN_REQUEST)
                    .map_err(|e| anyhow!("{e}"))?;
                ingest_tx_bytes(state, RequestOrigin::Qr, None, None, &raw)
            } else if upper.starts_with("UR:DCR-SIGN-MESSAGE/") {
                let raw = decode_single_ur(trimmed, UR_TYPE_SIGN_MESSAGE)
                    .map_err(|e| anyhow!("{e}"))?;
                crate::sign_msg::ingest_msg_bytes(state, RequestOrigin::Qr, None, None, &raw)
            } else {
                Err(anyhow!(
                    "Unrecognized QR code — scan a Decred transaction, message, or balance UR."
                ))
            }
        }
        _ => Ok(()),
    }
}

pub fn reset_for_incoming_scan(state: StoredValue<AppState>) {
    {
        let mut s = state.borrow_mut();
        s.clear_pending_tx();
        s.clear_pending_msg();
    }
    clear_sign_tx_ui(state);
    let ui = state.borrow().ui();
    let sm = ui.global::<SignMsgState>();
    sm.set_screen(MsgScreenState::Idle);
    sm.set_origin_label("".into());
    sm.set_signing_account("".into());
    sm.set_derivation_path("".into());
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

pub fn open_file_picker(state: StoredValue<AppState>) {
    refresh_file_picker(state);
    let ui = state.borrow().ui();
    ui.global::<SignTxState>()
        .set_screen(TxScreenState::PickFile);
    navigate_to_sign_tx(state);
}

fn refresh_file_picker(state: StoredValue<AppState>) {
    let (ui, items, hint) = {
        let mut s = state.borrow_mut();
        let (files, hint) = list_exchange_files(&s.fs);
        let items: Vec<ExchangeFileItem> = files
            .iter()
            .map(|f| ExchangeFileItem {
                name: f.name.clone().into(),
                display_name: f.display_name.clone().into(),
                source_label: f.source_label.into(),
                kind: f.kind.label().into(),
                size_label: f.size_label().into(),
            })
            .collect();
        s.exchange_files = files;
        (s.ui(), items, hint)
    };
    let st = ui.global::<SignTxState>();
    st.set_error_return_to_picker(false);
    st.set_files(ModelRc::new(VecModel::from(items)));
    st.set_files_hint(hint.into());
}

fn load_picked_file(state: StoredValue<AppState>, row_idx: i32) -> Result<()> {
    let entry = {
        let s = state.borrow();
        let idx = usize::try_from(row_idx).map_err(|_| anyhow!("Invalid file selection"))?;
        s.exchange_files
            .get(idx)
            .cloned()
            .ok_or_else(|| anyhow!("Selected file is no longer listed"))?
    };

    let bytes = {
        let s = state.borrow();
        read_exchange_file(&s.fs, &entry.name, entry.location, entry.kind.max_bytes())?
    };

    match entry.kind {
        ExchangeKind::UnsignedTx => ingest_tx_bytes(
            state,
            RequestOrigin::Airlock,
            Some(entry.name),
            entry.location,
            &bytes,
        ),
        ExchangeKind::MessageRequest => crate::sign_msg::ingest_msg_bytes(
            state,
            RequestOrigin::Airlock,
            Some(entry.name),
            entry.location,
            &bytes,
        ),
        ExchangeKind::Balance => {
            let text = String::from_utf8(bytes)
                .map_err(|e| anyhow!("Balance file is not valid UTF-8: {e}"))?;
            crate::balance::apply_text(state, &text, entry.source_label)?;
            crate::home::go_home(state);
            Ok(())
        }
    }
}

/// Trustless decode, wire-network verification, funding-tx verification,
/// ownership proof, exhaustive output classification, and UI review rendering
/// for a `dcr-rs` v3 unsigned transaction package.
pub fn ingest_tx_bytes(
    state: StoredValue<AppState>,
    origin: RequestOrigin,
    source_name: Option<String>,
    source_location: Option<Location>,
    bytes: &[u8],
) -> Result<()> {
    let decoded = decode_tx_request_checked(bytes).map_err(|e| anyhow!("{e}"))?;
    let req = decoded.req;
    let n_in = req.inputs.len();
    let n_out = req.outputs.len();
    let est_bytes = estimate_signed_tx_bytes(&req);

    let (summary, classified, account_label, needs_fee_ack) = {
        let mut s = state.borrow_mut();
        let net = s.network();
        verify_wire_network(decoded.wire_network, net).map_err(|e| anyhow!("REFUSED: {e}"))?;

        // Exhaustive output check (refuses >0-DCR OP_RETURN burns, enforces
        // device-side output/input bounds, surfaces all non-standard scripts).
        let classified = classify_tx_outputs(&req, net).map_err(|e| anyhow!("REFUSED: {e}"))?;

        // Derive account xpub without polluting xpub_cache on untrusted req.account.
        let xpub = s
            .derive_for_untrusted_account(net, req.account)
            .map_err(|e| anyhow!("Seed error: {e}"))?;

        if let Some(fp) = req.account_fp {
            if xpub.fingerprint() != fp {
                return Err(anyhow!(
                    "This transaction belongs to a different wallet, network ({}), account, or passphrase.",
                    net.display_name()
                ));
            }
        }

        // Single consolidated trustless check: `review_owned` calls validate(),
        // check_account_fp(), prove_owned_inputs(), and prove_change_outputs().
        let summary = req
            .review_owned(&s.secp, &xpub)
            .map_err(|e| anyhow!("REFUSED: {e}"))?;
        if summary.tx_kind != dcr_rs::TxKind::Regular {
            return Err(anyhow!(
                "REFUSED: Ticket purchase (SStx) signing is not supported on Passport Prime yet"
            ));
        }

        // Only cache xpub after ownership is cryptographically proven, and only
        // for known accounts of the active wallet within the bounded cache cap.
        if s.has_account(req.account) {
            s.insert_cached_xpub(net, req.account, xpub);
        }

        let needs_fee_ack = fee_is_worrying(summary.fee, &summary.recipients);
        let account_label = format!("{} (#{})", s.account_name(req.account), req.account);

        s.clear_pending_tx();
        s.pending_tx = Some(PendingTx {
            origin,
            source_name,
            source_location,
            req,
            needs_fee_ack,
        });
        s.haptics.click();
        (summary, classified, account_label, needs_fee_ack)
    };

    render_review(
        state,
        &summary,
        &classified,
        &account_label,
        origin,
        n_in,
        n_out,
        est_bytes,
        needs_fee_ack,
    );
    navigate_to_sign_tx(state);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_review(
    state: StoredValue<AppState>,
    summary: &ReviewSummary,
    classified: &ClassifiedTxOutputs,
    account_label: &str,
    origin: RequestOrigin,
    n_in: usize,
    n_out: usize,
    est_bytes: usize,
    worrying: bool,
) {
    let ui = state.borrow().ui();
    let st = ui.global::<SignTxState>();

    let change_total: i64 = summary.change.iter().map(|(_, amt)| *amt).sum();

    let recip_rows: Vec<RecipientRow> = classified
        .recipients
        .iter()
        .map(|(addr, amt)| {
            let c = chunk_address(addr);
            RecipientRow {
                top_first: c.top_first.into(),
                top_rest: c.top_rest.into(),
                bottom_rest: c.bottom_rest.into(),
                bottom_last: c.bottom_last.into(),
                amount: format_dcr_atoms(*amt).into(),
            }
        })
        .collect();

    let op_rows: Vec<OpReturnRow> = classified
        .data_and_script_outputs
        .iter()
        .map(|op| OpReturnRow {
            header: op.header.clone().into(),
            display: op.display.clone().into(),
            is_non_standard: op.is_non_standard,
        })
        .collect();

    let fee_rate_str = if est_bytes > 0 {
        let tenths = (i128::from(summary.fee.max(0)) * 10) / (est_bytes as i128);
        format!(
            "≈ {}.{} atoms/B (est. {est_bytes} B)",
            tenths / 10,
            tenths % 10
        )
    } else {
        String::new()
    };

    let headline = if classified.send_total == 0 && classified.recipients.is_empty() {
        if !classified.data_and_script_outputs.is_empty() {
            "DATA / SELF-TRANSACTION"
        } else {
            "SELF-TRANSFER / CONSOLIDATION"
        }
    } else {
        "SENDING"
    };

    st.set_origin_label(origin.label().into());
    st.set_signing_account(account_label.into());
    st.set_headline_label(headline.into());
    st.set_send_total(format_dcr_atoms(classified.send_total).into());
    st.set_fee_display(format_dcr_atoms(summary.fee).into());
    st.set_fee_rate(fee_rate_str.into());
    st.set_has_change(!summary.change.is_empty());
    st.set_change_display(format_dcr_atoms(change_total).into());
    st.set_fee_warning(worrying);
    st.set_fee_acknowledged(false);
    st.set_locktime_warning(
        locktime_expiry_warning(summary)
            .unwrap_or_default()
            .into(),
    );
    st.set_input_count(n_in as i32);
    st.set_output_count(n_out as i32);
    st.set_recipients(ModelRc::new(VecModel::from(recip_rows)));
    st.set_op_returns(ModelRc::new(VecModel::from(op_rows)));
    st.set_save_error("".into());
    st.set_screen(TxScreenState::Review);
}

fn approve_and_sign(state: StoredValue<AppState>) -> Result<()> {
    // Defense-in-depth: re-check high-fee acknowledgement gate independent of
    // UI slider disabled state without repeating CBOR decode or review_owned.
    let needs_ack = {
        let s = state.borrow();
        let pending = s
            .pending_tx
            .as_ref()
            .ok_or_else(|| anyhow!("No transaction awaiting signature"))?;
        pending.needs_fee_ack
    };
    if needs_ack
        && !state
            .borrow()
            .ui()
            .global::<SignTxState>()
            .get_fee_acknowledged()
    {
        return Err(anyhow!("REFUSED: High-fee warning was not acknowledged"));
    }

    // Consume the pending request, sign once via dcr-rs (which independently
    // re-validates and checks every prev_script and change output), and drop
    // the master private key immediately.
    let (origin, source_name, source_location, signed_bytes) = {
        let mut s = state.borrow_mut();
        let pending = s
            .pending_tx
            .take()
            .ok_or_else(|| anyhow!("No transaction awaiting signature"))?;
        let signed_bytes = {
            let master = load_master_key(&s.security, s.passphrase(), s.network())
                .map_err(|e| anyhow!("Seed error: {e}"))?;
            sign_request(&s.secp, &master, &pending.req).map_err(|e| anyhow!("Signing failed: {e}"))?
        };
        (
            pending.origin,
            pending.source_name,
            pending.source_location,
            signed_bytes,
        )
    };

    {
        let mut s = state.borrow_mut();
        s.signed_tx_bytes = Some(signed_bytes);
        s.signed_tx_source_name = source_name;
        s.signed_tx_location = source_location;
        s.signed_tx_ur_stream = None;
        s.haptics.double_click();
    }

    match origin {
        RequestOrigin::Qr => display_current_signed_qr(state),
        RequestOrigin::Airlock => {
            if let Err(e) = save_current_signed_tx(state) {
                // Airlock/USB save failed after signing: do NOT discard the signed tx.
                // Show SignedFile screen with inline error + Retry + Show Signed QR.
                state.borrow().haptics.strong_click();
                let ui = state.borrow().ui();
                let st = ui.global::<SignTxState>();
                st.set_saved_filename("Not yet saved".into());
                st.set_save_error(e.to_string().into());
                st.set_screen(TxScreenState::SignedFile);
            }
            Ok(())
        }
    }
}

fn display_current_signed_qr(state: StoredValue<AppState>) -> Result<()> {
    let (frame, idx, total) = {
        let mut s = state.borrow_mut();
        let bytes = s
            .signed_tx_bytes
            .as_deref()
            .ok_or_else(|| anyhow!("No signed transaction available"))?;
        let mut stream = UrFrameStream::new(UR_TYPE_SIGNED_TX, bytes, SIGNED_QR_FRAGMENT_BYTES);
        let first = stream
            .next_frame(bytes)
            .ok_or_else(|| anyhow!("Failed to encode signed transaction QR"))?;
        s.signed_tx_ur_stream = Some(stream);
        first
    };

    let qr = render_qr_image(frame.as_bytes())
        .ok_or_else(|| anyhow!("Failed to render signed transaction QR"))?;

    let ui = state.borrow().ui();
    let st = ui.global::<SignTxState>();
    st.set_signed_qr_image(qr);
    st.set_qr_frame_index(idx as i32);
    st.set_qr_frame_total(total as i32);
    st.set_qr_paused(false);
    st.set_save_error("".into());
    st.set_screen(TxScreenState::SignedQr);
    Ok(())
}

fn advance_signed_qr(state: StoredValue<AppState>) {
    let (ui, frame, idx, total) = {
        let mut s = state.borrow_mut();
        let AppState {
            signed_tx_bytes,
            signed_tx_ur_stream,
            ..
        } = &mut *s;
        let (Some(bytes), Some(stream)) = (
            signed_tx_bytes.as_deref(),
            signed_tx_ur_stream.as_mut(),
        ) else {
            return;
        };
        if !stream.is_multipart() {
            return;
        }
        let Some((frame, idx, total)) = stream.next_frame(bytes) else {
            return;
        };
        (s.ui(), frame, idx, total)
    };
    if let Some(qr) = render_qr_image(frame.as_bytes()) {
        let st = ui.global::<SignTxState>();
        st.set_signed_qr_image(qr);
        st.set_qr_frame_index(idx as i32);
        st.set_qr_frame_total(total as i32);
    }
}

fn save_current_signed_tx(state: StoredValue<AppState>) -> Result<()> {
    let (ui, saved_path) = {
        let s = state.borrow();
        let bytes = s
            .signed_tx_bytes
            .as_deref()
            .ok_or_else(|| anyhow!("No signed transaction available"))?;
        let out_name = safe_signed_output_name(s.signed_tx_source_name.as_deref(), ".dcrtx");
        let saved = write_exchange_file(&s.fs, &out_name, s.signed_tx_location, bytes)?;
        (s.ui(), saved)
    };
    let st = ui.global::<SignTxState>();
    st.set_saved_filename(saved_path.into());
    st.set_save_error("".into());
    st.set_screen(TxScreenState::SignedFile);
    Ok(())
}

pub fn show_error(state: StoredValue<AppState>, msg: &str) {
    state.borrow().haptics.strong_click();
    let ui = state.borrow().ui();
    let st = ui.global::<SignTxState>();
    st.set_error_message(msg.into());
    st.set_screen(TxScreenState::Error);
}

pub fn show_scan_error(state: StoredValue<AppState>, msg: &str) {
    let ui = state.borrow().ui();
    ui.global::<SignTxState>().set_error_return_to_picker(false);
    navigate_to_sign_tx(state);
    show_error(state, msg);
}

fn navigate_to_sign_tx(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    if ui.global::<RouteState>().get_active() != RouteOption::SignTx {
        ui.global::<Navigate>().invoke_sign_tx(Default::default());
    }
}
