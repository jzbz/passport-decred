// SPDX-License-Identifier: ISC

//! Shared Decred Passport Prime air-gap protocol, key derivation helpers,
//! Decred message signing/verification, OP_RETURN parsing, and companion
//! balance sanitization.
//!
//! Wire compatibility is pinned against `dcr-koban` (`crates/koban-hw/src/passport.rs`)
//! and `dcr-rs` `0.7.0` (`airgap::FORMAT_VERSION == 3`).

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use dcr_rs::airgap::{decode_sign_request, ReviewSummary, SignRequest, FORMAT_VERSION};
use dcr_rs::blake256::sum256;
use dcr_rs::hd::{ExtPrivKey, ExtPubKey, BRANCH_EXTERNAL, BRANCH_INTERNAL, HARDENED};
use dcr_rs::{Address, Network};
use hmac::{Hmac, KeyInit, Mac};
use minicbor::{Decode, Encode};
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{All, Message as SecpMessage, PublicKey, Secp256k1};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Permanent 16-byte KeyOS `app-id` (`"Decred Passport\0"`).
///
/// KeyOS `os/security::GetAppSeed` computes:
///   `app_seed = HMAC-SHA256(key = APP_ID_BYTES, msg = passport_master_entropy)`
/// Never rotate this constant after users hold funds.
pub const APP_ID_BYTES: [u8; 16] = *b"Decred Passport\0";

/// Hex spelling of [`APP_ID_BYTES`] matching `app-config.toml`.
pub const APP_ID_HEX: &str = "0x4465637265642050617373706f727400";

/// Blockchain Commons UR types spoken between Passport Prime and Decred Koban.
pub const UR_TYPE_ACCOUNT: &str = "dcr-account";
pub const UR_TYPE_SIGN_REQUEST: &str = "dcr-sign-request";
pub const UR_TYPE_SIGNED_TX: &str = "dcr-signed-tx";
pub const UR_TYPE_SIGN_MESSAGE: &str = "dcr-sign-message";
pub const UR_TYPE_SIGNATURE: &str = "dcr-signature";
pub const UR_TYPE_BALANCE: &str = "dcr-balance";

/// Version of the account-export and message-signing envelopes.
pub const ACCOUNT_FORMAT_VERSION: u8 = 1;
pub const MESSAGE_FORMAT_VERSION: u8 = 1;

/// Device-side hard caps before decoding untrusted removable media or QR bytes.
pub const MAX_DCRTX_BYTES: usize = 256 * 1024;
pub const MAX_DCRMSG_BYTES: usize = 8 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 4096;
pub const MAX_BALANCE_BYTES: usize = 2048;
/// Maximum canonical Decred `OP_RETURN` data payload length (`dcrd` `MaxDataCarrierSize`).
pub const MAX_OP_RETURN_BYTES: usize = 256;
/// Device-side caps bounding Slint UI widget allocation and signing CPU on ARMv7.
pub const MAX_DEVICE_INPUTS: usize = 64;
pub const MAX_DEVICE_OUTPUTS: usize = 64;

/// Standard Decred signed-message header (`dcrd` / `dcrwallet` / `dcr-purse`).
const DECRED_MSG_MAGIC: &[u8] = b"Decred Signed Message:\n";

/// Supported Decred networks on Passport Prime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WalletNetwork {
    #[default]
    Mainnet,
    Testnet3,
}

impl WalletNetwork {
    pub const fn as_dcr_network(self) -> Network {
        match self {
            Self::Mainnet => Network::Mainnet,
            Self::Testnet3 => Network::Testnet,
        }
    }

    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet3 => "testnet3",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Mainnet => "Mainnet",
            Self::Testnet3 => "Testnet3",
        }
    }

    pub const fn coin_type(self) -> u32 {
        match self {
            Self::Mainnet => 42,
            Self::Testnet3 => 1,
        }
    }

    pub const fn is_testnet(self) -> bool {
        matches!(self, Self::Testnet3)
    }

    pub fn parse_wire(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" => Some(Self::Mainnet),
            "testnet3" | "testnet" => Some(Self::Testnet3),
            _ => None,
        }
    }

    pub fn account_path_string(self, account: u32) -> String {
        format!("m/44'/{}'/{account}'", self.coin_type())
    }

    pub fn address_path_string(self, account: u32, branch: u32, index: u32) -> String {
        format!("m/44'/{}'/{account}'/{branch}/{index}", self.coin_type())
    }
}

/// Exact replica of KeyOS `os/security::GetAppSeed` derivation.
///
/// KeyOS computes `HMAC-SHA256(key = app_id_bytes, msg = master_seed_entropy)`
/// where `master_seed_entropy` is the 16-byte (12-word) or 32-byte (24-word)
/// raw BIP-39 entropy stored in the Passport Prime secure element.
///
/// Decred Koban implements this exact formula in its "Recover from Passport
/// Prime Master Seed" flow so users can always recover funds from their
/// Passport backup alone.
pub fn derive_app_seed_from_master_entropy(master_entropy: &[u8]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&APP_ID_BYTES)
        .expect("16-byte APP_ID_BYTES is always a valid HMAC key");
    mac.update(master_entropy);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Derive a Decred BIP-32 master private key from the 32-byte KeyOS `AppSeed`
/// treated as 256-bit BIP-39 entropy with an optional BIP-39 passphrase.
pub fn master_key_from_app_seed(
    app_seed: &[u8; 32],
    passphrase: &str,
    network: WalletNetwork,
) -> Result<ExtPrivKey, dcr_rs::Error> {
    ExtPrivKey::from_entropy(app_seed, passphrase, network.as_dcr_network())
}

/// Format a 4-byte account fingerprint as 8 lowercase hex characters.
pub fn format_fingerprint(fp: [u8; 4]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", fp[0], fp[1], fp[2], fp[3])
}

/// Parse an 8-character ASCII hex fingerprint back to 4 bytes.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 4]> {
    let trimmed = s.trim();
    if trimmed.len() != 8 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Account pairing export (Airlock JSON `.dcracct` + QR `UR:DCR-ACCOUNT/...`)
// ---------------------------------------------------------------------------

/// One exported account entry inside a `.dcracct` JSON file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountExportItem {
    pub index: u32,
    pub name: String,
    pub path: String,
    pub xpub: String,
    pub fingerprint: String,
}

/// JSON file format written to Airlock/SD (`passport-decred-<net>.dcracct`)
/// and imported by Decred Koban.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountExportPackage {
    pub format: String,
    pub version: u8,
    pub device: String,
    pub app_id: String,
    pub network: String,
    pub passphrase_active: bool,
    pub accounts: Vec<AccountExportItem>,
}

impl AccountExportPackage {
    pub const FORMAT_TAG: &'static str = "dcr-passport-account";

    pub fn new(
        network: WalletNetwork,
        passphrase_active: bool,
        accounts: Vec<AccountExportItem>,
    ) -> Self {
        Self {
            format: Self::FORMAT_TAG.to_string(),
            version: ACCOUNT_FORMAT_VERSION,
            device: "Passport Prime".to_string(),
            app_id: APP_ID_HEX.to_string(),
            network: network.wire_name().to_string(),
            passphrase_active,
            accounts,
        }
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Compact CBOR v1 payload wrapped in `UR:DCR-ACCOUNT/...` for QR pairing.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct AccountQrPayload {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub network: String,
    #[n(2)]
    pub account: u32,
    #[n(3)]
    pub name: String,
    #[n(4)]
    pub xpub: String,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub fingerprint: [u8; 4],
    #[n(6)]
    pub passphrase_active: bool,
    #[n(7)]
    pub device: String,
}

impl AccountQrPayload {
    pub fn from_xpub(
        network: WalletNetwork,
        account: u32,
        name: &str,
        xpub: &ExtPubKey,
        passphrase_active: bool,
    ) -> Self {
        Self {
            version: ACCOUNT_FORMAT_VERSION,
            network: network.wire_name().to_string(),
            account,
            name: sanitize_text(name, 32),
            xpub: xpub.to_base58(),
            fingerprint: xpub.fingerprint(),
            passphrase_active,
            device: "Passport Prime".to_string(),
        }
    }

    pub fn encode_cbor(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        minicbor::encode(self, &mut buf).map_err(|e| format!("encode account CBOR: {e}"))?;
        Ok(buf)
    }

    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 2048 {
            return Err("account payload too large".to_string());
        }
        let mut d = minicbor::Decoder::new(bytes);
        let payload: Self = d.decode().map_err(|e| format!("bad account CBOR: {e}"))?;
        if d.position() != bytes.len() {
            return Err("trailing bytes after account payload".to_string());
        }
        if payload.version != ACCOUNT_FORMAT_VERSION {
            return Err(format!("unsupported account payload version {}", payload.version));
        }
        Ok(payload)
    }

    pub fn to_ur_string(&self) -> Result<String, String> {
        let cbor = self.encode_cbor()?;
        Ok(encode_single_ur(UR_TYPE_ACCOUNT, &cbor))
    }
}

// ---------------------------------------------------------------------------
// Transaction signing helpers (dcr-rs 0.7.0 airgap v3 + OP_RETURN + warnings)
// ---------------------------------------------------------------------------

/// Decoded `OP_RETURN` or non-standard script output for on-device confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpReturnView {
    /// Card header caption (includes script class, encoding, size, and amount).
    pub header: String,
    /// Human-readable printable ASCII text if safe, otherwise lowercase hex.
    pub display: String,
    /// True when `display` is printable ASCII text; false when shown as hex.
    pub is_utf8: bool,
    /// True when this output is a non-standard script (not a canonical `OP_RETURN`).
    pub is_non_standard: bool,
    /// Raw payload or script length in bytes.
    pub byte_len: usize,
}

/// Complete, exhaustive classification of every non-change output in a
/// validated [`SignRequest`] so no output can ever be silently dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedTxOutputs {
    /// Standard version-0 Decred address outputs `(address, atoms)`.
    pub recipients: Vec<(String, i64)>,
    /// Canonical `OP_RETURN` data outputs and explicit non-standard script warnings.
    pub data_and_script_outputs: Vec<OpReturnView>,
    /// Total non-change atoms across ALL outputs (standard + non-standard).
    pub send_total: i64,
}

/// Decoded airgap v3 `SignRequest` along with its optional additive CBOR slot 8
/// wire network identifier (`0` = Mainnet, `1` = Testnet3, `2` = Simnet, `3` = Regnet).
#[derive(Clone, Debug)]
pub struct DecodedTxRequest {
    pub req: SignRequest,
    pub wire_network: Option<u8>,
}

/// Extract the data payload of a standard Decred version-0 `OP_RETURN` script:
/// `0x6a` (`OP_RETURN`) followed by a single canonical data push (`<= 256 B`).
pub fn parse_op_return_script(version: u16, script: &[u8]) -> Option<Vec<u8>> {
    if version != 0 || script.first().copied() != Some(0x6a) {
        return None;
    }
    let rest = &script[1..];
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let op = rest[0];
    let payload = if op == 0x00 {
        if rest.len() != 1 {
            return None;
        }
        &[][..]
    } else if (1..=0x4b).contains(&op) {
        let n = usize::from(op);
        if rest.len() != 1 + n {
            return None;
        }
        &rest[1..]
    } else if op == 0x4c {
        if rest.len() < 2 {
            return None;
        }
        let n = usize::from(rest[1]);
        // Canonical push rule: OP_PUSHDATA1 is only valid for 76..=255 bytes.
        if n < 0x4c || rest.len() != 2 + n {
            return None;
        }
        &rest[2..]
    } else if op == 0x4d {
        if rest.len() < 3 {
            return None;
        }
        let n = usize::from(u16::from_le_bytes([rest[1], rest[2]]));
        // Canonical push rule + Decred 256-byte standard OP_RETURN cap.
        if n <= 0xff || n > MAX_OP_RETURN_BYTES || rest.len() != 3 + n {
            return None;
        }
        &rest[3..]
    } else {
        return None;
    };
    if payload.len() > MAX_OP_RETURN_BYTES {
        return None;
    }
    Some(payload.to_vec())
}

/// Classify EVERY non-change output directly from `req.outputs`.
///
/// Security invariants:
/// - Enforces device-side input/output count caps (`MAX_DEVICE_INPUTS` / `MAX_DEVICE_OUTPUTS`).
/// - Refuses any `OP_RETURN` output (`version == 0`, starts with `0x6a`) carrying `value > 0`
///   to prevent permanent coin burns masquerading as `0 DCR` memos.
/// - Never silently drops 0-DCR non-standard scripts or multi-push `OP_RETURN` scripts:
///   every non-standard output is rendered as an explicit warning card with exact value,
///   script version, length, and hex.
pub fn classify_tx_outputs(
    req: &SignRequest,
    network: WalletNetwork,
) -> Result<ClassifiedTxOutputs, String> {
    if req.inputs.len() > MAX_DEVICE_INPUTS {
        return Err(format!(
            "Transaction has {} inputs (device limit is {MAX_DEVICE_INPUTS})",
            req.inputs.len()
        ));
    }
    if req.outputs.len() > MAX_DEVICE_OUTPUTS {
        return Err(format!(
            "Transaction has {} outputs (device limit is {MAX_DEVICE_OUTPUTS})",
            req.outputs.len()
        ));
    }
    if req.outputs.first().is_some_and(|o| {
        o.version == 0 && o.pk_script.first().copied() == Some(dcr_rs::address::OP_SSTX)
    }) {
        return Err(
            "Ticket purchase (SStx) signing is not supported on Passport Prime yet".to_string(),
        );
    }

    let mut recipients = Vec::new();
    let mut data_and_script_outputs = Vec::new();
    let mut send_total: i64 = 0;

    for o in &req.outputs {
        if o.is_change {
            continue;
        }
        send_total = send_total
            .checked_add(o.value)
            .ok_or_else(|| "Transaction output total overflow".to_string())?;

        // Any version-0 script starting with OP_RETURN (0x6a) is provably unspendable.
        if o.version == 0 && o.pk_script.first().copied() == Some(0x6a) {
            if o.value > 0 {
                return Err(format!(
                    "OP_RETURN output permanently burns {} — refusing to sign",
                    format_dcr_atoms(o.value)
                ));
            }
            if let Some(payload) = parse_op_return_script(o.version, &o.pk_script) {
                let is_safe_ascii = !payload.is_empty()
                    && payload.iter().all(|&b| (0x20..=0x7e).contains(&b));
                let (kind_label, display) = if payload.is_empty() {
                    ("EMPTY", "(empty)".to_string())
                } else if is_safe_ascii {
                    (
                        "ASCII",
                        String::from_utf8(payload.clone()).unwrap_or_default(),
                    )
                } else {
                    ("HEX", encode_hex_lower(&payload))
                };
                data_and_script_outputs.push(OpReturnView {
                    header: format!(
                        "OP_RETURN DATA ({kind_label} · {} B · 0.0000 DCR)",
                        payload.len()
                    ),
                    display,
                    is_utf8: is_safe_ascii,
                    is_non_standard: false,
                    byte_len: payload.len(),
                });
                continue;
            }
        }

        // Standard version-0 Decred address (P2PKH / P2SH / etc.).
        if o.version == 0 {
            if let Some(addr) = Address::from_script(&o.pk_script, network.as_dcr_network()) {
                recipients.push((addr.encode(), o.value));
                continue;
            }
        }

        // Any remaining non-standard output (including multi-push/oversized OP_RETURN
        // or non-zero script version) MUST be shown explicitly, never dropped or chunked.
        let shown = o.pk_script.len().min(MAX_OP_RETURN_BYTES);
        let mut hex_str = encode_hex_lower(&o.pk_script[..shown]);
        if o.pk_script.len() > shown {
            hex_str.push('…');
        }
        data_and_script_outputs.push(OpReturnView {
            header: format!(
                "NON-STANDARD SCRIPT (v{} · {} B · {})",
                o.version,
                o.pk_script.len(),
                format_dcr_atoms(o.value)
            ),
            display: hex_str,
            is_utf8: false,
            is_non_standard: true,
            byte_len: o.pk_script.len(),
        });
    }

    Ok(ClassifiedTxOutputs {
        recipients,
        data_and_script_outputs,
        send_total,
    })
}

/// Collect displayable canonical `OP_RETURN` outputs from a validated [`SignRequest`].
pub fn extract_op_returns(req: &SignRequest) -> Vec<OpReturnView> {
    let mut out = Vec::new();
    for o in &req.outputs {
        if o.is_change || o.value != 0 {
            continue;
        }
        if let Some(payload) = parse_op_return_script(o.version, &o.pk_script) {
            let is_safe_ascii =
                !payload.is_empty() && payload.iter().all(|&b| (0x20..=0x7e).contains(&b));
            let (kind_label, display) = if payload.is_empty() {
                ("EMPTY", "(empty)".to_string())
            } else if is_safe_ascii {
                (
                    "ASCII",
                    String::from_utf8(payload.clone()).unwrap_or_default(),
                )
            } else {
                ("HEX", encode_hex_lower(&payload))
            };
            out.push(OpReturnView {
                header: format!(
                    "OP_RETURN DATA ({kind_label} · {} B · 0.0000 DCR)",
                    payload.len()
                ),
                display,
                is_utf8: is_safe_ascii,
                is_non_standard: false,
                byte_len: payload.len(),
            });
        }
    }
    out
}

/// Verify optional wire network ID from CBOR slot 8 against the active device network.
pub fn verify_wire_network(wire_network: Option<u8>, active: WalletNetwork) -> Result<(), String> {
    match wire_network {
        None => Ok(()),
        Some(0) if active == WalletNetwork::Mainnet => Ok(()),
        Some(1) if active == WalletNetwork::Testnet3 => Ok(()),
        Some(0) => Err(
            "Transaction is for Mainnet, but device is set to Testnet3. Switch network and try again."
                .to_string(),
        ),
        Some(1) => Err(
            "Transaction is for Testnet3, but device is set to Mainnet. Switch network and try again."
                .to_string(),
        ),
        Some(2) => Err("Simnet transactions are not supported on Passport Prime.".to_string()),
        Some(3) => Err("Regnet transactions are not supported on Passport Prime.".to_string()),
        Some(other) => Err(format!("Unsupported Decred wire network ID ({other}).")),
    }
}

/// Decode a `dcr-rs` airgap v3 `SignRequest` with device-side size capping,
/// input/output count bounds, CBOR slot 8 network extraction, and actionable
/// version-mismatch diagnostics.
pub fn decode_tx_request_checked(bytes: &[u8]) -> Result<DecodedTxRequest, String> {
    if bytes.len() > MAX_DCRTX_BYTES {
        return Err(format!(
            "Transaction package too large ({} bytes; max {} KiB)",
            bytes.len(),
            MAX_DCRTX_BYTES / 1024
        ));
    }
    let req = decode_sign_request(bytes).map_err(|err| describe_tx_decode_failure(bytes, err))?;
    let wire_network = req.network;
    if req.inputs.len() > MAX_DEVICE_INPUTS {
        return Err(format!(
            "Transaction has {} inputs (device limit is {MAX_DEVICE_INPUTS})",
            req.inputs.len()
        ));
    }
    if req.outputs.len() > MAX_DEVICE_OUTPUTS {
        return Err(format!(
            "Transaction has {} outputs (device limit is {MAX_DEVICE_OUTPUTS})",
            req.outputs.len()
        ));
    }
    Ok(DecodedTxRequest { req, wire_network })
}

fn describe_tx_decode_failure(bytes: &[u8], err: dcr_rs::Error) -> String {
    if let (Some(&header), Some(&version)) = (bytes.first(), bytes.get(1)) {
        let is_array = header == 0x87 || header == 0x88 || header == 0x89;
        if is_array && version > 0 && version < FORMAT_VERSION {
            return format!(
                "Older airgap format v{version} is not supported (requires v{FORMAT_VERSION}). Update your companion wallet."
            );
        }
    }
    format!("Invalid transaction package: {err}")
}

/// High-fee warning threshold: > 0.1 DCR absolute, or > 5% of sent amount
/// when fee exceeds 0.01 DCR.
pub fn fee_is_worrying(fee: i64, recipients: &[(String, i64)]) -> bool {
    const ABS_THRESHOLD: i64 = 10_000_000; // 0.1 DCR
    const MIN_FOR_PCT: i64 = 1_000_000; // 0.01 DCR
    if fee > ABS_THRESHOLD {
        return true;
    }
    let sent: i128 = recipients.iter().map(|(_, a)| i128::from(*a)).sum();
    i128::from(fee) > i128::from(MIN_FOR_PCT) && sent > 0 && i128::from(fee) * 20 > sent
}

/// Summarize non-default lock-time or expiry fields for the review screen.
pub fn locktime_expiry_warning(summary: &ReviewSummary) -> Option<String> {
    let mut parts = Vec::new();
    if summary.lock_time != 0 && summary.has_nonfinal_sequence {
        let kind = if summary.lock_time < 500_000_000 {
            format!("block {}", summary.lock_time)
        } else {
            format!("timestamp {}", summary.lock_time)
        };
        parts.push(format!("Locked until {kind}"));
    }
    if summary.expiry != 0 {
        parts.push(format!("Expires at block {}", summary.expiry));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

/// Format atoms (`1e8 = 1 DCR`) as a human-readable DCR string (minimum 4dp,
/// full 8dp precision when non-zero digits appear beyond 4dp).
pub fn format_dcr_atoms(atoms: i64) -> String {
    let neg = atoms < 0;
    let abs = atoms.unsigned_abs();
    let whole = abs / 100_000_000;
    let frac = abs % 100_000_000;
    let mut s = format!("{whole}.{frac:08}");
    let dot = s.find('.').unwrap_or(s.len());
    while s.ends_with('0') && s.len() > dot + 5 {
        s.pop();
    }
    format!("{}{} DCR", if neg { "-" } else { "" }, s)
}

// ---------------------------------------------------------------------------
// Message signing protocol (`dcr-sign-message` -> `dcr-signature`, CBOR v1)
// ---------------------------------------------------------------------------

/// Air-gapped Decred message signing request (`UR:DCR-SIGN-MESSAGE/...` or `*.dcrmsg`).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SignMessageRequest {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub network: String,
    #[n(2)]
    pub account: u32,
    #[n(3)]
    pub branch: u32,
    #[n(4)]
    pub index: u32,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub account_fp: Option<[u8; 4]>,
    #[n(6)]
    pub message: String,
    #[n(7)]
    pub expected_address: Option<String>,
}

/// Air-gapped Decred signed-message response (`UR:DCR-SIGNATURE/...` or `*-signed.dcrmsg`).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SignMessageResponse {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub network: String,
    #[n(2)]
    pub address: String,
    /// 65-byte compact recoverable ECDSA signature `[27 + 4 + recid, r(32), s(32)]`.
    #[cbor(n(3), with = "minicbor::bytes")]
    pub signature: Vec<u8>,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub account_fp: [u8; 4],
}

impl SignMessageRequest {
    pub fn validate(&self) -> Result<WalletNetwork, String> {
        if self.version != MESSAGE_FORMAT_VERSION {
            return Err(format!(
                "Unsupported message-sign format v{} (expected v{MESSAGE_FORMAT_VERSION})",
                self.version
            ));
        }
        let net = WalletNetwork::parse_wire(&self.network)
            .ok_or_else(|| format!("Unsupported network \"{}\"", self.network))?;
        if self.account >= HARDENED {
            return Err("Invalid hardened account index".to_string());
        }
        if self.branch != BRANCH_EXTERNAL && self.branch != BRANCH_INTERNAL {
            return Err(format!("Unsupported derivation branch {}", self.branch));
        }
        if self.index >= HARDENED {
            return Err("Invalid hardened address index".to_string());
        }
        if self.message.is_empty() {
            return Err("Message cannot be empty".to_string());
        }
        if self.message.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "Message too large ({} bytes; max {MAX_MESSAGE_BYTES})",
                self.message.len()
            ));
        }
        Ok(net)
    }

    pub fn encode_cbor(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        minicbor::encode(self, &mut buf).map_err(|e| format!("encode message request: {e}"))?;
        Ok(buf)
    }

    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_DCRMSG_BYTES {
            return Err(format!(
                "Message request too large ({} bytes; max {MAX_DCRMSG_BYTES})",
                bytes.len()
            ));
        }
        let mut d = minicbor::Decoder::new(bytes);
        let req: Self = d.decode().map_err(|e| format!("bad message request CBOR: {e}"))?;
        if d.position() != bytes.len() {
            return Err("trailing bytes after message request".to_string());
        }
        req.validate()?;
        Ok(req)
    }
}

impl SignMessageResponse {
    pub fn signature_base64(&self) -> String {
        BASE64_STD.encode(&self.signature)
    }

    pub fn encode_cbor(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        minicbor::encode(self, &mut buf).map_err(|e| format!("encode message response: {e}"))?;
        Ok(buf)
    }

    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_DCRMSG_BYTES {
            return Err("Message response too large".to_string());
        }
        let mut d = minicbor::Decoder::new(bytes);
        let resp: Self = d.decode().map_err(|e| format!("bad message response CBOR: {e}"))?;
        if d.position() != bytes.len() {
            return Err("trailing bytes after message response".to_string());
        }
        if resp.version != MESSAGE_FORMAT_VERSION {
            return Err(format!("unsupported message response version {}", resp.version));
        }
        if resp.signature.len() != 65 {
            return Err(format!(
                "invalid compact signature length {} (expected 65)",
                resp.signature.len()
            ));
        }
        Ok(resp)
    }
}

/// Verified on-device review details for a [`SignMessageRequest`] (computed from
/// the neutered account `ExtPubKey` — touches no private key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageReview {
    pub network: WalletNetwork,
    pub account: u32,
    pub path: String,
    pub address: String,
    /// Display-safe message text (control, bare CR, BiDi, and invisible codepoints
    /// are escaped as visible `\u{...}` / `\r` sequences so spoofing is impossible).
    pub message: String,
    /// Lowercase hex of the signed UTF-8 message bytes when control/BiDi/non-ASCII
    /// characters are present (capped for UI display, empty for plain ASCII).
    pub message_hex: String,
    /// Exact UTF-8 byte length signed over the wire.
    pub byte_len: usize,
    pub has_non_ascii: bool,
    pub has_control_chars: bool,
    pub has_bidi_or_invisible: bool,
}

/// Independently verify ownership and compute the on-screen message review from
/// the device's neutered account key. Refuses wrong network, wrong wallet
/// fingerprint, or mismatched `expected_address`.
pub fn review_sign_message(
    secp: &Secp256k1<All>,
    active_network: WalletNetwork,
    account_xpub: &ExtPubKey,
    req: &SignMessageRequest,
) -> Result<MessageReview, String> {
    let req_net = req.validate()?;
    if req_net != active_network {
        return Err(format!(
            "Request is for {}, but device is set to {}. Switch network and try again.",
            req_net.display_name(),
            active_network.display_name()
        ));
    }
    if let Some(fp) = req.account_fp {
        if account_xpub.fingerprint() != fp {
            return Err(
                "This message request was built for a different wallet or passphrase.".to_string(),
            );
        }
    }
    let derived_pub = account_xpub
        .derive_path(secp, &[req.branch, req.index])
        .map_err(|e| format!("key derivation failed: {e}"))?;
    let derived_addr = derived_pub.p2pkh_address();
    if let Some(expected) = req.expected_address.as_deref() {
        if expected.trim() != derived_addr {
            return Err(format!(
                "Address mismatch: companion claimed {expected}, but {} derives to {derived_addr}",
                req_net.address_path_string(req.account, req.branch, req.index)
            ));
        }
    }
    let has_non_ascii = !req.message.is_ascii();
    let has_bidi_or_invisible = req.message.chars().any(is_bidi_or_invisible_char);
    let mut has_control_chars = false;
    let mut display_message = String::with_capacity(req.message.len());
    let mut chars = req.message.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                // Standard CRLF newline: render as newline without spoofing.
                continue;
            }
            has_control_chars = true;
            display_message.push_str("\\r");
        } else if is_bidi_or_invisible_char(c) {
            display_message.push_str(&format!("\\u{{{:04X}}}", c as u32));
        } else if c.is_control() && c != '\n' && c != '\t' {
            has_control_chars = true;
            display_message.push_str(&format!("\\x{:02X}", c as u32));
        } else {
            display_message.push(c);
        }
    }
    let message_hex = if has_control_chars || has_bidi_or_invisible || has_non_ascii {
        let raw = req.message.as_bytes();
        let shown = raw.len().min(256);
        let mut h = encode_hex_lower(&raw[..shown]);
        if raw.len() > shown {
            h.push('…');
        }
        h
    } else {
        String::new()
    };
    Ok(MessageReview {
        network: req_net,
        account: req.account,
        path: req_net.address_path_string(req.account, req.branch, req.index),
        address: derived_addr,
        message: display_message,
        message_hex,
        byte_len: req.message.len(),
        has_non_ascii,
        has_control_chars,
        has_bidi_or_invisible,
    })
}

/// Compute the consensus Decred signed-message BLAKE-256 digest:
/// `BLAKE-256(varint(len(MAGIC)) || MAGIC || varint(len(msg)) || msg)`.
pub fn decred_message_digest(message: &str) -> [u8; 32] {
    let msg_bytes = message.as_bytes();
    let mut buf = Vec::with_capacity(DECRED_MSG_MAGIC.len() + msg_bytes.len() + 10);
    write_compact_size(&mut buf, DECRED_MSG_MAGIC.len());
    buf.extend_from_slice(DECRED_MSG_MAGIC);
    write_compact_size(&mut buf, msg_bytes.len());
    buf.extend_from_slice(msg_bytes);
    sum256(&buf)
}

fn write_compact_size(buf: &mut Vec<u8>, len: usize) {
    if len < 0xfd {
        buf.push(len as u8);
    } else if let Ok(v) = u16::try_from(len) {
        buf.push(0xfd);
        buf.extend_from_slice(&v.to_le_bytes());
    } else if let Ok(v) = u32::try_from(len) {
        buf.push(0xfe);
        buf.extend_from_slice(&v.to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&(len as u64).to_le_bytes());
    }
}

/// Sign a validated [`SignMessageRequest`] using the derived Decred key at
/// `m/44'/coin'/account'/branch/index`, returning a 65-byte compact recoverable
/// ECDSA signature compatible with `dcrd`, `dcrwallet`, `dcr-purse`, and
/// `dcr-koban`.
pub fn sign_decred_message(
    secp: &Secp256k1<All>,
    master: &ExtPrivKey,
    req: &SignMessageRequest,
) -> Result<SignMessageResponse, String> {
    let req_net = req.validate()?;
    if master.network != req_net.as_dcr_network() {
        return Err("Master key network does not match message request".to_string());
    }
    let account_priv = master
        .account_key(secp, req.account)
        .map_err(|e| format!("account derivation failed: {e}"))?;
    let account_pub = account_priv.neuter(secp);
    let account_fp = account_pub.fingerprint();
    if let Some(expected_fp) = req.account_fp {
        if account_fp != expected_fp {
            return Err("Account fingerprint mismatch — refusing to sign".to_string());
        }
    }
    let addr_priv = account_priv
        .address_key(secp, req.branch, req.index)
        .map_err(|e| format!("address derivation failed: {e}"))?;
    let address = addr_priv.p2pkh_address(secp);
    if let Some(expected) = req.expected_address.as_deref() {
        if expected.trim() != address {
            return Err("Address mismatch — refusing to sign".to_string());
        }
    }

    let digest = decred_message_digest(&req.message);
    let msg = SecpMessage::from_digest(digest);
    let rec_sig: RecoverableSignature = secp.sign_ecdsa_recoverable(&msg, &addr_priv.secret);
    let (rec_id, compact_64) = rec_sig.serialize_compact();

    // Standard compact recoverable header: 27 + 4 (compressed pubkey) + rec_id (0..=3).
    let header = 27u8 + 4u8 + u8::try_from(rec_id.to_i32()).map_err(|_| "bad recovery id")?;
    let mut sig65 = Vec::with_capacity(65);
    sig65.push(header);
    sig65.extend_from_slice(&compact_64);

    // Self-verify before returning so a corrupted signature never leaves the device.
    verify_decred_message_signature(secp, &address, &req.message, &sig65)?;

    Ok(SignMessageResponse {
        version: MESSAGE_FORMAT_VERSION,
        network: req_net.wire_name().to_string(),
        address,
        signature: sig65,
        account_fp,
    })
}

/// Verify a 65-byte compact recoverable Decred message signature against a P2PKH address.
pub fn verify_decred_message_signature(
    secp: &Secp256k1<All>,
    address: &str,
    message: &str,
    sig65: &[u8],
) -> Result<(), String> {
    if sig65.len() != 65 {
        return Err("Signature must be 65 bytes".to_string());
    }
    let header = sig65[0];
    if !(27..=34).contains(&header) {
        return Err("Invalid compact signature header byte".to_string());
    }
    let compressed = header >= 31;
    if !compressed {
        return Err("Expected compressed-key compact signature".to_string());
    }
    let rec_id = RecoveryId::from_i32(i32::from(header - 31))
        .map_err(|_| "Invalid signature recovery ID".to_string())?;
    let rec_sig = RecoverableSignature::from_compact(&sig65[1..], rec_id)
        .map_err(|_| "Malformed compact signature".to_string())?;
    let digest = decred_message_digest(message);
    let msg = SecpMessage::from_digest(digest);
    let recovered: PublicKey = secp
        .recover_ecdsa(&msg, &rec_sig)
        .map_err(|_| "Signature public-key recovery failed".to_string())?;
    let parsed_addr = Address::decode(address).map_err(|_| "Invalid Decred address".to_string())?;
    let derived_addr = Address::from_pubkey(&recovered.serialize(), parsed_addr.network);
    if derived_addr.encode() != address {
        return Err("Recovered public key does not match address".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Companion balance display (`balance.dcr` / `UR:DCR-BALANCE/...`)
// ---------------------------------------------------------------------------

/// Sanitized companion-reported balance (passive display only — never trusted
/// for signing decisions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalancePayload {
    pub network: Option<WalletNetwork>,
    pub account_fp: Option<String>,
    pub dcr_display: String,
    pub fiat_display: String,
    pub source_note: String,
    /// Index of the next receive address the companion will hand out for the
    /// account, when it says so. Applied to the account's receive screen on
    /// import and never persisted with the balance snapshot.
    #[serde(skip)]
    pub next_index: Option<u32>,
}

/// Parse and strictly sanitize a companion balance `key=value` payload.
///
/// Accepts both v1 Koban fields (`version`, `network`, `account_fp`, `dcr`,
/// `fiat`, `currency`, `via`, `asof`) and legacy `KeyOS-old` fields (`dcr`,
/// `usd`, `via`, `asof`), plus the optional `next_index` (non-hardened index
/// of the next receive address the companion will hand out).
pub fn parse_balance_text(text: &str, default_via: &str) -> Result<BalancePayload, String> {
    if text.len() > MAX_BALANCE_BYTES {
        return Err("Balance payload too large".to_string());
    }
    let mut dcr = String::new();
    let mut fiat = String::new();
    let mut currency = "USD".to_string();
    let mut via = String::new();
    let mut asof = String::new();
    let mut network = None;
    let mut account_fp = None;
    let mut next_index = None;

    for line in text.lines().take(24) {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "dcr" => dcr = v.trim().to_string(),
                "fiat" | "usd" => fiat = v.trim().to_string(),
                "currency" => {
                    let c = sanitize_text(v, 8).to_ascii_uppercase();
                    if !c.is_empty() && c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                        currency = c;
                    }
                }
                "via" => via = sanitize_text(v, 20),
                "asof" => asof = sanitize_text(v, 28),
                "network" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        let parsed_net = WalletNetwork::parse_wire(v_trimmed).ok_or_else(|| {
                            format!("Unsupported balance network \"{v_trimmed}\"")
                        })?;
                        network = Some(parsed_net);
                    }
                }
                "account_fp" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        let fp = parse_fingerprint(v_trimmed)
                            .ok_or_else(|| "Invalid balance account fingerprint".to_string())?;
                        account_fp = Some(format_fingerprint(fp));
                    }
                }
                "next_index" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        if !v_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                            return Err("Invalid balance next_index".to_string());
                        }
                        let idx = v_trimmed
                            .parse::<u32>()
                            .ok()
                            .filter(|i| *i < HARDENED)
                            .ok_or_else(|| "Invalid balance next_index".to_string())?;
                        next_index = Some(idx);
                    }
                }
                _ => {}
            }
        }
    }

    let dcr_val: f64 = dcr
        .parse()
        .map_err(|_| "Balance payload missing valid dcr amount".to_string())?;
    if !dcr_val.is_finite() || !(0.0..=21_000_000.0).contains(&dcr_val) {
        return Err("Balance dcr amount out of supply range".to_string());
    }
    let dcr_val = if dcr_val == 0.0 { 0.0 } else { dcr_val };
    let dcr_display = format_dcr_float(dcr_val);

    let fiat_display = fiat
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && (0.0..1e12).contains(n))
        .map(|n| format_fiat_amount(if n == 0.0 { 0.0 } else { n }, &currency))
        .unwrap_or_default();

    let transport = if via.is_empty() {
        sanitize_text(default_via, 20)
    } else {
        via
    };
    let source_note = if asof.is_empty() {
        format!("Updated via {transport}")
    } else {
        format!("Updated via {transport} · {asof}")
    };

    Ok(BalancePayload {
        network,
        account_fp,
        dcr_display,
        fiat_display,
        source_note,
        next_index,
    })
}

fn format_dcr_float(val: f64) -> String {
    let mut s = format!("{val:.4}");
    if val >= 1000.0 {
        if let Some((int_part, frac)) = s.split_once('.') {
            s = format!("{}.{frac}", insert_thousands(int_part));
        }
    }
    format!("{s} DCR")
}

fn format_fiat_amount(val: f64, currency: &str) -> String {
    let s = format!("{val:.2}");
    let (int_part, frac) = s.split_once('.').unwrap_or((&s, "00"));
    let grouped = insert_thousands(int_part);
    match currency {
        "USD" => format!("${grouped}.{frac} USD"),
        "EUR" => format!("€{grouped}.{frac}"),
        "GBP" => format!("£{grouped}.{frac}"),
        other => format!("{grouped}.{frac} {other}"),
    }
}

fn insert_thousands(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// True for Unicode BiDi override/isolate controls, zero-width/invisible format
/// characters, and Unicode line/paragraph separators that can spoof display text.
pub fn is_bidi_or_invisible_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' // SOFT HYPHEN
            | '\u{061C}' // ARABIC LETTER MARK
            | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | '\u{2028}'..='\u{202E}' // LINE/PARA SEP, LRE, RLE, PDF, LRO, RLO
            | '\u{2060}'..='\u{2069}' // WORD JOINER, invisible math ops, LRI, RLI, FSI, PDI
            | '\u{FEFF}' // BOM / ZWNBSP
    )
}

/// Strip control, BiDi, zero-width, and invisible characters and cap length on
/// untrusted display strings.
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

// ---------------------------------------------------------------------------
// UR encoding / decoding helpers
// ---------------------------------------------------------------------------

/// Encode raw payload bytes as an uppercase single-part UR string (`UR:<TYPE>/<BYTEWORDS>`).
pub fn encode_single_ur(ur_type: &str, payload: &[u8]) -> String {
    let bw = foundation_ur::bytewords::encode(payload, foundation_ur::bytewords::Style::Minimal);
    let mut out = String::with_capacity(4 + ur_type.len() + bw.len());
    out.push_str("UR:");
    out.push_str(ur_type);
    out.push('/');
    out.push_str(&bw);
    out.make_ascii_uppercase();
    out
}

/// Decode a single-part UR string and verify its `ur_type`.
pub fn decode_single_ur(ur_string: &str, expected_type: &str) -> Result<Vec<u8>, String> {
    let lower = ur_string.trim().to_ascii_lowercase();
    let ur = foundation_ur::UR::parse(&lower).map_err(|e| format!("Invalid UR: {e:?}"))?;
    if ur.as_type() != expected_type {
        return Err(format!(
            "Expected UR type {expected_type}, got {}",
            ur.as_type()
        ));
    }
    match ur {
        foundation_ur::UR::SinglePart { message, .. } => {
            foundation_ur::bytewords::decode(message, foundation_ur::bytewords::Style::Minimal)
                .map_err(|e| format!("Invalid UR bytewords: {e:?}"))
        }
        foundation_ur::UR::SinglePartDeserialized { message, .. } => Ok(message.to_vec()),
        foundation_ur::UR::MultiPart { .. }
        | foundation_ur::UR::MultiPartDeserialized { .. } => {
            Err("Expected single-part UR, received multi-part frame".to_string())
        }
    }
}

/// Encode raw payload bytes into a finite list of uppercase UR frames (single-part
/// when small enough, otherwise Luby fountain multi-part frames suitable for an
/// animated QR loop).
pub fn encode_ur_frames(ur_type: &str, payload: &[u8], max_fragment_len: usize) -> Vec<String> {
    let frag = max_fragment_len.max(40);
    if payload.len() <= frag {
        return vec![encode_single_ur(ur_type, payload)];
    }
    let mut enc = foundation_ur::Encoder::new();
    enc.start(ur_type, payload, frag);
    let seq_len = enc.sequence_count().max(1) as usize;
    // Generate `seq_len` pure parts + extra fountain rateless parity frames.
    let count = (seq_len + (seq_len / 2).max(2)).min(seq_len.saturating_mul(2).max(2));
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let mut s = enc.next_part().to_string();
        s.make_ascii_uppercase();
        frames.push(s);
    }
    frames
}

/// Constant-memory streaming UR frame producer for animated multi-part QR output.
///
/// Generates one uppercase UR string per tick directly from the caller's payload
/// slice using a single reusable fragment buffer (~160 B), avoiding materializing
/// or cloning a full `Vec<String>` of fountain parts in RAM.
pub struct UrFrameStream {
    ur_type: &'static str,
    fragment_len: usize,
    seq_len: u32,
    checksum: u32,
    next_seq: u32,
    is_multipart: bool,
    chooser: foundation_ur::fountain::chooser::FragmentChooser,
    scratch: Vec<u8>,
}

impl UrFrameStream {
    pub fn new(ur_type: &'static str, payload: &[u8], max_fragment_len: usize) -> Self {
        let frag = max_fragment_len.max(40);
        if payload.len() <= frag {
            return Self {
                ur_type,
                fragment_len: payload.len(),
                seq_len: 1,
                checksum: 0,
                next_seq: 0,
                is_multipart: false,
                chooser: foundation_ur::fountain::chooser::FragmentChooser::new(),
                scratch: Vec::new(),
            };
        }
        let mut probe = foundation_ur::Encoder::new();
        probe.start(ur_type, payload, frag);
        let seq_len = probe.sequence_count().max(1);
        let first = probe.next_part();
        let (fragment_len, checksum) = match first.as_part() {
            Some(p) => (p.data.len().max(1), p.checksum),
            None => (
                foundation_ur::fountain::fragment_length(payload.len(), frag).max(1),
                0,
            ),
        };
        Self {
            ur_type,
            fragment_len,
            seq_len,
            checksum,
            next_seq: 0,
            is_multipart: true,
            chooser: foundation_ur::fountain::chooser::FragmentChooser::new(),
            scratch: vec![0u8; fragment_len],
        }
    }

    pub fn is_multipart(&self) -> bool {
        self.is_multipart
    }

    /// Produce the next uppercase UR string and `(display_index, sequence_len)`.
    pub fn next_frame(&mut self, payload: &[u8]) -> Option<(String, usize, usize)> {
        if payload.is_empty() {
            return None;
        }
        if !self.is_multipart {
            self.next_seq = 1;
            return Some((encode_single_ur(self.ur_type, payload), 0, 1));
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        let indexes: std::collections::BTreeSet<usize> =
            self.chooser
                .choose_fragments(self.next_seq, self.seq_len, self.checksum);
        self.scratch.fill(0);
        for index in indexes {
            let start = index.saturating_mul(self.fragment_len);
            if let Some(rest) = payload.get(start..) {
                let slice = rest.get(..self.fragment_len).unwrap_or(rest);
                for (dst, &src) in self.scratch.iter_mut().zip(slice.iter()) {
                    *dst ^= src;
                }
            }
        }
        let part = foundation_ur::fountain::part::Part {
            sequence: self.next_seq,
            sequence_count: self.seq_len,
            message_length: payload.len(),
            checksum: self.checksum,
            data: &self.scratch,
        };
        let ur = foundation_ur::UR::MultiPartDeserialized {
            ur_type: self.ur_type,
            fragment: part,
        };
        let mut s = ur.to_string();
        s.make_ascii_uppercase();
        let display_idx = ((self.next_seq - 1) % self.seq_len) as usize;
        Some((s, display_idx, self.seq_len as usize))
    }
}

// ---------------------------------------------------------------------------
// Visual address chunking (5-char verification groups)
// ---------------------------------------------------------------------------

/// Split a Decred address into two rows of 5-char groups with emphasized
/// start (`top_first`) and end (`bottom_last`) chunks for human comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkedAddress {
    pub top_first: String,
    pub top_rest: String,
    pub bottom_rest: String,
    pub bottom_last: String,
}

pub fn chunk_address(addr: &str) -> ChunkedAddress {
    let groups: Vec<String> = addr
        .as_bytes()
        .chunks(5)
        .map(|c| core::str::from_utf8(c).unwrap_or("").to_string())
        .collect();
    let split = groups.len().div_ceil(2);
    let (top, bottom) = groups.split_at(split);
    ChunkedAddress {
        top_first: top.first().cloned().unwrap_or_default(),
        top_rest: top.get(1..).unwrap_or(&[]).join(" "),
        bottom_rest: bottom
            .get(..bottom.len().saturating_sub(1))
            .unwrap_or(&[])
            .join(" "),
        bottom_last: bottom.last().cloned().unwrap_or_default(),
    }
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcr_rs::airgap::{encode_sign_request, sign_request, InputMeta, OutputMeta};
    use dcr_rs::{MsgTx, OutPoint, TxIn, TxOut};

    #[test]
    fn app_seed_derivation_is_deterministic_and_pinned() {
        // 12-word "abandon ... about" entropy = 16 zero bytes.
        let master_entropy = [0u8; 16];
        let app_seed = derive_app_seed_from_master_entropy(&master_entropy);
        // Pinned golden vector shared with dcr-koban's Passport recovery flow.
        assert_eq!(
            encode_hex_lower(&app_seed),
            "243a77f3a055a02f9905081edfcfeb1e90a47b0d27d91bbde0eb7b2ec6ab9e64"
        );

        let secp = Secp256k1::new();
        let master_main = master_key_from_app_seed(&app_seed, "", WalletNetwork::Mainnet).unwrap();
        let acct_main = master_main.account_key(&secp, 0).unwrap().neuter(&secp);
        assert!(acct_main.to_base58().starts_with("dpub"));

        let master_test = master_key_from_app_seed(&app_seed, "", WalletNetwork::Testnet3).unwrap();
        let acct_test = master_test.account_key(&secp, 0).unwrap().neuter(&secp);
        assert!(acct_test.to_base58().starts_with("tpub"));

        // Different passphrase yields completely distinct wallet.
        let master_hidden =
            master_key_from_app_seed(&app_seed, "hidden", WalletNetwork::Mainnet).unwrap();
        let acct_hidden = master_hidden.account_key(&secp, 0).unwrap().neuter(&secp);
        assert_ne!(acct_main.to_base58(), acct_hidden.to_base58());
    }

    #[test]
    fn message_signing_roundtrip_mainnet_and_testnet3() {
        let secp = Secp256k1::new();
        let app_seed = derive_app_seed_from_master_entropy(&[0x42u8; 32]);

        for net in [WalletNetwork::Mainnet, WalletNetwork::Testnet3] {
            let master = master_key_from_app_seed(&app_seed, "", net).unwrap();
            let acct_pub = master.account_key(&secp, 0).unwrap().neuter(&secp);
            let expected_addr = acct_pub
                .derive_path(&secp, &[BRANCH_EXTERNAL, 3])
                .unwrap()
                .p2pkh_address();

            let req = SignMessageRequest {
                version: MESSAGE_FORMAT_VERSION,
                network: net.wire_name().to_string(),
                account: 0,
                branch: BRANCH_EXTERNAL,
                index: 3,
                account_fp: Some(acct_pub.fingerprint()),
                message: "Decred Passport Prime proof of ownership".to_string(),
                expected_address: Some(expected_addr.clone()),
            };

            let cbor = req.encode_cbor().unwrap();
            let decoded = SignMessageRequest::decode_cbor(&cbor).unwrap();
            assert_eq!(decoded, req);

            let review = review_sign_message(&secp, net, &acct_pub, &decoded).unwrap();
            assert_eq!(review.address, expected_addr);
            assert!(!review.has_non_ascii);
            assert!(!review.has_control_chars);

            let resp = sign_decred_message(&secp, &master, &decoded).unwrap();
            assert_eq!(resp.address, expected_addr);
            assert_eq!(resp.signature.len(), 65);
            assert_eq!(resp.account_fp, acct_pub.fingerprint());

            let resp_cbor = resp.encode_cbor().unwrap();
            let resp_decoded = SignMessageResponse::decode_cbor(&resp_cbor).unwrap();
            assert_eq!(resp_decoded, resp);

            verify_decred_message_signature(&secp, &expected_addr, &req.message, &resp.signature)
                .unwrap();

            // Tampered message must fail verification.
            assert!(verify_decred_message_signature(
                &secp,
                &expected_addr,
                "Tampered message",
                &resp.signature
            )
            .is_err());
        }
    }

    #[test]
    fn message_review_refuses_wrong_wallet_or_network_or_address() {
        let secp = Secp256k1::new();
        let app_seed = derive_app_seed_from_master_entropy(&[0x11u8; 32]);
        let master = master_key_from_app_seed(&app_seed, "", WalletNetwork::Mainnet).unwrap();
        let acct_pub = master.account_key(&secp, 0).unwrap().neuter(&secp);
        let addr0 = acct_pub
            .derive_path(&secp, &[BRANCH_EXTERNAL, 0])
            .unwrap()
            .p2pkh_address();
        let addr1 = acct_pub
            .derive_path(&secp, &[BRANCH_EXTERNAL, 1])
            .unwrap()
            .p2pkh_address();

        let bad_addr_req = SignMessageRequest {
            version: MESSAGE_FORMAT_VERSION,
            network: "mainnet".to_string(),
            account: 0,
            branch: BRANCH_EXTERNAL,
            index: 0,
            account_fp: Some(acct_pub.fingerprint()),
            message: "hello".to_string(),
            expected_address: Some(addr1),
        };
        assert!(review_sign_message(&secp, WalletNetwork::Mainnet, &acct_pub, &bad_addr_req).is_err());

        let bad_fp_req = SignMessageRequest {
            version: MESSAGE_FORMAT_VERSION,
            network: "mainnet".to_string(),
            account: 0,
            branch: BRANCH_EXTERNAL,
            index: 0,
            account_fp: Some([0xde, 0xad, 0xbe, 0xef]),
            message: "hello".to_string(),
            expected_address: Some(addr0.clone()),
        };
        assert!(review_sign_message(&secp, WalletNetwork::Mainnet, &acct_pub, &bad_fp_req).is_err());

        let bad_net_req = SignMessageRequest {
            version: MESSAGE_FORMAT_VERSION,
            network: "testnet3".to_string(),
            account: 0,
            branch: BRANCH_EXTERNAL,
            index: 0,
            account_fp: None,
            message: "hello".to_string(),
            expected_address: Some(addr0),
        };
        assert!(review_sign_message(&secp, WalletNetwork::Mainnet, &acct_pub, &bad_net_req).is_err());
    }

    #[test]
    fn op_return_and_airgap_v3_tx_sign_roundtrip() {
        let secp = Secp256k1::new();
        let app_seed = derive_app_seed_from_master_entropy(&[0x55u8; 32]);
        let master = master_key_from_app_seed(&app_seed, "", WalletNetwork::Testnet3).unwrap();
        let acct_pub = master.account_key(&secp, 0).unwrap().neuter(&secp);

        let in_addr = acct_pub
            .derive_path(&secp, &[BRANCH_EXTERNAL, 0])
            .unwrap()
            .p2pkh_address();
        let in_script = Address::decode(&in_addr).unwrap().pk_script();

        let chg_addr = acct_pub
            .derive_path(&secp, &[BRANCH_INTERNAL, 0])
            .unwrap()
            .p2pkh_address();
        let chg_script = Address::decode(&chg_addr).unwrap().pk_script();

        let recip_addr = acct_pub
            .derive_path(&secp, &[BRANCH_EXTERNAL, 7])
            .unwrap()
            .p2pkh_address();
        let recip_script = Address::decode(&recip_addr).unwrap().pk_script();

        // Construct funding transaction prefix.
        let funding = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_outpoint: OutPoint {
                    hash: [0x22u8; 32],
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 100_000_000,
                version: 0,
                pk_script: in_script.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let prev_prefix = funding.serialize_prefix();
        let prev_hash = sum256(&prev_prefix);

        let mut op_ret = vec![0x6a, 11];
        op_ret.extend_from_slice(b"koban-bridge");
        op_ret[1] = 12;

        let req = SignRequest {
            format_version: FORMAT_VERSION,
            tx_version: 1,
            account: 0,
            lock_time: 0,
            expiry: 0,
            inputs: vec![InputMeta {
                prev_hash,
                prev_index: 0,
                tree: 0,
                sequence: u32::MAX,
                value_in: 100_000_000,
                branch: BRANCH_EXTERNAL,
                index: 0,
                prev_script: in_script,
                prev_tx_prefix: Some(prev_prefix),
            }],
            outputs: vec![
                OutputMeta {
                    value: 40_000_000,
                    version: 0,
                    pk_script: recip_script,
                    is_change: false,
                    branch: None,
                    index: None,
                },
                OutputMeta {
                    value: 0,
                    version: 0,
                    pk_script: op_ret,
                    is_change: false,
                    branch: None,
                    index: None,
                },
                OutputMeta {
                    value: 59_990_000,
                    version: 0,
                    pk_script: chg_script,
                    is_change: true,
                    branch: Some(BRANCH_INTERNAL),
                    index: Some(0),
                },
            ],
            account_fp: Some(acct_pub.fingerprint()),
            network: Some(Network::Testnet.airgap_id()),
        };

        let cbor = encode_sign_request(&req).unwrap();
        assert_eq!(
            cbor[0], 0x89,
            "expected 9-element CBOR array with slot 8 network"
        );
        let decoded = decode_tx_request_checked(&cbor).unwrap();
        assert_eq!(decoded.wire_network, Some(1));
        assert!(verify_wire_network(decoded.wire_network, WalletNetwork::Testnet3).is_ok());
        assert!(verify_wire_network(decoded.wire_network, WalletNetwork::Mainnet).is_err());
        let summary = decoded.req.review_owned(&secp, &acct_pub).unwrap();
        assert_eq!(summary.fee, 10_000);
        assert_eq!(summary.change.len(), 1);
        assert_eq!(summary.change[0].1, 59_990_000);

        // Omitting slot 8 (`network: None`) encodes an 8-element Mainnet v3 array
        // and must be refused by `review_owned` against a Testnet3 account key.
        let mut mainnet_req = req.clone();
        mainnet_req.network = None;
        let cbor_mainnet = encode_sign_request(&mainnet_req).unwrap();
        assert_eq!(cbor_mainnet[0], 0x88, "expected 8-element CBOR array");
        let decoded_mainnet = decode_tx_request_checked(&cbor_mainnet).unwrap();
        assert_eq!(decoded_mainnet.wire_network, None);
        assert!(decoded_mainnet.req.review_owned(&secp, &acct_pub).is_err());

        // Simnet (`2`) is refused on both Testnet3 and Mainnet.
        let mut simnet_req = req.clone();
        simnet_req.network = Some(Network::Simnet.airgap_id());
        let cbor_simnet = encode_sign_request(&simnet_req).unwrap();
        let decoded_simnet = decode_tx_request_checked(&cbor_simnet).unwrap();
        assert_eq!(decoded_simnet.wire_network, Some(2));
        assert!(verify_wire_network(decoded_simnet.wire_network, WalletNetwork::Testnet3).is_err());

        let classified = classify_tx_outputs(&decoded.req, WalletNetwork::Testnet3).unwrap();
        assert_eq!(classified.recipients.len(), 1);
        assert_eq!(classified.data_and_script_outputs.len(), 1);
        assert!(classified.data_and_script_outputs[0].is_utf8);
        assert!(!classified.data_and_script_outputs[0].is_non_standard);
        assert_eq!(classified.data_and_script_outputs[0].display, "koban-bridge");

        let op_rets = extract_op_returns(&decoded.req);
        assert_eq!(op_rets.len(), 1);
        assert!(op_rets[0].is_utf8);
        assert_eq!(op_rets[0].display, "koban-bridge");

        let signed_bytes = sign_request(&secp, &master, &decoded.req).unwrap();
        let parsed_signed = MsgTx::parse_full(&signed_bytes).unwrap();
        assert_eq!(parsed_signed.tx_in.len(), 1);
        assert!(!parsed_signed.tx_in[0].signature_script.is_empty());
    }

    #[test]
    fn security_regressions_fingerprint_opreturn_bidi_and_nonstandard_outputs() {
        // 1. Non-ASCII 8-byte UTF-8 fingerprint must return None without panicking.
        assert_eq!(parse_fingerprint("aéaaaaa"), None);
        assert_eq!(parse_fingerprint("éééé"), None);
        assert_eq!(parse_fingerprint("a1b2c3d4"), Some([0xa1, 0xb2, 0xc3, 0xd4]));

        // 2. Canonical OP_RETURN rules & 256-byte cap.
        let non_canon_push1 = vec![0x6a, 0x4c, 0x05, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(parse_op_return_script(0, &non_canon_push1), None);

        let mut ok_256 = vec![0x6a, 0x4d, 0x00, 0x01]; // 256 bytes via OP_PUSHDATA2
        ok_256.extend(core::iter::repeat_n(b'A', 256));
        assert_eq!(parse_op_return_script(0, &ok_256).map(|v| v.len()), Some(256));

        let mut too_big_257 = vec![0x6a, 0x4d, 0x01, 0x01]; // 257 bytes
        too_big_257.extend(core::iter::repeat_n(b'A', 257));
        assert_eq!(parse_op_return_script(0, &too_big_257), None);

        // 3. BiDi / zero-width / bare CR sanitization & message review escaping.
        let spoof = "ok\u{202E}evil\u{200B}text";
        assert_eq!(sanitize_text(spoof, 32), "okeviltext");

        let secp = Secp256k1::new();
        let app_seed = derive_app_seed_from_master_entropy(&[0x33u8; 32]);
        let master = master_key_from_app_seed(&app_seed, "", WalletNetwork::Mainnet).unwrap();
        let acct_pub = master.account_key(&secp, 0).unwrap().neuter(&secp);
        let req_msg = SignMessageRequest {
            version: MESSAGE_FORMAT_VERSION,
            network: "mainnet".to_string(),
            account: 0,
            branch: BRANCH_EXTERNAL,
            index: 0,
            account_fp: Some(acct_pub.fingerprint()),
            message: "Pay\r100\u{202E}DCR".to_string(),
            expected_address: None,
        };
        let review = review_sign_message(&secp, WalletNetwork::Mainnet, &acct_pub, &req_msg).unwrap();
        assert!(review.has_control_chars);
        assert!(review.has_bidi_or_invisible);
        assert!(review.message.contains("\\r"));
        assert!(review.message.contains("\\u{202E}"));
        assert!(!review.message_hex.is_empty());

        // 4. classify_tx_outputs refuses >0 DCR OP_RETURN coin burn and surfaces
        // 0-DCR multi-push OP_RETURN / non-standard scripts instead of dropping them.
        let base_req = SignRequest {
            format_version: FORMAT_VERSION,
            tx_version: 1,
            account: 0,
            lock_time: 0,
            expiry: 0,
            inputs: vec![],
            outputs: vec![OutputMeta {
                value: 50_000,
                version: 0,
                pk_script: vec![0x6a, 0x04, b'b', b'u', b'r', b'n'],
                is_change: false,
                branch: None,
                index: None,
            }],
            account_fp: None,
            network: None,
        };
        assert!(classify_tx_outputs(&base_req, WalletNetwork::Mainnet).is_err());

        // SStx ticket purchase outputs (OP_SSTX) are refused until Passport Prime
        // adds a dedicated ticket review screen.
        let mut sstx_req = base_req.clone();
        sstx_req.outputs = vec![OutputMeta {
            value: 5_000_000_000,
            version: 0,
            pk_script: dcr_rs::address::stake_p2pkh_script(
                dcr_rs::address::StakeTag::Sstx,
                &[0x11; 20],
            )
            .to_vec(),
            is_change: false,
            branch: None,
            index: None,
        }];
        assert!(classify_tx_outputs(&sstx_req, WalletNetwork::Mainnet).is_err());

        let mut multi_push_req = base_req.clone();
        multi_push_req.outputs = vec![
            // Multi-push 0-DCR OP_RETURN (not canonical single push): must still appear!
            OutputMeta {
                value: 0,
                version: 0,
                pk_script: vec![0x6a, 0x02, b'h', b'i', 0x02, b'x', b'y'],
                is_change: false,
                branch: None,
                index: None,
            },
            // OP_RETURN containing BiDi override: must render as HEX, not UTF-8!
            OutputMeta {
                value: 0,
                version: 0,
                pk_script: {
                    let s = "hi\u{202E}ok".as_bytes();
                    let mut v = vec![0x6a, s.len() as u8];
                    v.extend_from_slice(s);
                    v
                },
                is_change: false,
                branch: None,
                index: None,
            },
        ];
        let classified = classify_tx_outputs(&multi_push_req, WalletNetwork::Mainnet).unwrap();
        assert_eq!(classified.recipients.len(), 0);
        assert_eq!(classified.data_and_script_outputs.len(), 2);
        assert!(classified.data_and_script_outputs[0].is_non_standard);
        assert!(!classified.data_and_script_outputs[1].is_utf8);
    }

    #[test]
    fn balance_parser_sanitizes_and_validates() {
        let text = "version=1\nnetwork=mainnet\naccount_fp=a1b2c3d4\ndcr=1234.5678\nfiat=20450.32\ncurrency=USD\nvia=Koban\nasof=just now";
        let bal = parse_balance_text(text, "Airlock").unwrap();
        assert_eq!(bal.network, Some(WalletNetwork::Mainnet));
        assert_eq!(bal.account_fp.as_deref(), Some("a1b2c3d4"));
        assert_eq!(bal.dcr_display, "1,234.5678 DCR");
        assert_eq!(bal.fiat_display, "$20,450.32 USD");
        assert_eq!(bal.source_note, "Updated via Koban · just now");

        let ur = encode_single_ur(UR_TYPE_BALANCE, text.as_bytes());
        assert!(ur.starts_with("UR:DCR-BALANCE/"));
        let decoded = decode_single_ur(&ur, UR_TYPE_BALANCE).unwrap();
        assert_eq!(decoded, text.as_bytes());

        // Reject absurd supply, invalid network, and malformed fingerprint.
        assert!(parse_balance_text("dcr=25000000", "QR").is_err());
        assert!(parse_balance_text("dcr=-1", "QR").is_err());
        assert!(parse_balance_text("dcr=NaN", "QR").is_err());
        assert!(parse_balance_text("network=simnet\ndcr=1.0", "QR").is_err());
        assert!(parse_balance_text("account_fp=aéaaaaa\ndcr=1.0", "QR").is_err());
        assert!(parse_balance_text("account_fp=zzzzzzzz\ndcr=1.0", "QR").is_err());

        // Negative zero normalizes to positive zero.
        let neg_zero = parse_balance_text("dcr=-0.0\nfiat=-0.0", "QR").unwrap();
        assert_eq!(neg_zero.dcr_display, "0.0000 DCR");
        assert_eq!(neg_zero.fiat_display, "$0.00 USD");
    }

    #[test]
    fn balance_parser_reads_optional_next_index() {
        // Absent or empty: no index, payload otherwise unchanged.
        assert_eq!(bal_next_index("dcr=1.0"), Ok(None));
        assert_eq!(bal_next_index("dcr=1.0\nnext_index="), Ok(None));
        assert_eq!(bal_next_index("dcr=1.0\nnext_index=   "), Ok(None));

        assert_eq!(bal_next_index("dcr=1.0\nnext_index=0"), Ok(Some(0)));
        assert_eq!(bal_next_index("dcr=1.0\n NEXT_INDEX = 42 "), Ok(Some(42)));
        assert_eq!(
            bal_next_index("dcr=1.0\nnext_index=2147483647"),
            Ok(Some(HARDENED - 1))
        );

        // Hardened, out-of-range, and non-decimal values refuse the payload.
        for bad in [
            "2147483648",
            "4294967296",
            "-1",
            "+1",
            "1.5",
            "0x10",
            "abc",
            "1 2",
        ] {
            assert!(
                bal_next_index(&format!("dcr=1.0\nnext_index={bad}")).is_err(),
                "next_index={bad} must be refused"
            );
        }

        // The index never rides along into a persisted balance snapshot.
        let with = parse_balance_text("account_fp=a1b2c3d4\ndcr=1.0\nnext_index=7", "QR").unwrap();
        let json = serde_json::to_string(&with).unwrap();
        assert!(!json.contains("next_index"));
        let back: BalancePayload = serde_json::from_str(&json).unwrap();
        assert_eq!(back.next_index, None);
        assert_eq!(back.account_fp.as_deref(), Some("a1b2c3d4"));
    }

    fn bal_next_index(text: &str) -> Result<Option<u32>, String> {
        parse_balance_text(text, "QR").map(|b| b.next_index)
    }

    #[test]
    fn account_qr_and_ur_frames_roundtrip() {
        let secp = Secp256k1::new();
        let app_seed = derive_app_seed_from_master_entropy(&[0x77u8; 32]);
        let master = master_key_from_app_seed(&app_seed, "", WalletNetwork::Mainnet).unwrap();
        let acct_pub = master.account_key(&secp, 0).unwrap().neuter(&secp);

        let qr = AccountQrPayload::from_xpub(WalletNetwork::Mainnet, 0, "Default", &acct_pub, false);
        let ur = qr.to_ur_string().unwrap();
        assert!(ur.starts_with("UR:DCR-ACCOUNT/"));
        let raw = decode_single_ur(&ur, UR_TYPE_ACCOUNT).unwrap();
        let back = AccountQrPayload::decode_cbor(&raw).unwrap();
        assert_eq!(back, qr);

        // Multi-part UR roundtrip via streaming UrFrameStream + foundation_ur::Decoder.
        let big = vec![0xab; 512];
        let mut stream = UrFrameStream::new(UR_TYPE_SIGNED_TX, &big, 120);
        assert!(stream.is_multipart());
        let mut dec = foundation_ur::Decoder::default();
        for _ in 0..16 {
            let (f, _, _) = stream.next_frame(&big).unwrap();
            let lower = f.to_ascii_lowercase();
            let parsed = foundation_ur::UR::parse(&lower).unwrap();
            dec.receive(parsed).unwrap();
            if dec.is_complete() {
                break;
            }
        }
        assert!(dec.is_complete());
        assert_eq!(dec.message().unwrap().unwrap(), big);
    }
}
