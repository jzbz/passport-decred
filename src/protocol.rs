// SPDX-License-Identifier: ISC

//! Shared Decred Passport Prime air-gap protocol, key derivation helpers,
//! Decred message signing/verification, OP_RETURN parsing, and companion
//! balance sanitization.
//!
//! Wire compatibility is pinned against `dcr-koban` (`crates/koban-hw/src/passport.rs`)
//! and `dcr-rs` `0.6.3` (`airgap::FORMAT_VERSION == 3`).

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

/// Parse an 8-character hex fingerprint back to 4 bytes.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 4]> {
    let trimmed = s.trim();
    if trimmed.len() != 8 {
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
// Transaction signing helpers (dcr-rs 0.6.3 airgap v3 + OP_RETURN + warnings)
// ---------------------------------------------------------------------------

/// Decoded `OP_RETURN` data output for on-device confirmation (e.g. memos,
/// Rosen Bridge payloads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpReturnView {
    /// Human-readable UTF-8 text if all bytes are printable UTF-8, otherwise hex.
    pub display: String,
    /// True when `display` is UTF-8 text; false when shown as hex.
    pub is_utf8: bool,
    /// Raw payload length in bytes.
    pub byte_len: usize,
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
        if rest.len() != 2 + n {
            return None;
        }
        &rest[2..]
    } else if op == 0x4d {
        if rest.len() < 3 {
            return None;
        }
        let n = usize::from(u16::from_le_bytes([rest[1], rest[2]]));
        if rest.len() != 3 + n {
            return None;
        }
        &rest[3..]
    } else {
        return None;
    };
    Some(payload.to_vec())
}

/// Collect displayable `OP_RETURN` outputs from a validated [`SignRequest`].
pub fn extract_op_returns(req: &SignRequest) -> Vec<OpReturnView> {
    let mut out = Vec::new();
    for o in &req.outputs {
        if o.is_change {
            continue;
        }
        if let Some(payload) = parse_op_return_script(o.version, &o.pk_script) {
            let is_utf8 = !payload.is_empty()
                && core::str::from_utf8(&payload)
                    .ok()
                    .is_some_and(|s| s.chars().all(|c| !c.is_control() || c == ' '));
            let display = if payload.is_empty() {
                "(empty)".to_string()
            } else if is_utf8 {
                String::from_utf8(payload.clone()).unwrap_or_default()
            } else {
                encode_hex_lower(&payload)
            };
            out.push(OpReturnView {
                display,
                is_utf8,
                byte_len: payload.len(),
            });
        }
    }
    out
}

/// Decode a `dcr-rs` airgap v3 `SignRequest` with device-side size capping and
/// actionable version-mismatch diagnostics.
pub fn decode_tx_request_checked(bytes: &[u8]) -> Result<SignRequest, String> {
    if bytes.len() > MAX_DCRTX_BYTES {
        return Err(format!(
            "Transaction package too large ({} bytes; max {} KiB)",
            bytes.len(),
            MAX_DCRTX_BYTES / 1024
        ));
    }
    decode_sign_request(bytes).map_err(|err| describe_tx_decode_failure(bytes, err))
}

fn describe_tx_decode_failure(bytes: &[u8], err: dcr_rs::Error) -> String {
    if let (Some(&header), Some(&version)) = (bytes.first(), bytes.get(1)) {
        let is_array = header == 0x87 || header == 0x88;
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
    pub message: String,
    pub has_non_ascii: bool,
    pub has_control_chars: bool,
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
    let has_control_chars = req
        .message
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t');
    Ok(MessageReview {
        network: req_net,
        account: req.account,
        path: req_net.address_path_string(req.account, req.branch, req.index),
        address: derived_addr,
        message: req.message.clone(),
        has_non_ascii,
        has_control_chars,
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
}

/// Parse and strictly sanitize a companion balance `key=value` payload.
///
/// Accepts both v1 Koban fields (`version`, `network`, `account_fp`, `dcr`,
/// `fiat`, `currency`, `via`, `asof`) and legacy `KeyOS-old` fields (`dcr`,
/// `usd`, `via`, `asof`).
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
                "network" => network = WalletNetwork::parse_wire(v),
                "account_fp" => {
                    if let Some(fp) = parse_fingerprint(v) {
                        account_fp = Some(format_fingerprint(fp));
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
    let dcr_display = format_dcr_float(dcr_val);

    let fiat_display = fiat
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && (0.0..1e12).contains(n))
        .map(|n| format_fiat_amount(n, &currency))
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

/// Strip control characters and cap length on untrusted display strings.
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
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
    format!("UR:{}/{}", ur_type.to_ascii_uppercase(), bw.to_ascii_uppercase())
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
        frames.push(enc.next_part().to_string().to_ascii_uppercase());
    }
    frames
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
        };

        let cbor = encode_sign_request(&req).unwrap();
        let decoded = decode_tx_request_checked(&cbor).unwrap();
        let summary = decoded.review_owned(&secp, &acct_pub).unwrap();
        assert_eq!(summary.fee, 10_000);
        assert_eq!(summary.change.len(), 1);
        assert_eq!(summary.change[0].1, 59_990_000);

        // Forward-compatibility check: a companion emitting additive slot 8
        // (`network: Some(1)` for Testnet3 in newer dcr-rs) must still decode cleanly.
        let mut cbor_with_slot8 = cbor.clone();
        assert_eq!(cbor_with_slot8[0], 0x88, "expected 8-element CBOR array");
        cbor_with_slot8[0] = 0x89;
        cbor_with_slot8.push(0x01);
        let decoded_slot8 = decode_tx_request_checked(&cbor_with_slot8).unwrap();
        assert_eq!(
            decoded_slot8.review_owned(&secp, &acct_pub).unwrap().fee,
            10_000
        );

        let op_rets = extract_op_returns(&decoded);
        assert_eq!(op_rets.len(), 1);
        assert!(op_rets[0].is_utf8);
        assert_eq!(op_rets[0].display, "koban-bridge");

        let signed_bytes = sign_request(&secp, &master, &decoded).unwrap();
        let parsed_signed = MsgTx::parse_full(&signed_bytes).unwrap();
        assert_eq!(parsed_signed.tx_in.len(), 1);
        assert!(!parsed_signed.tx_in[0].signature_script.is_empty());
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

        // Reject absurd supply.
        assert!(parse_balance_text("dcr=25000000", "QR").is_err());
        assert!(parse_balance_text("dcr=-1", "QR").is_err());
        assert!(parse_balance_text("dcr=NaN", "QR").is_err());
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

        // Multi-part UR roundtrip via foundation_ur::Decoder.
        let big = vec![0xab; 512];
        let frames = encode_ur_frames(UR_TYPE_SIGNED_TX, &big, 120);
        assert!(frames.len() > 2);
        let mut dec = foundation_ur::Decoder::default();
        for f in &frames {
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
