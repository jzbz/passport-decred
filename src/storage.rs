// SPDX-License-Identifier: ISC

//! Persisted encrypted AppData state and Airlock / USB removable file exchange.
//!
//! - AppData (`Location::AppData`): stores non-secret standard-wallet metadata
//!   (named accounts, active network, last receive index, bounded passive
//!   balance snapshots). Passphrases, private keys, and hidden-wallet activity
//!   are NEVER written to disk.
//! - Exchange (`Location::Airlock` and `Location::Usb`): reads `*.dcrtx`,
//!   `*.dcrmsg`, and `balance.dcr` with strict pre-read size caps, and writes
//!   `*-signed.dcrtx`, `*-signed.dcrmsg`, and `*.dcracct` atomically via
//!   temporary file + rename back to the preferred removable medium.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use anyhow::{anyhow, Result};
use dcr_rs::hd::HARDENED;
use fs::{Location, OpenFlags};
use passport_decred_core::protocol::{
    format_fingerprint, is_bidi_or_invisible_char, parse_fingerprint, sanitize_text,
    BalancePayload, WalletNetwork, MAX_ACCOUNTS, MAX_BALANCE_BYTES, MAX_DCRMSG_BYTES,
    MAX_DCRTX_BYTES,
};
use serde::{Deserialize, Serialize};

const STATE_FILE: &str = "decred_state_v1.json";
const MAX_STATE_BYTES: u64 = 64 * 1024;
const MAX_BALANCES: usize = 32;
const MAX_DIR_SCAN_ENTRIES: usize = 512;
const MAX_EXCHANGE_FILES: usize = 64;

/// One named BIP-44 account persisted in AppData.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAccount {
    pub index: u32,
    pub name: String,
    #[serde(default)]
    pub next_receive_index: u32,
    #[serde(default)]
    pub testnet3_next_receive_index: u32,
    #[serde(default)]
    pub mainnet_fp: Option<String>,
    #[serde(default)]
    pub testnet3_fp: Option<String>,
}

impl StoredAccount {
    pub fn receive_index_for(&self, net: WalletNetwork) -> u32 {
        match net {
            WalletNetwork::Mainnet => self.next_receive_index,
            WalletNetwork::Testnet3 => self.testnet3_next_receive_index,
        }
    }

    pub fn set_receive_index_for(&mut self, net: WalletNetwork, index: u32) {
        match net {
            WalletNetwork::Mainnet => self.next_receive_index = index,
            WalletNetwork::Testnet3 => self.testnet3_next_receive_index = index,
        }
    }

    pub fn fingerprint_for(&self, net: WalletNetwork) -> Option<&str> {
        match net {
            WalletNetwork::Mainnet => self.mainnet_fp.as_deref(),
            WalletNetwork::Testnet3 => self.testnet3_fp.as_deref(),
        }
    }

    pub fn set_fingerprint_for(&mut self, net: WalletNetwork, fp: String) {
        match net {
            WalletNetwork::Mainnet => self.mainnet_fp = Some(fp),
            WalletNetwork::Testnet3 => self.testnet3_fp = Some(fp),
        }
    }
}

/// Persisted AppData JSON document (zero secrets).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedStore {
    #[serde(default)]
    pub network: WalletNetwork,
    #[serde(default)]
    pub active_account: u32,
    #[serde(default)]
    pub accounts: Vec<StoredAccount>,
    /// Keyed by `"<network>:<account_fp>"` or `"<network>:default"`.
    #[serde(default)]
    pub balances: BTreeMap<String, BalancePayload>,
}

impl Default for PersistedStore {
    fn default() -> Self {
        Self {
            network: WalletNetwork::Mainnet,
            active_account: 0,
            accounts: vec![StoredAccount {
                index: 0,
                name: "Default".to_string(),
                next_receive_index: 0,
                testnet3_next_receive_index: 0,
                mainnet_fp: None,
                testnet3_fp: None,
            }],
            balances: BTreeMap::new(),
        }
    }
}

impl PersistedStore {
    pub fn load(fs_api: &crate::FileSystem) -> Self {
        // Pre-check metadata size before reading full file into RAM so an
        // oversized/corrupted AppData file cannot spike heap allocation.
        if let Ok(meta) = fs_api.metadata(STATE_FILE, Location::AppData) {
            if meta.size > MAX_STATE_BYTES {
                log::warn!("AppData state file exceeded cap ({} B); resetting", meta.size);
                return Self::default();
            }
        }
        let Ok(bytes) = fs_api.durable_file_read(STATE_FILE, Location::AppData) else {
            return Self::default();
        };
        if bytes.len() as u64 > MAX_STATE_BYTES {
            log::warn!("AppData state file exceeded cap; resetting to default");
            return Self::default();
        }
        let mut store: Self = serde_json::from_slice(&bytes).unwrap_or_default();
        store.sanitize_loaded();
        store
    }

    fn sanitize_loaded(&mut self) {
        let mut seen = BTreeSet::new();
        let mut cleaned = Vec::with_capacity(self.accounts.len().min(MAX_ACCOUNTS));
        for mut acct in std::mem::take(&mut self.accounts) {
            if acct.index >= HARDENED || !seen.insert(acct.index) {
                continue;
            }
            acct.next_receive_index = acct.next_receive_index.min(HARDENED - 1);
            acct.testnet3_next_receive_index = acct.testnet3_next_receive_index.min(HARDENED - 1);
            acct.name = sanitize_text(&acct.name, 28);
            if acct.name.is_empty() {
                acct.name = if acct.index == 0 {
                    "Default".to_string()
                } else {
                    format!("Account #{}", acct.index)
                };
            }
            acct.mainnet_fp = acct
                .mainnet_fp
                .as_deref()
                .and_then(parse_fingerprint)
                .map(format_fingerprint);
            acct.testnet3_fp = acct
                .testnet3_fp
                .as_deref()
                .and_then(parse_fingerprint)
                .map(format_fingerprint);
            cleaned.push(acct);
            if cleaned.len() >= MAX_ACCOUNTS {
                break;
            }
        }
        self.accounts = cleaned;
        self.ensure_default_account();

        let mut cleaned_bal = BTreeMap::new();
        for (k, mut v) in std::mem::take(&mut self.balances) {
            let key = sanitize_text(&k, 32);
            if key.is_empty() {
                continue;
            }
            v.dcr_display = sanitize_text(&v.dcr_display, 32);
            v.fiat_display = sanitize_text(&v.fiat_display, 32);
            v.source_note = sanitize_text(&v.source_note, 64);
            v.account_fp = v
                .account_fp
                .as_deref()
                .and_then(parse_fingerprint)
                .map(format_fingerprint);
            cleaned_bal.insert(key, v);
            if cleaned_bal.len() >= MAX_BALANCES {
                break;
            }
        }
        self.balances = cleaned_bal;
    }

    /// Insert or update a passive balance snapshot while keeping `balances`
    /// bounded to `MAX_BALANCES`. Returns `true` if the stored value changed.
    pub fn upsert_balance(&mut self, key: String, payload: BalancePayload) -> bool {
        if self.balances.get(&key) == Some(&payload) {
            return false;
        }
        self.balances.insert(key.clone(), payload);
        self.prune_balances(Some(&key));
        true
    }

    fn prune_balances(&mut self, keep_key: Option<&str>) {
        if self.balances.len() <= MAX_BALANCES {
            return;
        }
        let known_keys: BTreeSet<String> = self
            .accounts
            .iter()
            .flat_map(|a| {
                [
                    a.mainnet_fp
                        .as_deref()
                        .map(|fp| Self::balance_key(WalletNetwork::Mainnet, Some(fp))),
                    a.testnet3_fp
                        .as_deref()
                        .map(|fp| Self::balance_key(WalletNetwork::Testnet3, Some(fp))),
                ]
            })
            .flatten()
            .chain([
                Self::balance_key(WalletNetwork::Mainnet, None),
                Self::balance_key(WalletNetwork::Testnet3, None),
            ])
            .collect();

        // First evict unknown/unreferenced fingerprint keys.
        while self.balances.len() > MAX_BALANCES {
            let candidate = self
                .balances
                .keys()
                .find(|k| Some(k.as_str()) != keep_key && !known_keys.contains(*k))
                .or_else(|| self.balances.keys().find(|k| Some(k.as_str()) != keep_key))
                .cloned();
            match candidate {
                Some(k) => {
                    self.balances.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Persist AppData safely, enforcing `MAX_STATE_BYTES` before writing so
    /// `save()` can never produce a file that `load()` rejects and resets.
    pub fn save(&mut self, fs_api: &crate::FileSystem) {
        self.prune_balances(None);
        let mut bytes = match serde_json::to_vec(self) {
            Ok(b) => b,
            Err(_) => return,
        };
        while bytes.len() as u64 > MAX_STATE_BYTES && !self.balances.is_empty() {
            if let Some(first_key) = self.balances.keys().next().cloned() {
                self.balances.remove(&first_key);
            } else {
                break;
            }
            let Ok(next) = serde_json::to_vec(self) else {
                return;
            };
            bytes = next;
        }
        if bytes.len() as u64 > MAX_STATE_BYTES {
            log::warn!(
                "refusing to persist oversized AppData state ({} B > {} B)",
                bytes.len(),
                MAX_STATE_BYTES
            );
            return;
        }
        if let Err(e) = fs_api.durable_file_write(STATE_FILE, Location::AppData, &bytes) {
            log::warn!("failed to persist AppData state: {e:?}");
        }
    }

    pub fn ensure_default_account(&mut self) {
        if self.accounts.is_empty() {
            self.accounts.push(StoredAccount {
                index: 0,
                name: "Default".to_string(),
                next_receive_index: 0,
                testnet3_next_receive_index: 0,
                mainnet_fp: None,
                testnet3_fp: None,
            });
        }
        if !self.accounts.iter().any(|a| a.index == self.active_account) {
            self.active_account = self.accounts[0].index;
        }
    }

    pub fn account(&self, index: u32) -> Option<&StoredAccount> {
        self.accounts.iter().find(|a| a.index == index)
    }

    pub fn account_mut(&mut self, index: u32) -> Option<&mut StoredAccount> {
        self.accounts.iter_mut().find(|a| a.index == index)
    }

    /// Index of the account whose stored fingerprint on `net` equals `fp`.
    pub fn account_by_fingerprint(&self, net: WalletNetwork, fp: &str) -> Option<u32> {
        self.accounts
            .iter()
            .find(|a| a.fingerprint_for(net) == Some(fp))
            .map(|a| a.index)
    }

    pub fn account_name(&self, index: u32) -> String {
        self.account(index)
            .map(|a| a.name.clone())
            .unwrap_or_else(|| format!("Account #{index}"))
    }

    pub fn add_account(&mut self, raw_name: &str) -> Result<u32> {
        if self.accounts.len() >= MAX_ACCOUNTS {
            return Err(anyhow!("Maximum of {MAX_ACCOUNTS} accounts reached"));
        }
        let name = sanitize_text(raw_name, 28);
        if name.is_empty() {
            return Err(anyhow!("Enter a name for the new account"));
        }
        let next_idx = self
            .accounts
            .iter()
            .map(|a| a.index)
            .max()
            .map_or(0, |m| m.saturating_add(1));
        if next_idx >= HARDENED {
            return Err(anyhow!("Account index limit reached"));
        }
        self.accounts.push(StoredAccount {
            index: next_idx,
            name,
            next_receive_index: 0,
            testnet3_next_receive_index: 0,
            mainnet_fp: None,
            testnet3_fp: None,
        });
        Ok(next_idx)
    }

    pub fn balance_key(net: WalletNetwork, fp: Option<&str>) -> String {
        match fp {
            Some(f) if !f.is_empty() => format!("{}:{f}", net.wire_name()),
            _ => format!("{}:default", net.wire_name()),
        }
    }
}

// ---------------------------------------------------------------------------
// Removable media exchange (Airlock primary, USB fallback, sim host dir)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangeKind {
    UnsignedTx,
    MessageRequest,
    Balance,
}

impl ExchangeKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::UnsignedTx => "Transaction (.dcrtx)",
            Self::MessageRequest => "Message (.dcrmsg)",
            Self::Balance => "Balance (balance.dcr)",
        }
    }

    pub const fn max_bytes(self) -> usize {
        match self {
            Self::UnsignedTx => MAX_DCRTX_BYTES,
            Self::MessageRequest => MAX_DCRMSG_BYTES,
            Self::Balance => MAX_BALANCE_BYTES,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExchangeFile {
    /// Exact validated filename used for `open_file`.
    pub name: String,
    /// Sanitized display label safe for Slint UI rendering.
    pub display_name: String,
    /// Human-readable storage medium label (`"Airlock"`, `"USB"`, or `"Sim"`).
    pub source_label: &'static str,
    pub kind: ExchangeKind,
    pub size_bytes: u64,
    pub location: Option<Location>,
}

impl ExchangeFile {
    pub fn size_label(&self) -> String {
        if self.size_bytes < 1024 {
            format!("{} B", self.size_bytes)
        } else {
            format!("{:.1} KiB", self.size_bytes as f64 / 1024.0)
        }
    }
}

pub fn is_valid_exchange_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
        && !name
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible_char(c))
}

pub fn classify_exchange_filename(name: &str) -> Option<ExchangeKind> {
    if !is_valid_exchange_filename(name) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with("-signed.dcrtx") || lower == "signed.dcrtx" {
        return None;
    }
    if lower.ends_with("-signed.dcrmsg") || lower == "signed.dcrmsg" {
        return None;
    }
    if lower.ends_with(".dcrtx") {
        Some(ExchangeKind::UnsignedTx)
    } else if lower.ends_with(".dcrmsg") {
        Some(ExchangeKind::MessageRequest)
    } else if lower == "balance.dcr" || lower.ends_with(".dcrbal") {
        Some(ExchangeKind::Balance)
    } else {
        None
    }
}

fn strip_suffix_ascii_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() < suffix.len() {
        return None;
    }
    let split = s.len() - suffix.len();
    if s.is_char_boundary(split) && s[split..].eq_ignore_ascii_case(suffix) {
        Some(&s[..split])
    } else {
        None
    }
}

/// Safe filename sanitizer for files written to Airlock/USB. Strips extensions
/// case-insensitively so uppercase FAT32 names (`TX1.DCRTX`) never collide.
pub fn safe_signed_output_name(input_name: Option<&str>, ext: &str) -> String {
    let stem = input_name
        .and_then(|n| n.rsplit('/').next())
        .and_then(|n| strip_suffix_ascii_ci(n, ext))
        .unwrap_or("passport");
    let clean: String = stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(36)
        .collect();
    let stem = if clean.is_empty() {
        "passport".to_string()
    } else {
        clean
    };
    format!("{stem}-signed{ext}")
}

#[cfg(not(target_os = "xous"))]
fn hosted_exchange_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("PASSPORT_DECRED_EXCHANGE_DIR") {
        if !dir.trim().is_empty() {
            return std::path::PathBuf::from(dir);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    std::path::PathBuf::from(home).join("passport-decred-airlock")
}

/// List Decred exchange files (`*.dcrtx`, `*.dcrmsg`, `balance.dcr`) from
/// Airlock (primary) and USB (fallback) with hard scan/result caps and
/// case-insensitive per-volume deduplication (so a stale file on Airlock never
/// shadows an identically named file on USB).
pub fn list_exchange_files(fs_api: &crate::FileSystem) -> (Vec<ExchangeFile>, String) {
    let mut found = Vec::new();
    let mut seen_per_loc: BTreeSet<(u8, String)> = BTreeSet::new();
    let mut truncated = false;

    'locs: for (loc_tag, loc, label) in [
        (0u8, Location::Airlock, "Airlock"),
        (1u8, Location::Usb, "USB"),
    ] {
        if let Ok(dir) = fs_api.open_dir("", loc) {
            let mut scanned = 0usize;
            while let Ok(Some(entry)) = dir.next_entry() {
                scanned += 1;
                if scanned > MAX_DIR_SCAN_ENTRIES {
                    truncated = true;
                    break;
                }
                if !entry.is_file {
                    continue;
                }
                if let Some(kind) = classify_exchange_filename(&entry.name) {
                    if seen_per_loc.insert((loc_tag, entry.name.to_ascii_lowercase())) {
                        let display_name = sanitize_text(&entry.name, 48);
                        found.push(ExchangeFile {
                            name: entry.name,
                            display_name,
                            source_label: label,
                            kind,
                            size_bytes: entry.len,
                            location: Some(loc),
                        });
                        if found.len() >= MAX_EXCHANGE_FILES {
                            truncated = true;
                            break 'locs;
                        }
                    }
                }
            }
        }
    }

    #[cfg(not(target_os = "xous"))]
    if found.is_empty() {
        let host_dir = hosted_exchange_dir();
        if let Ok(entries) = std::fs::read_dir(&host_dir) {
            for ent in entries.flatten().take(MAX_DIR_SCAN_ENTRIES) {
                let Ok(meta) = ent.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().into_owned();
                if let Some(kind) = classify_exchange_filename(&name) {
                    if seen_per_loc.insert((2u8, name.to_ascii_lowercase())) {
                        let display_name = sanitize_text(&name, 48);
                        found.push(ExchangeFile {
                            name,
                            display_name,
                            source_label: "Sim",
                            kind,
                            size_bytes: meta.len(),
                            location: None,
                        });
                        if found.len() >= MAX_EXCHANGE_FILES {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
        }
        if !found.is_empty() {
            found.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.source_label.cmp(b.source_label))
            });
            return (found, format!("Sim dir: {}", host_dir.display()));
        }
    }

    found.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.source_label.cmp(b.source_label))
    });
    let hint = if found.is_empty() {
        "Airlock / USB · *.dcrtx, *.dcrmsg, balance.dcr".to_string()
    } else if truncated {
        format!("Showing first {} file(s) on Airlock / USB", found.len())
    } else {
        format!("{} file(s) on Airlock / USB", found.len())
    };
    (found, hint)
}

/// Read an exchange file with a hard byte limit enforced BEFORE loading it all
/// into RAM (using `u64` comparisons to avoid 32-bit ARMv7 truncation).
pub fn read_exchange_file(
    fs_api: &crate::FileSystem,
    name: &str,
    preferred_loc: Option<Location>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if !is_valid_exchange_filename(name) {
        return Err(anyhow!("Invalid filename"));
    }

    let max_u64 = max_bytes as u64;
    let locations: [Location; 2] = match preferred_loc {
        Some(Location::Usb) => [Location::Usb, Location::Airlock],
        _ => [Location::Airlock, Location::Usb],
    };
    let slice: &[Location] = match preferred_loc {
        Some(_) => &locations[..1],
        None => &locations[..],
    };

    for &loc in slice {
        if let Ok(mut file) = fs_api.open_file(name, loc, OpenFlags::READ_ONLY) {
            let mut reserve_hint = 0usize;
            if let Ok(meta) = file.metadata() {
                if meta.size > max_u64 {
                    return Err(anyhow!(
                        "{name} is too large ({} bytes; max {} KiB)",
                        meta.size,
                        max_bytes / 1024
                    ));
                }
                reserve_hint = usize::try_from(meta.size).unwrap_or(max_bytes).min(max_bytes);
            }
            let mut buf = Vec::with_capacity(reserve_hint);
            let cap = max_u64.saturating_add(1);
            std::io::Read::by_ref(&mut file)
                .take(cap)
                .read_to_end(&mut buf)
                .map_err(|e| anyhow!("Failed reading {name}: {e}"))?;
            if buf.len() > max_bytes {
                return Err(anyhow!(
                    "{name} exceeded maximum size ({} KiB)",
                    max_bytes / 1024
                ));
            }
            return Ok(buf);
        }
    }

    #[cfg(not(target_os = "xous"))]
    {
        let path = hosted_exchange_dir().join(name);
        if path.is_file() {
            let meta = std::fs::metadata(&path)?;
            if meta.len() > max_u64 {
                return Err(anyhow!(
                    "{name} is too large ({} bytes; max {} KiB)",
                    meta.len(),
                    max_bytes / 1024
                ));
            }
            let reserve = usize::try_from(meta.len()).unwrap_or(max_bytes).min(max_bytes);
            let mut buf = Vec::with_capacity(reserve);
            let mut f = std::fs::File::open(&path)
                .map_err(|e| anyhow!("Failed reading {name}: {e}"))?;
            std::io::Read::by_ref(&mut f)
                .take(max_u64.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| anyhow!("Failed reading {name}: {e}"))?;
            if buf.len() > max_bytes {
                return Err(anyhow!(
                    "{name} exceeded maximum size ({} KiB)",
                    max_bytes / 1024
                ));
            }
            return Ok(buf);
        }
    }

    Err(anyhow!("Could not open {name} from Airlock or USB"))
}

fn write_atomic_on_location(
    fs_api: &crate::FileSystem,
    loc: Location,
    name: &str,
    data: &[u8],
) -> Result<()> {
    let tmp_name = format!("{name}.tmp");
    let mut tmp_file = fs_api
        .open_file(&tmp_name, loc, OpenFlags::CREATE)
        .map_err(|e| anyhow!("open temp failed: {e:?}"))?;
    if let Err(e) = tmp_file.overwrite(data) {
        drop(tmp_file);
        let _ = fs_api.remove(&tmp_name, loc);
        return Err(anyhow!("write temp failed: {e:?}"));
    }
    if let Err(e) = tmp_file.flush() {
        drop(tmp_file);
        let _ = fs_api.remove(&tmp_name, loc);
        return Err(anyhow!("flush temp failed: {e}"));
    }
    drop(tmp_file);

    if let Err(rename_err) = fs_api.rename(&tmp_name, name, loc) {
        // Some FAT volumes refuse rename-over-existing; remove destination and retry once.
        let _ = fs_api.remove(name, loc);
        if let Err(retry_err) = fs_api.rename(&tmp_name, name, loc) {
            let _ = fs_api.remove(&tmp_name, loc);
            return Err(anyhow!(
                "rename failed ({rename_err:?}; retry: {retry_err:?})"
            ));
        }
    }
    Ok(())
}

/// Write a signed output or account export atomically to `preferred_loc` first
/// (matching the source medium for USB/Airlock inputs), falling back cleanly to
/// the alternate removable medium if open/write/flush/rename fails.
pub fn write_exchange_file(
    fs_api: &crate::FileSystem,
    name: &str,
    preferred_loc: Option<Location>,
    data: &[u8],
) -> Result<String> {
    if !is_valid_exchange_filename(name) {
        return Err(anyhow!("Invalid output filename"));
    }

    let order = match preferred_loc {
        Some(Location::Usb) => [(Location::Usb, "USB"), (Location::Airlock, "Airlock")],
        _ => [(Location::Airlock, "Airlock"), (Location::Usb, "USB")],
    };

    #[cfg(target_os = "xous")]
    let mut last_err = None;
    for (loc, label) in order {
        match write_atomic_on_location(fs_api, loc, name, data) {
            Ok(()) => return Ok(format!("{label}/{name}")),
            Err(e) => {
                log::warn!("write {name} to {label} failed: {e}");
                #[cfg(target_os = "xous")]
                {
                    last_err = Some(format!("{label}: {e}"));
                }
            }
        }
    }

    #[cfg(not(target_os = "xous"))]
    {
        let dir = hosted_exchange_dir();
        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join(format!("{name}.tmp"));
        let dst = dir.join(name);
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, &dst)?;
        Ok(dst.display().to_string())
    }

    #[cfg(target_os = "xous")]
    Err(anyhow!(
        "Could not save {name} to Airlock or USB ({})",
        last_err.unwrap_or_else(|| "no removable media available".to_string())
    ))
}
