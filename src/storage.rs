// SPDX-License-Identifier: ISC

//! Persisted encrypted AppData state and Airlock / USB removable file exchange.
//!
//! - AppData (`Location::AppData`): stores non-secret wallet metadata (named
//!   accounts, active network, last receive index, passive balance snapshots).
//!   Passphrases and private keys are NEVER written to disk.
//! - Exchange (`Location::Airlock` primary, `Location::Usb` fallback): reads
//!   `*.dcrtx`, `*.dcrmsg`, and `balance.dcr` with strict pre-read size caps,
//!   and writes `*-signed.dcrtx`, `*-signed.dcrmsg`, and `*.dcracct`.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use anyhow::{anyhow, Result};
use fs::{Location, OpenFlags};
use passport_decred_core::protocol::{
    sanitize_text, BalancePayload, WalletNetwork, MAX_BALANCE_BYTES, MAX_DCRMSG_BYTES,
    MAX_DCRTX_BYTES,
};
use serde::{Deserialize, Serialize};

const STATE_FILE: &str = "decred_state_v1.json";
const MAX_STATE_BYTES: u64 = 64 * 1024;
const MAX_ACCOUNTS: usize = 32;

/// One named BIP-44 account persisted in AppData.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAccount {
    pub index: u32,
    pub name: String,
    #[serde(default)]
    pub next_receive_index: u32,
    #[serde(default)]
    pub mainnet_fp: Option<String>,
    #[serde(default)]
    pub testnet3_fp: Option<String>,
}

impl StoredAccount {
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
                mainnet_fp: None,
                testnet3_fp: None,
            }],
            balances: BTreeMap::new(),
        }
    }
}

impl PersistedStore {
    pub fn load(fs_api: &crate::FileSystem) -> Self {
        let Ok(bytes) = fs_api.durable_file_read(STATE_FILE, Location::AppData) else {
            return Self::default();
        };
        if bytes.len() as u64 > MAX_STATE_BYTES {
            log::warn!("AppData state file exceeded cap; resetting to default");
            return Self::default();
        }
        let mut store: Self = serde_json::from_slice(&bytes).unwrap_or_default();
        store.ensure_default_account();
        store
    }

    pub fn save(&self, fs_api: &crate::FileSystem) {
        let Ok(bytes) = serde_json::to_vec(self) else {
            return;
        };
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
        self.accounts.push(StoredAccount {
            index: next_idx,
            name,
            next_receive_index: 0,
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
    pub name: String,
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

pub fn classify_exchange_filename(name: &str) -> Option<ExchangeKind> {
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

/// Safe filename sanitizer for files written to Airlock/USB.
pub fn safe_signed_output_name(input_name: Option<&str>, ext: &str) -> String {
    let stem = input_name
        .and_then(|n| n.rsplit('/').next())
        .and_then(|n| n.strip_suffix(ext))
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
/// Airlock (primary) and USB (fallback). On hosted simulator builds, also checks
/// `$PASSPORT_DECRED_EXCHANGE_DIR` if Airlock/USB has no entries.
pub fn list_exchange_files(fs_api: &crate::FileSystem) -> (Vec<ExchangeFile>, String) {
    let mut found = Vec::new();

    for (loc, _label) in [(Location::Airlock, "Airlock"), (Location::Usb, "USB")] {
        if let Ok(dir) = fs_api.open_dir("", loc) {
            while let Ok(Some(entry)) = dir.next_entry() {
                if !entry.is_file {
                    continue;
                }
                if let Some(kind) = classify_exchange_filename(&entry.name) {
                    if !found.iter().any(|f: &ExchangeFile| f.name == entry.name) {
                        found.push(ExchangeFile {
                            name: entry.name,
                            kind,
                            size_bytes: entry.len,
                            location: Some(loc),
                        });
                    }
                }
            }
        }
    }

    #[cfg(not(target_os = "xous"))]
    if found.is_empty() {
        let host_dir = hosted_exchange_dir();
        if let Ok(entries) = std::fs::read_dir(&host_dir) {
            for ent in entries.flatten() {
                let Ok(meta) = ent.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().into_owned();
                if let Some(kind) = classify_exchange_filename(&name) {
                    found.push(ExchangeFile {
                        name,
                        kind,
                        size_bytes: meta.len(),
                        location: None,
                    });
                }
            }
        }
        if !found.is_empty() {
            found.sort_by(|a, b| a.name.cmp(&b.name));
            return (found, format!("Sim dir: {}", host_dir.display()));
        }
    }

    found.sort_by(|a, b| a.name.cmp(&b.name));
    let hint = if found.is_empty() {
        "Airlock / USB · *.dcrtx, *.dcrmsg, balance.dcr".to_string()
    } else {
        format!("{} file(s) on Airlock / USB", found.len())
    };
    (found, hint)
}

/// Read an exchange file with a hard byte limit enforced BEFORE loading it all
/// into RAM.
pub fn read_exchange_file(
    fs_api: &crate::FileSystem,
    name: &str,
    preferred_loc: Option<Location>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(anyhow!("Invalid filename"));
    }

    let locations: Vec<Location> = match preferred_loc {
        Some(loc) => vec![loc],
        None => vec![Location::Airlock, Location::Usb],
    };

    for loc in locations {
        if let Ok(mut file) = fs_api.open_file(name, loc, OpenFlags::READ_ONLY) {
            if let Ok(meta) = file.metadata() {
                if meta.size as usize > max_bytes {
                    return Err(anyhow!(
                        "{name} is too large ({} bytes; max {} KiB)",
                        meta.size,
                        max_bytes / 1024
                    ));
                }
            }
            let mut buf = Vec::new();
            let cap = (max_bytes as u64).saturating_add(1);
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
            if meta.len() as usize > max_bytes {
                return Err(anyhow!(
                    "{name} is too large ({} bytes; max {} KiB)",
                    meta.len(),
                    max_bytes / 1024
                ));
            }
            return std::fs::read(&path).map_err(|e| anyhow!("Failed reading {name}: {e}"));
        }
    }

    Err(anyhow!("Could not open {name} from Airlock or USB"))
}

/// Write a signed output or account export to Airlock (primary), falling back
/// to USB (and hosted exchange dir on simulator). Truncates cleanly so stale
/// trailing bytes from any older file can never corrupt the output.
pub fn write_exchange_file(fs_api: &crate::FileSystem, name: &str, data: &[u8]) -> Result<String> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(anyhow!("Invalid output filename"));
    }

    for (loc, label) in [(Location::Airlock, "Airlock"), (Location::Usb, "USB")] {
        if let Ok(mut file) = fs_api.open_file(name, loc, OpenFlags::CREATE) {
            file.overwrite(data)
                .map_err(|e| anyhow!("Failed writing {name} to {label}: {e:?}"))?;
            file.flush()
                .map_err(|e| anyhow!("Failed flushing {name} on {label}: {e}"))?;
            return Ok(format!("{label}/{name}"));
        }
    }

    #[cfg(not(target_os = "xous"))]
    {
        let dir = hosted_exchange_dir();
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(name);
        std::fs::write(&path, data)?;
        Ok(path.display().to_string())
    }

    #[cfg(target_os = "xous")]
    Err(anyhow!(
        "Airlock and USB are unavailable — enable Airlock or connect USB storage"
    ))
}
