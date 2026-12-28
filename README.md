# Decred for Foundation Passport Prime

Standalone air-gapped Decred (DCR) hardware wallet application built with the
[Foundation KeyOS SDK](https://github.com/Foundation-Devices/KeyOS) for
**Passport Prime** (KeyOS 1.4.0+), designed to pair cleanly with
[Decred Koban](https://koban.dcr.pw/) over air-gapped QR codes (animated UR)
and Airlock / USB files.

## Features

- **Stock Passport Prime firmware:** Packaged as a standalone third-party KeyOS
  SDK application (`app_ui2!`, `@ui` widgets, least-privilege third-party
  permissions) — no custom KeyOS firmware fork required.
- **Deterministic key derivation (`GetAppSeed`):** Uses KeyOS's hardware-backed
  `os/security::GetAppSeed` (in KeyOS 1.4.x computed as
  `HMAC-SHA256(key = APP_ID, msg = master_entropy)`), treated as 256-bit
  BIP-39 entropy with optional session-only BIP-39 passphrases, derived via
  [`dcr-rs`](https://crates.io/crates/dcr-rs) with dcrd-compatible hardened
  BIP-32 (`m/44'/42'/account'` on Mainnet, `m/44'/1'/account'` on Testnet3).
  - **Backup & Recovery:** Backing up your Passport Prime master seed (or Magic
    Backup) deterministically backs up your Decred keys on KeyOS 1.4.x. Decred
    Koban includes a matching **Recover from Passport Prime Master Seed** option
    implementing the KeyOS 1.4.x `HMAC-SHA256` formula. Note that per
    Foundation's KeyOS SDK guide, this `GetAppSeed` formula reflects current
    KeyOS 1.4.x behavior rather than a formally committed public API — verify
    compatibility across major KeyOS firmware upgrades if relying on external
    recovery.
- **Mainnet & Testnet3:** Switch cleanly between Mainnet and Testnet3 (with a
  persistent amber warning banner whenever Testnet3 is active).
- **Trustless transaction signing (`dcr-rs` airgap v3):**
  - Verifies every input's amount and script against the `BLAKE-256` hash of
    its funding transaction prefix (`prev_tx_prefix`), preventing input-amount
    understatement attacks.
  - Re-derives every input key and every change output from the device's own
    account key (`ScriptMismatch` refuses tampered packages).
  - Displays per-recipient 5-character address verification groups, `OP_RETURN`
    data outputs (printable ASCII or hex, refusing `>0` DCR coin burns),
    explicit warnings for any non-standard script outputs, verified change,
    network fee with high-fee acknowledgment gate, and lock-time/expiry notices.
  - Requires explicit slide-to-confirm release (aborting cancelled gestures)
    before deriving signing private keys or producing any transaction/message
    signature. (Neutered account public keys are derived earlier via
    `GetAppSeed` for review, receive, pairing, and passphrase fingerprint
    preview.)
- **Air-gapped message signing:** Signs Decred messages (`dcr-sign-message` ->
  `dcr-signature`, 65-byte compact recoverable ECDSA over BLAKE-256,
  compatible with `dcrd`, `dcrwallet`, Decrediton, and Decred Koban).
- **Dual air-gap transports:**
  - **QR / Animated UR:** `UR:DCR-ACCOUNT`, `UR:DCR-SIGN-REQUEST`,
    `UR:DCR-SIGNED-TX`, `UR:DCR-SIGN-MESSAGE`, `UR:DCR-SIGNATURE`,
    `UR:DCR-BALANCE` (including universal launcher QR scan routing).
  - **Airlock / USB Files:** `*.dcracct`, `*.dcrtx` / `*-signed.dcrtx`,
    `*.dcrmsg` / `*-signed.dcrmsg`, and `balance.dcr`.
- **Multi-account & session-only hidden wallets:** Create named BIP-44
  accounts, batch-export `.dcracct` files, and open passphrase-protected hidden
  wallets with fingerprint verification and zero disk trace.
- **Companion balance display:** Strictly sanitized, passive balance import from
  Decred Koban (`balance.dcr` or `UR:DCR-BALANCE/...`). A balance that carries
  the optional `next_index=<n>` line also moves the Receive screen of the
  account its `account_fp` names to address `#n`, so device and companion show
  the same next address.

## Permanent App Identity

```text
app-id = 0x4465637265642050617373706f727400  ("Decred Passport\0")
```

KeyOS binds `GetAppSeed` to `app-id`. **Never change `app-id`** after users
hold funds — rotating it rotates every derived key.

## Development

Requires the [Foundation SDK](https://docs.foundation.xyz/) (v1.1.0+):

```sh
foundation develop
foundation doctor

# Run pure-Rust protocol & cryptographic tests
cargo test --lib

# Preview Slint UI
foundation preview ui/app.slint

# Run in the hosted KeyOS simulator
foundation sim

# Build & sign for Passport Prime hardware (requires a publisher cert;
# CC_armv7a_unknown_xous_elf is needed by secp256k1-sys's C cross-build)
CC_armv7a_unknown_xous_elf=arm-none-eabi-gcc foundation build --release
CC_armv7a_unknown_xous_elf=arm-none-eabi-gcc foundation pack --release
```

## License

ISC.
