// SPDX-License-Identifier: ISC

//! Multi-account management and batch `.dcracct` export to Airlock.

use passport_decred_core::protocol::{
    format_fingerprint, AccountExportItem, AccountExportPackage,
};
use slint_keyos_platform::slint::{ComponentHandle, ModelRc, VecModel};
use slint_keyos_platform::StoredValue;

use crate::keys::load_master_key;
use crate::state::AppState;
use crate::storage::write_exchange_file;
use crate::{AccountItem, AccountsState, Navigate};

pub fn init(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let acc = ui.global::<AccountsState>();

    acc.on_select_account({
        move |idx| {
            if let Ok(acct_idx) = u32::try_from(idx) {
                {
                    let mut s = state.borrow_mut();
                    s.store.active_account = acct_idx;
                    s.store.save(&s.fs);
                    s.haptics.click();
                }
                refresh(state);
                crate::home::go_home(state);
            }
        }
    });

    acc.on_create_account({
        move |raw_name| {
            let res = {
                let mut s = state.borrow_mut();
                match s.store.add_account(raw_name.as_str()) {
                    Ok(new_idx) => {
                        s.store.active_account = new_idx;
                        s.store.save(&s.fs);
                        s.haptics.double_click();
                        Ok(new_idx)
                    }
                    Err(e) => {
                        s.haptics.strong_click();
                        Err(e)
                    }
                }
            };
            let ui = state.borrow().ui();
            let acc = ui.global::<AccountsState>();
            match res {
                Ok(idx) => {
                    acc.set_new_account_name("".into());
                    acc.set_status_is_error(false);
                    acc.set_status_message(format!("Created account #{idx}").into());
                    refresh(state);
                    crate::home::refresh_home(state);
                }
                Err(e) => {
                    acc.set_status_is_error(true);
                    acc.set_status_message(e.to_string().into());
                }
            }
        }
    });

    acc.on_export_all_to_airlock({
        move || {
            if let Err(e) = export_all_accounts(state) {
                let ui = state.borrow().ui();
                let acc = ui.global::<AccountsState>();
                acc.set_status_is_error(true);
                acc.set_status_message(e.to_string().into());
                state.borrow().haptics.strong_click();
            }
        }
    });
}

pub fn open(state: StoredValue<AppState>) {
    let ui = state.borrow().ui();
    let acc = ui.global::<AccountsState>();
    acc.set_status_message("".into());
    acc.set_status_is_error(false);
    refresh(state);
    ui.global::<Navigate>().invoke_accounts(Default::default());
}

pub fn refresh(state: StoredValue<AppState>) {
    let (ui, rows) = {
        let s = state.borrow();
        let net = s.network();
        let active = s.active_account();
        let rows: Vec<AccountItem> = s
            .store
            .accounts
            .iter()
            .map(|a| AccountItem {
                index: a.index as i32,
                name: a.name.clone().into(),
                path: net.account_path_string(a.index).into(),
                fingerprint: s.cached_fingerprint(net, a.index).unwrap_or_default().into(),
                active: a.index == active,
            })
            .collect();
        (s.ui(), rows)
    };
    ui.global::<AccountsState>()
        .set_accounts(ModelRc::new(VecModel::from(rows)));
}

fn export_all_accounts(state: StoredValue<AppState>) -> anyhow::Result<()> {
    let (ui, saved_path, count) = {
        let mut s = state.borrow_mut();
        let net = s.network();
        let pass_active = s.is_passphrase_active();
        // Load master key once to derive every named account in a single SE call.
        let master = load_master_key(&s.security, s.passphrase(), net)?;
        let mut items = Vec::with_capacity(s.store.accounts.len());
        let mut fp_updates = Vec::new();
        for a in &s.store.accounts {
            let acct_priv = master.account_key(&s.secp, a.index)?;
            let xpub = acct_priv.neuter(&s.secp);
            let fp = format_fingerprint(xpub.fingerprint());
            if !pass_active {
                fp_updates.push((a.index, fp.clone()));
            }
            items.push(AccountExportItem {
                index: a.index,
                name: a.name.clone(),
                path: net.account_path_string(a.index),
                xpub: xpub.to_base58(),
                fingerprint: fp,
            });
        }
        drop(master);

        if !fp_updates.is_empty() {
            for (idx, fp) in fp_updates {
                if let Some(acct) = s.store.account_mut(idx) {
                    acct.set_fingerprint_for(net, fp);
                }
            }
            s.store.save(&s.fs);
        }

        let count = items.len();
        let pkg = AccountExportPackage::new(net, pass_active, items);
        let json = pkg.to_json_pretty()?;
        let filename = format!("passport-decred-{}-accounts.dcracct", net.wire_name());
        let saved = write_exchange_file(&s.fs, &filename, json.as_bytes())?;
        s.haptics.double_click();
        (s.ui(), saved, count)
    };

    refresh(state);
    crate::home::refresh_home(state);
    let acc = ui.global::<AccountsState>();
    acc.set_status_is_error(false);
    acc.set_status_message(format!("Exported {count} account(s) to {saved_path}").into());
    Ok(())
}
