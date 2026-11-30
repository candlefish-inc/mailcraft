// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unit tests for `FileSecretStore`.

use crate::file_store::{FileSecretStore, lookup_account_secret};
use crate::{SecretError, SecretStore, legacy_secret_key, secret_key};
use mailcraft_model::{Account, AccountKind, Security, Server};

#[test]
fn round_trips_secrets_with_private_permissions_and_refuses_loose_modes_or_symlinks() {
    let dir = std::env::temp_dir().join(format!("mailcraft-file-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("nested/credentials.json");
    let store = FileSecretStore::new(path.clone());

    assert_eq!(store.get("refresh:ada@example.org"), None);
    let acct = Account {
        email: "ada@example.org".into(),
        kind: AccountKind::Imap,
        incoming: Some(Server { host: "imap.example.org".into(), port: 993, security: Security::Tls }),
        outgoing: Some(Server { host: "smtp.example.org".into(), port: 465, security: Security::Tls }),
        ..Default::default()
    };
    let bound = secret_key("refresh", &acct);
    store.set(&bound, "tok-1").unwrap();
    assert_eq!(lookup_account_secret(&store, "refresh", &acct).as_deref(), Some("tok-1"));

    store.remove(&bound).unwrap();
    assert_eq!(lookup_account_secret(&store, "refresh", &acct), None);
    let legacy = legacy_secret_key("password", &acct.email);
    store.set(&legacy, "app-pw-1").unwrap();
    assert_eq!(lookup_account_secret(&store, "password", &acct).as_deref(), Some("app-pw-1"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "credentials file must be written mode 0600");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(store.read(&legacy), Err(SecretError::Refused));
        assert_eq!(store.set(&legacy, "other"), Err(SecretError::Refused));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(store.read(&legacy), Ok(Some("app-pw-1".into())));

        let link = dir.join("nested/link.json");
        symlink(&path, &link).unwrap();
        let linked = FileSecretStore::new(link);
        assert_eq!(linked.read(&legacy), Err(SecretError::Refused));
        assert_eq!(linked.set(&legacy, "other"), Err(SecretError::Refused));
    }

    let _ = std::fs::remove_dir_all(&dir);
}
