// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `[Gmail]/All Mail` archive visibility (`Account::show_gmail_all_mail`).

use std::sync::atomic::AtomicBool;

use mailcraft_model::sync::{FolderState, SyncRequest, SyncResult};
use mailcraft_model::{Account, AccountKind, FolderKind, Security, Server};
use mailcraft_proto::imap::Mailbox as ImapMailbox;

use crate::fake::{Fake, FakeMailbox, FakeMessage, ImapWorld};
use crate::kinds;
use crate::sync::{Host, Limits, sync_as};

const TEST_PW: &str = "test-imap-pw";

fn eml(subject: &str) -> Vec<u8> {
    format!(
        "From: Bob <bob@example.org>\r\nTo: Ada <ada@example.org>\r\nSubject: {subject}\r\nDate: Tue, 01 Jul 2003 10:52:37 +0200\r\n\
         Message-ID: <{}@example.org>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBody of {subject}.\r\n",
        subject.to_lowercase().replace(' ', "-")
    )
    .into_bytes()
}

fn msg(uid: u32, subject: &str) -> FakeMessage {
    FakeMessage { uid, flags: "\\Seen".into(), internal_date: " 1-Jul-2003 09:52:37 +0000".into(), body: eml(subject), claimed_size: None }
}

fn mb(raw: &str, flags: &str, uid_validity: u32, messages: Vec<FakeMessage>) -> FakeMailbox {
    FakeMailbox { raw: raw.into(), flags: flags.into(), uid_validity, messages, refuse_open: false, next_uid: 0 }
}

fn run_gmail_sync(request: &SyncRequest) -> SyncResult {
    let mut whole = SyncResult::default();
    let host = Host { files_sent: true, microsoft: false, gmail: true };
    sync_as(request, Limits::kept_whole(), host, &AtomicBool::new(false), &mut |piece| whole.absorb(piece));
    for f in &mut whole.folders {
        f.new.sort_by_key(|m| m.uid);
    }
    whole
}

#[test]
fn plan_with_all_mail_maps_all_flag_to_archive_only_when_enabled() {
    let mbs = vec![
        ImapMailbox { name: "INBOX".into(), raw: "INBOX".into(), delimiter: Some('/'), flags: Vec::new() },
        ImapMailbox { name: "[Gmail]/All Mail".into(), raw: "[Gmail]/All Mail".into(), delimiter: Some('/'), flags: vec!["\\All".into()] },
        ImapMailbox { name: "Archive".into(), raw: "Archive".into(), delimiter: Some('/'), flags: Vec::new() },
    ];
    let default_plan = kinds::plan(&mbs, &[]);
    assert!(default_plan.iter().all(|(m, _)| m.name != "[Gmail]/All Mail"));

    let enabled_plan = kinds::plan_with(&mbs, &[], true);
    assert!(enabled_plan.iter().any(|(m, k)| m.name == "[Gmail]/All Mail" && *k == FolderKind::Archive));
    // Custom "Archive" label stays Custom while `[Gmail]/All Mail` takes FolderKind::Archive.
    assert!(enabled_plan.iter().any(|(m, k)| m.name == "Archive" && *k == FolderKind::Custom));

    // If a server already has an explicit `\Archive` mailbox, `\All` is not duplicated as Custom.
    let with_rfc_archive = vec![
        ImapMailbox { name: "INBOX".into(), raw: "INBOX".into(), delimiter: Some('/'), flags: Vec::new() },
        ImapMailbox { name: "Archives".into(), raw: "Archives".into(), delimiter: Some('/'), flags: vec!["\\Archive".into()] },
        ImapMailbox { name: "[Gmail]/All Mail".into(), raw: "[Gmail]/All Mail".into(), delimiter: Some('/'), flags: vec!["\\All".into()] },
    ];
    let guarded = kinds::plan_with(&with_rfc_archive, &[], true);
    assert!(guarded.iter().any(|(m, k)| m.name == "Archives" && *k == FolderKind::Archive));
    assert!(guarded.iter().all(|(m, _)| m.name != "[Gmail]/All Mail"));
}

#[test]
fn gmail_all_mail_syncs_only_archived_messages_and_tracks_retroactive_archive_and_unarchive() {
    let inbox_msgs = vec![msg(1, "Still in inbox"), msg(2, "Will archive later")];
    let all_msgs = vec![
        msg(1, "Still in inbox"),
        msg(2, "Will archive later"),
        msg(3, "Sent copy"),
        msg(4, "Already archived"),
    ];
    let imap = Fake::imap(ImapWorld {
        user: "ada".into(),
        password: TEST_PW.into(),
        mailboxes: vec![
            mb("INBOX", "\\HasNoChildren", 11, inbox_msgs),
            mb("[Gmail]/All Mail", "\\HasNoChildren \\All", 51, all_msgs),
            mb("[Gmail]/Sent Mail", "\\HasNoChildren \\Sent", 21, vec![msg(3, "Sent copy")]),
        ],
        gmail: true,
        gmail_labels: vec![
            ("[Gmail]/All Mail".into(), 1, "\\Inbox".into()),
            ("[Gmail]/All Mail".into(), 2, "\\Inbox".into()),
            ("[Gmail]/All Mail".into(), 3, "\\Sent".into()),
            ("[Gmail]/All Mail".into(), 4, "\"Receipts\"".into()),
        ],
        can_move: true,
        uidplus: true,
        ..Default::default()
    });

    let account = Account {
        id: 1,
        email: "ada@gmail.com".into(),
        username: "ada".into(),
        kind: AccountKind::Imap,
        incoming: Some(Server { host: "127.0.0.1".into(), port: imap.port, security: Security::None }),
        show_gmail_all_mail: true,
        ..Default::default()
    };

    let req1 = SyncRequest {
        account: account.clone(),
        password: TEST_PW.into(),
        folders: vec![
            FolderState { id: 10, kind: FolderKind::Inbox, ..Default::default() },
            FolderState { id: 11, kind: FolderKind::Archive, ..Default::default() },
            FolderState { id: 12, kind: FolderKind::Sent, ..Default::default() },
        ],
        ..Default::default()
    };
    let res1 = run_gmail_sync(&req1);
    assert!(res1.errors.is_empty(), "errors: {:?}", res1.errors);
    let arch1 = res1.folders.iter().find(|f| f.kind == FolderKind::Archive).expect("Archive delta");
    assert_eq!(arch1.remote, "[Gmail]/All Mail");
    let arch1_uids: Vec<u32> = arch1.new.iter().map(|m| m.uid).collect();
    // Only UID 4 is archived; UIDs 1, 2 (\Inbox) and UID 3 (\Sent) are excluded!
    assert_eq!(arch1_uids, vec![4]);
    assert_eq!(arch1.uid_seen, 4);

    // Simulate archiving UID 2 (< uid_seen = 4!) externally in Gmail web / Shortwave:
    // its `\Inbox` label disappears from `X-GM-LABELS` without changing `[Gmail]/All Mail` UIDNEXT.
    {
        let mut w = imap.world();
        w.gmail_labels.retain(|(m, u, _)| !(m == "[Gmail]/All Mail" && *u == 2));
        if let Some(inb) = w.mailboxes.iter_mut().find(|m| m.raw == "INBOX") {
            inb.messages.retain(|m| m.uid != 2);
        }
    }

    let req2 = SyncRequest {
        account: account.clone(),
        password: TEST_PW.into(),
        folders: vec![
            FolderState {
                id: 10,
                remote: "INBOX".into(),
                kind: FolderKind::Inbox,
                uid_validity: 11,
                uid_seen: 2,
                known_uids: vec![1, 2],
                ..Default::default()
            },
            FolderState {
                id: 11,
                remote: "[Gmail]/All Mail".into(),
                kind: FolderKind::Archive,
                uid_validity: 51,
                uid_seen: 4,
                known_uids: vec![4],
                status: arch1.status,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let res2 = run_gmail_sync(&req2);
    assert!(res2.errors.is_empty(), "errors: {:?}", res2.errors);
    let arch2 = res2.folders.iter().find(|f| f.kind == FolderKind::Archive).expect("Archive delta on retroactive archive");
    let arch2_uids: Vec<u32> = arch2.new.iter().map(|m| m.uid).collect();
    assert_eq!(arch2_uids, vec![2], "older UID 2 newly archived externally must be fetched into Archive");

    // Simulate moving UID 2 back to INBOX externally (`+\Inbox`): it must leave Archive!
    {
        let mut w = imap.world();
        w.gmail_labels.push(("[Gmail]/All Mail".into(), 2, "\\Inbox".into()));
    }
    let req3 = SyncRequest {
        account,
        password: TEST_PW.into(),
        folders: vec![FolderState {
            id: 11,
            remote: "[Gmail]/All Mail".into(),
            kind: FolderKind::Archive,
            uid_validity: 51,
            uid_seen: 4,
            known_uids: vec![2, 4],
            status: arch2.status,
            ..Default::default()
        }],
        ..Default::default()
    };
    let res3 = run_gmail_sync(&req3);
    let arch3 = res3.folders.iter().find(|f| f.kind == FolderKind::Archive).expect("Archive delta on unarchive");
    assert_eq!(arch3.removed, vec![2], "unarchived UID 2 must be removed from Archive");
}
