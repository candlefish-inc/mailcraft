// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Apple Event `kAEGetURL` (`Event::OpenUrl`) delivery into `MailApp::open_from_system`.

use fmv_macos_events::{Event, Inbox};
use mailcraft_engine::Session;
use mailcraft_model::Mailbox;
use mailcraft_ui_egui::{MailApp, Services};

use super::poll;

#[test]
fn get_url_apple_event_opens_mailto_compose() {
    let mut app = MailApp::new(Session::at(Mailbox::with_local_account("Ada", "ada@example.org"), 1_791_993_600, 0), Services::default());
    app.autosave = false;
    let inbox = Inbox::default();
    inbox.push(Event::OpenUrl("mailto:avery@example.org?subject=Quarterly%20Update&body=Ready%20for%20review".into()));

    let ctx = egui::Context::default();
    poll(&inbox, &mut app, &ctx);

    let draft = app
        .session
        .compose
        .as_ref()
        .or_else(|| app.session.composing.first())
        .expect("compose draft opened from mailto Apple Event");
    assert_eq!(draft.subject, "Quarterly Update");
    assert!(draft.to.contains("avery@example.org"), "unexpected to: {:?}", draft.to);
    let body_dbg = format!("{:?}", draft.body.text());
    assert!(body_dbg.contains("Ready for review"), "unexpected body: {body_dbg}");
}
