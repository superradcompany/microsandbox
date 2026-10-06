use crate::app::{App, Dialog, Message, Page};
use crate::domain::{Network, Status};

fn send(app: &mut App, message: Message) {
    let _ = app.update(message);
}

#[test]
fn paused_memory_stays_reserved_and_stopped_memory_can_be_reused() {
    let (mut app, _) = App::new();
    let reserved = app.allocated();
    send(&mut app, Message::Pause);
    assert_eq!(app.sandbox().status, Status::Paused);
    assert_eq!(app.allocated(), reserved);

    send(&mut app, Message::Stop);
    assert_eq!(app.allocated(), reserved - app.sandbox().memory);
    send(&mut app, Message::Start);
    assert_eq!(app.sandbox().status, Status::Running);
    assert_eq!(app.allocated(), reserved);

    app.boxes[2].status = Status::Running;
    app.boxes[2].memory = 6144;
    send(&mut app, Message::Stop);
    send(&mut app, Message::Start);
    assert_eq!(app.sandbox().status, Status::Stopped);
    assert!(!app.notice.is_empty());
}

#[test]
fn creation_validates_before_adding_and_selecting_a_sandbox() {
    let (mut app, _) = App::new();
    let count = app.boxes.len();
    send(&mut app, Message::Show(Dialog::Recipe));
    send(&mut app, Message::Show(Dialog::Configure));
    send(&mut app, Message::Name("research-agent".into()));
    send(&mut app, Message::Apply);
    assert_eq!(app.boxes.len(), count);
    assert_eq!(app.dialog, Some(Dialog::Configure));
    assert!(!app.error.is_empty());

    send(&mut app, Message::Name("new-experiment".into()));
    send(&mut app, Message::Network(Network::Selected));
    send(&mut app, Message::Domains("example.com".into()));
    send(&mut app, Message::Apply);
    assert_eq!(app.boxes.len(), count + 1);
    assert_eq!(app.sandbox().name, "new-experiment");
    assert_eq!(app.sandbox().domains, ["example.com"]);
    assert_eq!(app.sandbox().status, Status::Running);
    assert_eq!(app.page, Page::Overview);
    assert_eq!(app.dialog, None);
}

#[test]
fn restore_uses_saved_files_and_does_not_inherit_host_access() {
    let (mut app, _) = App::new();
    let files = app.sandbox().files.clone();
    send(&mut app, Message::Show(Dialog::Save));
    send(&mut app, Message::Name("Before changes".into()));
    send(&mut app, Message::Apply);
    app.boxes[0].files[0].1 = "changed".into();
    app.boxes[0].ports.push("8080".into());
    app.boxes[0].shared = true;

    send(&mut app, Message::Show(Dialog::Restore(0)));
    send(&mut app, Message::Name("restored-copy".into()));
    send(&mut app, Message::Apply);
    assert_eq!(app.sandbox().files, files);
    assert_eq!(app.boxes[0].files[0].1, "changed");
    assert!(app.sandbox().ports.is_empty());
    assert!(!app.sandbox().shared);
    assert!(!app.sandbox().secret);
    assert!(app.sandbox().checkpoints.is_empty());
}

#[test]
fn invalid_access_edit_leaves_existing_permissions_intact() {
    let (mut app, _) = App::new();
    let domains = app.sandbox().domains.clone();
    send(&mut app, Message::Show(Dialog::EditAccess));
    send(&mut app, Message::Domains("https://example.com".into()));
    send(&mut app, Message::Secret(false));
    send(&mut app, Message::Apply);
    assert_eq!(app.sandbox().domains, domains);
    assert!(app.sandbox().secret);
    assert_eq!(app.dialog, Some(Dialog::EditAccess));

    send(
        &mut app,
        Message::Domains("api.example.com, files.example.com".into()),
    );
    send(&mut app, Message::Apply);
    assert_eq!(
        app.sandbox().domains,
        ["api.example.com", "files.example.com"]
    );
    assert!(!app.sandbox().secret);
    assert_eq!(app.dialog, None);
}

#[test]
fn new_files_appear_in_the_preview_console_and_clear_removes_output() {
    let (mut app, _) = App::new();
    send(&mut app, Message::Show(Dialog::NewFile));
    send(&mut app, Message::Name("notes.md".into()));
    send(&mut app, Message::Apply);
    send(&mut app, Message::Command("ls".into()));
    send(&mut app, Message::Run);
    assert!(app.sandbox().output.last().unwrap().contains("notes.md"));
    assert!(app.command.is_empty());

    send(&mut app, Message::Command("clear".into()));
    send(&mut app, Message::Run);
    assert!(app.sandbox().output.is_empty());
}
