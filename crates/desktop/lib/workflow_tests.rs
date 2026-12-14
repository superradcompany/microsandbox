use crate::app::{App, Dialog, Message, Page};
use crate::domain::{Network, Status};

fn send(app: &mut App, message: Message) {
    let _ = app.update(message);
}

#[test]
fn paused_memory_stays_reserved_and_stopped_memory_can_be_reused() {
    let (mut app, _) = App::session(true);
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
    let (mut app, _) = App::session(true);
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
    let (mut app, _) = App::session(true);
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
    let (mut app, _) = App::session(true);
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
    let (mut app, _) = App::session(true);
    let files = app.sandbox().files.clone();
    send(&mut app, Message::Show(Dialog::NewFile));

    for filename in [".", "..", "../outside.txt", "main.py"] {
        send(&mut app, Message::Name(filename.into()));
        send(&mut app, Message::Apply);
        assert_eq!(app.dialog, Some(Dialog::NewFile));
        assert!(!app.error.is_empty());
        assert_eq!(app.sandbox().files, files);
    }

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

#[test]
fn disconnected_live_session_cannot_create_sample_sandboxes_or_open_empty_details() {
    let (mut app, _) = App::session(false);
    send(
        &mut app,
        Message::Connected(Err("Runtime unavailable".into())),
    );
    send(&mut app, Message::Page(Page::Terminal));
    assert_eq!(app.page, Page::Sandboxes);

    send(&mut app, Message::Show(Dialog::Recipe));
    send(&mut app, Message::Show(Dialog::Configure));
    send(&mut app, Message::Name("real-work".into()));
    send(&mut app, Message::Apply);
    assert!(app.boxes.is_empty());
    assert_eq!(app.dialog, Some(Dialog::Configure));
    assert!(app.error.contains("Runtime unavailable"));
}

/// Deliver runtime observations through the same message boundary as the background task.
fn observation(app: &App) -> crate::runtime::Outcome {
    crate::runtime::Outcome {
        boxes: app.boxes.clone(),
        images: vec![],
        volumes: vec![],
        selected: None,
        files: None,
        text: None,
        output: None,
        activity: None,
    }
}

#[test]
fn background_state_changes_preserve_editor_drafts_and_block_stopped_guest_actions() {
    let (mut app, _) = App::session(true);
    app.preview = false;
    app.page = Page::Files;
    app.dialog = Some(Dialog::File(0));
    app.editor = iced::widget::text_editor::Content::with_text("unsaved work");
    app.command = "echo stale".into();
    let transcript = app.sandbox().output.clone();
    let mut stopped = observation(&app);
    stopped.boxes[0].status = Status::Stopped;
    // Catalog order may change without changing the selected sandbox.
    stopped.boxes.reverse();
    send(&mut app, Message::Polled(0, Box::new(Ok(stopped))));

    assert_eq!(app.sandbox().name, "research-agent");
    assert_eq!(app.sandbox().status, Status::Stopped);
    assert_eq!(app.page, Page::Files);
    assert_eq!(app.dialog, Some(Dialog::File(0)));
    assert!(app.editor.text().contains("unsaved work"));
    assert!(app.command.is_empty());
    send(&mut app, Message::Apply);
    assert!(app.error.contains("Start or resume"));
    assert_eq!(app.dialog, Some(Dialog::File(0)));
    app.command = "must not run".into();
    send(&mut app, Message::Run);
    assert_eq!(app.sandbox().output, transcript);
}

#[test]
fn late_reads_cannot_undo_a_completed_stop_and_connection_failures_disable_guest_actions() {
    let (mut app, _) = App::session(true);
    app.preview = false;
    let running = observation(&app);
    let mut stopped = running.clone();
    stopped.boxes[0].status = Status::Stopped;
    send(&mut app, Message::Completed(Box::new(Ok(stopped))));
    send(&mut app, Message::Polled(0, Box::new(Ok(running.clone()))));
    assert_eq!(app.sandbox().status, Status::Stopped);

    let generation = app.catalog_generation;
    send(
        &mut app,
        Message::Polled(generation, Box::new(Ok(running.clone()))),
    );
    send(
        &mut app,
        Message::Polled(generation, Box::new(Err("Disconnected".into()))),
    );
    app.command = "must not run".into();
    let transcript = app.sandbox().output.clone();
    send(&mut app, Message::Run);
    assert_eq!(app.sandbox().output, transcript);
    assert_eq!(app.catalog_error.as_deref(), Some("Disconnected"));

    // Polling must still reconcile an external stop while a foreground request is pending.
    app.busy = true;
    let mut stopped = running;
    stopped.boxes[0].status = Status::Stopped;
    send(&mut app, Message::Polled(generation, Box::new(Ok(stopped))));
    assert_eq!(app.sandbox().status, Status::Stopped);
    assert!(app.catalog_error.is_none());
    assert!(app.busy);
}

#[test]
fn volume_navigation_discards_late_content_after_leaving_or_switching_folders() {
    use crate::domain::{VolumeContents, VolumeTarget};

    let (mut app, _) = App::session(true);
    send(&mut app, Message::OpenVolume("package-cache".into()));
    assert_eq!(app.page, Page::Volumes);
    assert!(app.dialog.is_none());
    let root_generation = app.volume_generation;
    send(
        &mut app,
        Message::BrowseVolume(VolumeTarget::Folder("/pip".into())),
    );
    send(
        &mut app,
        Message::VolumeLoaded(root_generation, Ok(VolumeContents::Text("stale".into()))),
    );
    let browser = app.volume_browser.as_ref().unwrap();
    assert_eq!(browser.target.path(), "/pip");
    assert!(
        matches!(&browser.contents, Some(VolumeContents::Folder(entries)) if entries.is_empty())
    );

    let folder_generation = app.volume_generation;
    send(&mut app, Message::Page(Page::Volumes));
    send(
        &mut app,
        Message::VolumeLoaded(folder_generation, Ok(VolumeContents::Text("stale".into()))),
    );
    assert!(app.volume_browser.is_none());
    send(&mut app, Message::OpenVolume("package-cache".into()));
    send(
        &mut app,
        Message::VolumeLoaded(folder_generation, Err("old error".into())),
    );
    assert!(app.volume_browser.as_ref().unwrap().error.is_none());
}

#[test]
fn volume_file_previews_allow_selection_but_never_edit_the_loaded_file() {
    use crate::domain::VolumeTarget;
    use iced::widget::text_editor::{Action, Edit};

    let (mut app, _) = App::session(true);
    send(&mut app, Message::OpenVolume("package-cache".into()));
    for path in ["/README.md", "/cache.py"] {
        send(
            &mut app,
            Message::BrowseVolume(VolumeTarget::File(path.into())),
        );
        send(&mut app, Message::PreviewSource(true));
        let original = app
            .volume_browser
            .as_ref()
            .unwrap()
            .preview
            .as_ref()
            .unwrap()
            .source
            .text();
        send(&mut app, Message::PreviewAction(Action::SelectAll));
        assert!(
            app.volume_browser
                .as_ref()
                .unwrap()
                .preview
                .as_ref()
                .unwrap()
                .source
                .selection()
                .is_some()
        );
        for edit in [
            Edit::Insert('x'),
            Edit::Paste(std::sync::Arc::new("replacement".into())),
            Edit::Backspace,
        ] {
            send(&mut app, Message::PreviewAction(Action::Edit(edit)));
        }
        send(&mut app, Message::PreviewSource(false));
        assert_eq!(
            app.volume_browser
                .as_ref()
                .unwrap()
                .preview
                .as_ref()
                .unwrap()
                .source
                .text(),
            original
        );
    }
    send(
        &mut app,
        Message::OpenPreviewLink("file:///etc/passwd".into()),
    );
    assert_eq!(
        app.notice,
        "Only web links can be opened from the document preview."
    );
}
