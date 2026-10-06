# Design history

Archived notes from the original spike. Paths and validation claims below describe their respective iterations; see the project README for current commands and structure.

# Microsandbox · Iced spike

A standalone desktop prototype built with Rust and Iced 0.14.0. It uses a simplified visual system with the approved sidebar navigation and the tiny-skia CPU renderer. The wgpu renderer is disabled at compile time.

## Try it

The default window is 1120 × 680 logical pixels, with a 900 × 600 minimum.

On this Mac, open `Microsandbox Preview.app`. To rebuild and run, open `run.command` or run `cargo run --release --locked` in this directory.

- Start on Sandboxes: search by name or image, filter by status, and open or create a sandbox.
- Use Search → Switch sandbox or Command-Shift-B to switch; use the back link to return to the list. Search and filters remain when you return.
- Sidebar navigation: Sandboxes, Images, Volumes, This device, Settings, and Help.
- Choose Light, Dark, or System in Settings; System is the default.
- This device shows sample memory and CPU allocation, active sandbox count, and runtime status.
- Create sample sandboxes, pause/stop/start them, save checkpoints, restore, and fork.
- Edit sample files and access settings, and add sample image and port entries.
- Try `pwd`, `ls`, `whoami`, `python main.py`, or `clear` in Terminal.

Keyboard shortcuts use Command on macOS and Control elsewhere:

- Command-N: new sandbox. Enter continues from image selection to configuration. Command-K: search. Escape: close dialog.
- Command-0: Sandboxes. Command-1 through Command-6: Overview, Terminal, Files, Checkpoints, Access, Logs.
- Command-7 / 8 / 9: Images / Volumes / Settings.
- Command-Shift-B: switch sandbox. Enter opens a matching sandbox from list search, the switcher, or global search.
- Command-Shift-L / D / S: Light / Dark / System.
- Command-Backslash: collapse or expand the sidebar; also available from the hamburger beside the brand and global search.
- Tab / Shift-Tab: move between focusable inputs.

All data is in memory. No VMs, host folders, secrets, or network connections are created. No host shell commands run. Closing the app resets the samples, including the illustrative close preference. Terminal is a sample command interface, not a PTY or terminal emulator. Metrics and activity times are sample values.

## Design fidelity

The 216-pixel sidebar holds branding and global search, primary navigation, and a single bottom utility row of Device, appearance, Settings, and Help icons. It collapses to a 56-pixel icon rail with hover labels. Device status lives on This device, and Settings and Help remain available as utility icons. There is no app header or permanent individual-sandbox list. Detail pages retain underlined tabs. Overview has three outlined sections: resource usage, access, and recent activity. Each outline includes its heading, action, and contents. Terminal and file actions live in their tabs; checkpoint and fork actions live in Checkpoints. Detailed allocation remains available through Command-K → Resource details. The UI uses bundled Geist Regular and SemiBold; code and logs use Geist Mono. All fonts are embedded for consistent offline rendering across platforms, with their SIL Open Font License and pinned source in `assets/fonts/`. The native window title bar remains.

Current screenshots for all eleven pages in both themes are in `screenshots/section-boundaries/`. Earlier black-theme and collapsible-sidebar screenshots are in `screenshots/black-sidebar/`. Previous sidebar and Terminal screenshots are in `screenshots/controls/`. Earlier Overview screenshots are in `screenshots/clear-summary/`. Earlier 1120 × 680 screenshots are in `screenshots/1120x680/`. The full design review at the previous window size is in `screenshots/refined/`. The preceding flat-layout screenshots are in `screenshots/calm/`. The previous icon-button screenshots are in `screenshots/icon-buttons/`. Earlier compact-spacing screenshots are in `screenshots/density/`. Earlier navigation screenshots are in `screenshots/navigation/`. Earlier layouts are in `screenshots/geist/` and `screenshots/v2/`. Reference overview screenshots are `screenshots/reference-light.png` and `screenshots/reference-dark.png`. Earlier top-level screenshots show the superseded first spike.

## Validation and limits

- Claude reviewed the revised navigation and all captured pages in both themes, finding no clipping or overflow. Its feedback is addressed: Help has its own sheet, filtered result counts reflect visible rows, and This device shows one preview-status message.
- Release build, release Clippy with warnings denied, and formatting checks pass.
- Captured all eleven pages in both themes. Verified list search, opening a result with Enter, switching sandboxes, global search navigation to This device, and theme shortcuts.
- The status dropdown and other mouse-only controls still need manual click-through validation because native coordinate automation is unreliable.
- Page and theme keyboard navigation were exercised. The computer-use service currently fails coordinate clicks for this native window, so not every rebuilt dialog flow has been clicked through.
- No controlled performance benchmark or Windows/Linux checks were performed.

The macOS accessibility tree exposes the window but not the app controls. Screen-reader support, real terminal integration, background tasks, sustained logs, runtime connection, and cross-platform packaging still need separate work before production use.

The original bundle was an unoptimized debug build. The launcher and app bundle now use an optimized release build, still CPU-only. This directory is independent of the Microsandbox repository. Cargo.lock pins the spike dependencies; SVG rendering dependencies were added to use the original icons. Lucide attribution is in `assets/icons/LICENSE`.

The main scrollbar sits at the window edge, outside the padded page content. Its overlay does not change page width when scrolling becomes necessary.

Page content is left-aligned with 28-pixel horizontal and 24-pixel vertical insets and an 860-pixel maximum width. Borderless panels use 14-pixel padding, headings sit 10 pixels above panels, and grouped sections are 24 pixels apart (20 on Overview). Lists remain on the canvas with ruled rows. Page titles are 22 pixels, section headings 13, body 12, and secondary labels 11.

Familiar action controls use 32-pixel icon buttons with hover tooltips, including start/pause/stop, terminal/files, checkpoint/fork/restore, access, ports, and connections. Primary creation and confirmation actions keep text, without decorative icons. Sidebar navigation and file/search labels remain visible. Tooltips and mouse actions still need a manual hover/click pass because the native automation service returns `noWindowsAvailable` for coordinate actions.

Claude led the visual direction and follow-up reviews. The latest pass uses the user's Discord reference for tonal separation and grouping: a recessed sidebar, neutral selected navigation with a narrow accent marker, Workspace/System navigation groups, a bounded content column, and borderless panels for grouped information and controls. Single-line Access statuses and Connections stay on the plain canvas. The sandbox name and status sit on one row, with status beside lifecycle actions. Simple tabs, compact window, icon actions, and Geist fonts remain. The previous source is preserved in `screenshots/refined/source-before.tar.gz`.

The refined-layout pass was captured across all eleven pages in both themes, plus Configure. Recipe → Configure was verified with Enter; it does not submit the configuration. Configure and Edit Access dropdowns now match the other neutral input surfaces. Mouse-only interactions and hover tooltips still need a manual pass.

Claude reviewed the refined screens, requested removal of panels around single-line statuses, and verified the corrected Access, Settings, and Device screenshots in both themes with no blocking design issues.

The targeted header/Access pass removes the mixed metadata line. Image appears in the Resources summary; CPU and memory allocations remain in Command-K → Resource details. Access uses three consistent label/value rows and a heading action leading to the full Access page. Website and credential explanations remain on that detail page. Verified running and stopped summaries, Terminal header, and light/dark appearance.

The sidebar-control pass gives Search a filled, outlined surface and makes selected navigation span the full sidebar width with square edges. Terminal uses a borderless monospace prompt immediately after the output, with Enter to submit and automatic scrolling to keep the prompt visible. The input is still an Iced text input internally; this remains a sample command interface, not a terminal emulator. Verified typing, Enter, overflowing output, clear, global search navigation, and both themes. Click-to-focus is implemented but could not be exercised because native coordinate automation returned `noWindowsAvailable`. Automated Command shortcuts also inserted their letter into a focused text input; whether physical keyboard input has the same issue remains unverified.

Claude reviewed the sidebar-control screenshots and implementation in both themes and found no blocking visual issues. It noted that an unfocused empty prompt has little discoverability; the current design relies on focus on entry and clicking the console. The final light/dark captures use the same sample output.

The black-theme pass sets the dark canvas and sidebar to #000000, with a thin divider and subtle panel/control surfaces. Removed Workspace/System eyebrows and the persistent preview-status footer. Collapse/expand retains the current page and is session-local like other preview state. Verified keyboard collapse/expand, navigation, search to This device, and captured all eleven pages in both themes. Mouse-only actions and hover labels still need manual verification.

The 36-pixel brand mark replaces the previous 18-pixel generic cube. It is the original multicolor SVG from https://microsandbox.dev/images/microsandbox-mark-dotmatrix-dark.svg, inspected on the landing page in Safari Private Browsing. The mark is embedded in assets/icons/microsandbox-mark.svg, SHA-256 472a18b586d6c1db3e88228fce92c29f218d1e25161d2dac7882e6291fa500cd. This Microsandbox brand asset is separate from the Lucide UI icon set.

Claude reviewed all eleven page captures and the expanded/collapsed layouts. Addressed its two follow-ups: expanded footer selection now uses icon color consistently, and light mode renders the official logo geometry in the text color for contrast (dark mode retains original SVG colors). The reviewed release build and Clippy pass. Screenshots predate these last two small styling adjustments; a final light-theme capture was interrupted by desktop automation reporting a user window change.

The follow-up replaces the chevron with a hamburger and uses four identical 32-pixel footer icon buttons in both expanded and collapsed modes: Device, appearance, Settings, Help. Device/Settings selection changes only the icon color; hover uses the same rounded quiet-button surface throughout. The appearance action explicitly selects Light or Dark and Settings reflects that choice; System can be restored there. Final dark capture: screenshots/black-sidebar/final-dark.png. Build and release Clippy pass; hover automation remains unavailable.

The Access/form pass removes the title caret and button styling, with Switch sandbox explicitly listed in Search. Access now uses four aligned label/value/action rows with thin dividers. Detailed network policy and host-side credential explanations remain in Edit access; active mode, domains, mounts, credential destination, and bound ports remain visible on the page. New file is 400 pixels wide with a filled bordered field, focus on opening, workspace label, and adjacent Cancel/Create actions. Dialog form fields share the same visible input style; console input retains its borderless presentation. Verified New file through Search, Enter submission, resulting notes.md in Files, and both themes. Current screenshots: screenshots/access-form/.

Claude reviewed both Access and New file themes. Its contrast follow-ups are addressed: light fields have a darker resting border, and dark dialogs use a raised surface with darker input fills. Re-captured focused dark and unfocused light fields after these adjustments. Switch sandbox was also verified from Search. Formatting, release Clippy, and release build pass.

Files now dedicates the page to /workspace. Shared-folder configuration remains in Access, with the duplicate footer removed. The sandbox header, tabs, path toolbar, and Name/Kind headings stay fixed; only file rows scroll in the remaining window height. Verified overflow using thirteen in-memory files in both themes, then reset sample additions. Native wheel automation returned noWindowsAvailable, so scrolling to the last row still needs a manual check. Release build and Clippy passed. Captures: screenshots/files-list/.

Current grouping rule: related summary/settings sections use a shared outline with their title, action, and body inside the same boundary. No background fill; 1-pixel theme line, 8-pixel corner radius, 12-pixel padding, 32-pixel heading row, 8 pixels to the body, and 16 pixels between groups. Applied to Overview, Checkpoints, Settings, and This device. Files, Sandboxes, Images, and Volumes retain direct table/list layouts with dividers between rows and aligned gutters. Inputs, selected controls, console/log buffers, and dialogs keep functional surfaces. The flat-heading experiment is superseded because it lost section boundaries. Contents, controls, and runtime behavior are unchanged. Release Clippy and build pass; all eleven main pages captured in both themes. Screenshots/consistent-sections contains the superseded flat experiment.

Claude reviewed the outlined grouping in both themes and confirmed that Overview boundaries are legible without clipping. Corrected the Settings captures and addressed its actionable follow-up by outlining the three-option appearance control. Verified that Logs already shares the Terminal surface and Files has no trailing divider; retained the Device progress label and muted checkpoint helper after visual inspection. Final Settings captures include the control outline in both themes. Formatting, release Clippy, and release build pass.

Access now encloses all four permission rows in one shared outlined Permissions section, preserving row labels, detail text, dividers, and action icons. Terminal and Logs now fill remaining window height below the fixed sandbox header/tabs (and Terminal toolbar); their output scrolls inside the console rather than scrolling the entire page. Verified all three pages in both themes and Terminal at an expanded window size. Release Clippy and build pass. Latest captures: screenshots/access-console/. This remains an in-memory UI preview.

Claude reviewed the Access/console captures in both themes and found no blocking visual issues. Static captures verify bounds and clipping, not overflow scrolling. The light Terminal reference contains an unfinished sample command from keyboard automation.

Icon conventions: pencil edits existing values; plus adds or creates; arrow-right opens a related page or detail dialog; chevron-right opens a list item's details; Settings uses the Lucide settings gear. Sidebar and command-palette collapse actions both use the requested hamburger. Play/pause/stop, restore, fork, theme, help, and destination icons retain their specific meanings. Icon-only actions have descriptive tooltips through icon_button or hint. The collapsed logo tooltip now says All sandboxes. Text-labeled buttons need no extra icon.

Applied the convention to Overview Access navigation, both Connections entry points, file/checkpoint creation, image-based sandbox creation, volume/device details, Settings, and matching command-palette actions. New gear asset: https://raw.githubusercontent.com/lucide-icons/lucide/main/icons/settings.svg (existing Lucide license in assets/icons/LICENSE). Claude audited semantic mismatches and confirmed tooltip coverage; retained the hamburger per user preference, and treated the Connections/device dialogs as read-only navigation. Checked affected page layouts and gear contrast in both themes. Formatting, release Clippy, and release build pass. Screenshots: screenshots/icon-semantics/.
