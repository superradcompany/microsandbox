//! Sample command responses; never executes a host or guest process.

use crate::domain::Sandbox;

/// Append a canned response to a sample command, or clear the transcript for `clear`.
///
/// This never starts a process or changes files. The caller checks lifecycle state
/// and empty input; this helper trims old output when the transcript grows too large.
pub(crate) fn run(b: &mut Sandbox, cmd: &str) {
    if cmd == "clear" {
        b.output.clear();
    } else {
        b.output.push(format!("$ {cmd}"));
        let result = match cmd {
            "pwd" => "/workspace".into(),
            "whoami" => "root".into(),
            "ls" => b
                .files
                .iter()
                .map(|f| f.0.as_str())
                .collect::<Vec<_>>()
                .join("  "),
            "python main.py" => {
                "Reading 12 documents…\n✓ Summary written to /workspace/summary.md".into()
            }
            _ => "Demo commands: ls, pwd, whoami, python main.py, clear.".into(),
        };
        b.output.push(result);
        if b.output.len() > 200 {
            b.output.drain(..100);
        }
    }
}
