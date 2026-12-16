"""Run the review and patch steps of the coding agent guides in a fresh checkout."""

from pathlib import Path
import subprocess
import sys

value = sys.argv[1]
if not value.strip() or len(value) > 100:
    sys.exit("Enter between 1 and 100 characters.")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=workspace, text=True).rstrip()


# Keep edits in a disposable checkout. Git's index holds the original file
# so that even the first run can compare the working tree with a baseline.
workspace = Path.cwd()
source = workspace / "greet.py"
source.write_text("def greet(name):\n    return name\n")
git("init", "-q")
git("add", "greet.py")

source.write_text(f"def greet(name):\n    return {value!r} + ', ' + name\n")
patch = git("diff", "--binary") + "\n"
(workspace / "goose.patch").write_text(patch)
git("restore", "--worktree", "greet.py")
git("apply", "--check", "goose.patch")
git("apply", "goose.patch")
print(f"Applied goose.patch ({len(patch.encode())} bytes) to a clean copy")
print("\n" + git("diff"))
greeting = subprocess.check_output(
    ["python3", "-B", "-c", "from greet import greet; print(greet('Ada'))"], cwd=workspace, text=True
)
print("\n" + greeting.strip())
