"""Native image prune signature and return-type coverage without starting a VM."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path


def test_native_prune_accepts_keyword_only_dangling_flag(tmp_path: Path) -> None:
    # A fresh process avoids the SDK's process-wide backend/config cache and cannot reach
    # the user's MSB_HOME. The empty cache means no real image data is removed.
    env = os.environ.copy()
    env["MSB_HOME"] = str(tmp_path)
    env["MSB_CONFIG_PATH"] = str(tmp_path / "test-config.json")
    for key in ("MSB_PROFILE", "MSB_BACKEND"):
        env.pop(key, None)
    script = textwrap.dedent(
        """
        import asyncio
        from microsandbox import Image, ImagePruneReport

        async def main():
            report = await Image.prune()
            assert isinstance(report, ImagePruneReport)

            dangling = await Image.prune(dangling_only=True)
            assert isinstance(dangling, ImagePruneReport)

            try:
                call = Image.prune(True)
            except TypeError:
                pass
            else:
                try:
                    await call
                except TypeError:
                    pass
                else:
                    raise AssertionError("positional prune argument was accepted")

        asyncio.run(main())
        """
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
