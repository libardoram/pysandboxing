import os
import subprocess
import sys
import textwrap
from typing import Dict, Optional


def run_code(source: str, env: Optional[Dict[str, str]] = None, timeout: int = 8):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(source)],
        capture_output=True,
        text=True,
        env=merged_env,
        timeout=timeout,
    )


def test_blocked_import_exits_in_strict_mode():
    result = run_code(
        """
        import pysandboxing.sandbox
        import subprocess
        print('SHOULD_NOT_PRINT')
        """
    )

    assert result.returncode == 1
    assert "restricted" in result.stderr.lower()


def test_allowed_import_works():
    result = run_code(
        """
        import pysandboxing.sandbox
        import math
        print(math.sqrt(4))
        """
    )

    assert result.returncode == 0
    assert "2.0" in result.stdout


def test_timeout_respects_env_override():
    result = run_code(
        """
        import pysandboxing.sandbox
        while True:
            pass
        """,
        env={"PYSANDBOX_TIMEOUT": "1"},
        timeout=6,
    )

    assert result.returncode == 1
    assert "infinite loop" in result.stderr.lower()


def test_non_strict_mode_raises_exception_instead_of_exit():
    result = run_code(
        """
        import pysandboxing.sandbox as sb
        try:
            import subprocess
        except Exception as exc:
            print(type(exc).__name__)
        """,
        env={"PYSANDBOX_STRICT_EXIT": "0"},
    )

    assert result.returncode == 0
    assert "SandboxViolationError" in result.stdout

