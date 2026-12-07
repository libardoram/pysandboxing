import inspect
import logging
import os
import signal
import sys


logger = logging.getLogger("pysandboxing")


# Restrict modules
RESTRICTED_MODULES = {
    # OS & System-Level Access
    "os", "subprocess", "sys", "threading", "socket", "multiprocessing", "ctypes", "resource",

    # File & Directory Access
    "shutil", "pathlib", "tempfile",

    # Network & Internet Access
    "http", "http.client", "http.server", "urllib", "urllib.request", "urllib.response", "urllib.parse",
    "urllib.error", "urllib.robotparser", "ftplib", "smtplib", "poplib", "imaplib", "nntplib", "telnetlib",
    "asyncio", "select", "ssl",

    # Code Execution & Serialization Risks
    "pickle", "cPickle", "marshal", "shelve", "py_compile", "compileall", "zipimport",
    
    # Database & External Storage
    "sqlite3", "dbm", "anydbm", "dumbdbm", "whichdb", "bz2", "lzma", "zlib",
    
    # GUI & Input Control (if needed)
    "tkinter", "curses", "readline",
    
    # Debugging & Profiler (Prevent Inspection of the Running Process)
    "trace", "tracemalloc", "pdb", "cProfile",
}


class SandboxViolationError(RuntimeError):
    """Raised when restricted functionality is used while strict-exit mode is disabled."""


class SandboxTimeoutError(TimeoutError):
    """Raised when execution exceeds the configured timeout in non-strict mode."""


def _strict_exit_enabled() -> bool:
    value = os.getenv("PYSANDBOX_STRICT_EXIT", "1").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _find_originating_python_file(start_frame):
    caller_frame = start_frame
    while caller_frame:
        filename = caller_frame.f_code.co_filename
        if filename.endswith(".py") and not filename.endswith("sandbox.py"):
            return os.path.abspath(filename)
        caller_frame = caller_frame.f_back
    return "unknown"


def _is_restricted_module(fullname: str) -> bool:
    return any(
        fullname == restricted or fullname.startswith(f"{restricted}.")
        for restricted in RESTRICTED_MODULES
    )


def _enforce(message: str, exception_type):
    logger.warning(message)
    if _strict_exit_enabled():
        sys.exit(1)
    raise exception_type(message)

class RestrictedImportFinder:
    def find_spec(self, fullname, path, target=None):
        if _is_restricted_module(fullname):
            caller_frame = inspect.currentframe().f_back
            calling_file = _find_originating_python_file(caller_frame)
            _enforce(
                f"Import of module '{fullname}' is restricted in file '{calling_file}'",
                SandboxViolationError,
            )
        return None  # Allow normal import process

# Insert our custom finder at the beginning of the import system
sys.meta_path.insert(0, RestrictedImportFinder())

TIMEOUT_SECONDS = int(
    os.getenv("PYSANDBOX_TIMEOUT", 6)
)  # Set timeout duration from environment or default to 6 seconds

def timeout_handler(signum, frame):
    """ Handler for forced termination on timeout. """
    caller_frame = frame
    calling_file = _find_originating_python_file(caller_frame)
    _enforce(
        f"Execution stopped due to possible infinite loop in {calling_file}!",
        SandboxTimeoutError,
    )

# Set the alarm timeout when the sandbox is imported
signal.signal(signal.SIGALRM, timeout_handler)
signal.alarm(TIMEOUT_SECONDS)
