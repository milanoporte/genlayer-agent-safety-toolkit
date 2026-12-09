"""Windows compatibility shim for genlayer-test direct mode.

The direct loader injects the GenVM message into fd 0:

    fd, path = tempfile.mkstemp()
    os.write(fd, encoded)
    os.dup2(fd, 0)          # stdin now points at the temp file
    os.close(fd)
    os.unlink(path)         # works on POSIX, fails on Windows

On Windows the file is still open as stdin, so `os.unlink` raises
`PermissionError: [WinError 32]`. The injection itself already succeeded, so the
only thing needed is to make that unlink non-fatal.

Import this module before calling `deploy_contract`.
"""

import os

if os.name == "nt":
    import gltest.direct.loader as _loader

    _real_inject = _loader._inject_message_to_fd0

    def _inject_message_to_fd0(vm):
        real_unlink = os.unlink

        def tolerant_unlink(path, *args, **kwargs):
            try:
                real_unlink(path, *args, **kwargs)
            except (PermissionError, FileNotFoundError):
                pass  # the temp file stays open as stdin until the vm deactivates

        os.unlink = tolerant_unlink
        try:
            _real_inject(vm)
        finally:
            os.unlink = real_unlink

    _inject_message_to_fd0.__name__ = _real_inject.__name__
    _loader._inject_message_to_fd0 = _inject_message_to_fd0
