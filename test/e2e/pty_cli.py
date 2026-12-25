import os
import pty
import select
import signal
import sys
import time


def main():
    passwords = [sys.stdin.readline().rstrip("\n"), sys.stdin.readline().rstrip("\n")]
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp(sys.argv[1], sys.argv[1:])

    transcript = bytearray()
    sent = 0
    status = None
    deadline = time.monotonic() + 25
    while status is None:
        ready, _, _ = select.select([terminal], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(terminal, 4096)
            except OSError:
                chunk = b""
            if chunk:
                transcript.extend(chunk)
                while sent < 2 and [b"Senha: ", b"Confirme a senha: "][sent] in transcript:
                    os.write(terminal, passwords[sent].encode() + b"\n")
                    sent += 1
        waited, child_status = os.waitpid(pid, os.WNOHANG)
        if waited:
            status = os.waitstatus_to_exitcode(child_status)
        elif time.monotonic() > deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            status = 124
    # A saída final (resposta JSON) pode chegar depois do término do filho.
    while select.select([terminal], [], [], 0.1)[0]:
        try:
            chunk = os.read(terminal, 4096)
        except OSError:
            break
        if not chunk:
            break
        transcript.extend(chunk)
    echo_leak = any(password and password.encode() in transcript for password in passwords)
    safe = bytes(transcript)
    for password in passwords:
        if password:
            safe = safe.replace(password.encode(), b"[redacted]")
    sys.stdout.write(safe.decode("utf-8", errors="replace"))
    if echo_leak:
        sys.stdout.write("\n__PTY_ECHO_LEAK__\n")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
