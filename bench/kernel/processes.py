"""Bounded collector-owned helper lifecycle (not a self-test supervisor).

POSIX uses a private session, nonblocking pipes and bounded file-backed output.
The process group is terminated even after its leader exits: inherited pipe FDs
must not keep a collector waiting forever. Windows has no equivalent tree claim;
helpers there use temporary-file output and child-only cleanup.
"""
import os
import selectors
import signal
import subprocess
import tempfile
import time

OUTPUT_LIMIT = 64 * 1024 * 1024
DRAIN_SECONDS = 1.0


class ProcessFailure(Exception):
    def __init__(self, message, stdout=b'', stderr=b''):
        super().__init__(message)
        self.stdout = stdout
        self.stderr = stderr


class CommandTimeout(ProcessFailure):
    pass


class OutputLimit(ProcessFailure):
    pass


def stop(child, group, allowance=DRAIN_SECONDS):
    """Signal owned group regardless of leader state; every wait is bounded."""
    def send(sig):
        try:
            if group and os.name == 'posix':
                os.killpg(child.pid, sig)
            elif child.poll() is None:
                if sig == signal.SIGTERM:
                    child.terminate()
                else:
                    child.kill()
        except ProcessLookupError:
            pass
    send(signal.SIGTERM)
    try:
        child.wait(timeout=allowance)
    except subprocess.TimeoutExpired:
        pass
    # Leader exit is not descendant exit. Always kill the owned group, not only
    # when poll() says the leader is running. Never enumerate unrelated PIDs.
    send(signal.SIGKILL if os.name == 'posix' else signal.SIGTERM)
    if os.name != 'posix' and child.poll() is None:
        child.kill()
    try:
        child.wait(timeout=allowance)
    except subprocess.TimeoutExpired as exc:
        raise ProcessFailure('owned process did not reap within cleanup bound') from exc


def run(argv, timeout=30.0, process_group=True, output_limit=OUTPUT_LIMIT):
    """Return bounded bytes; failures retain captured prefixes on the exception.

    Input is closed. This API is deliberately NOT suitable for the perf-control
    ACK or interactive child protocol. Temporary files avoid growing in-memory
    communicate() buffers; POSIX reads at most the declared combined byte cap.
    Non-POSIX temporary-file writes can overshoot the cap between polls, but only
    the bounded prefix is returned. That fallback does not establish tree safety.
    """
    if timeout is None or not 0 < timeout <= 600 or output_limit <= 0:
        raise ValueError('finite helper timeout (0, 600] and positive output cap required')
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        files = (out, err)
        kwargs = dict(stdin=subprocess.DEVNULL, env={**os.environ, 'LC_ALL': 'C'})
        if os.name == 'posix':
            kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=process_group)
        else:
            kwargs.update(stdout=out, stderr=err)
        child = subprocess.Popen(argv, **kwargs)
        failure = None
        try:
            deadline = time.monotonic() + timeout
            if os.name == 'posix':
                with selectors.DefaultSelector() as selector:
                    for pipe, destination in zip((child.stdout, child.stderr), files):
                        os.set_blocking(pipe.fileno(), False)
                        selector.register(pipe, selectors.EVENT_READ, destination)
                    size = 0
                    while selector.get_map() or child.poll() is None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise CommandTimeout(f'{argv[0]} exceeded {timeout:.3f}s')
                        for key, _ in selector.select(min(remaining, 0.05)):
                            chunk = os.read(key.fd, min(65536, output_limit - size + 1))
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            keep = min(len(chunk), output_limit - size)
                            key.data.write(chunk[:keep])
                            size += keep
                            if keep != len(chunk):
                                raise OutputLimit(f'{argv[0]} exceeded combined output cap {output_limit}')
                        # No readiness assumption: this sleep only bounds idle
                        # polling after both pipes close before process exit.
                        if not selector.get_map() and child.poll() is None:
                            time.sleep(min(remaining, 0.01))
            else:
                while True:
                    if sum(os.fstat(f.fileno()).st_size for f in files) > output_limit:
                        raise OutputLimit(f'{argv[0]} exceeded output cap {output_limit}')
                    if child.poll() is not None:
                        break
                    if time.monotonic() >= deadline:
                        raise CommandTimeout(f'{argv[0]} exceeded {timeout:.3f}s')
                    time.sleep(0.01)
        except BaseException as exc:
            failure = exc
        finally:
            try:
                stop(child, process_group)
            except BaseException as exc:
                failure = ProcessFailure(f'cleanup failure: {exc}; original: {failure}')
            for pipe in (child.stdout, child.stderr):
                if pipe is not None:
                    pipe.close()
        for f in files:
            f.flush()
        # Recheck after reap: Windows can exit after the polling size check and
        # before poll(), otherwise a last burst could become silent truncation.
        if failure is None and sum(os.fstat(f.fileno()).st_size for f in files) > output_limit:
            failure = OutputLimit(f'{argv[0]} exceeded output cap {output_limit}')
        out.seek(0)
        stdout = out.read(output_limit)
        err.seek(0)
        stderr = err.read(output_limit - len(stdout))
        if failure is not None:
            # KeyboardInterrupt remains an interrupt, with retained raw prefixes
            # so the archive can persist them before classifying the attempt.
            failure.stdout, failure.stderr = stdout, stderr
            raise failure
        return subprocess.CompletedProcess(argv, child.returncode, stdout, stderr)
