import os
import subprocess
import time
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import httpx
import pytest

import lib

_ORACLE_ONLY = {"test_oracle.py"}


def pytest_collection_modifyitems(config, items):
    pass


@pytest.fixture
def w():
    return lib.World()


@pytest.fixture
def restart():
    """Hard-kill and restart the service via EXPOSURE_RESTART_CMD."""
    cmd = os.environ.get("EXPOSURE_RESTART_CMD")
    if not cmd:
        pytest.skip("EXPOSURE_RESTART_CMD not set")

    def _r():
        subprocess.run(cmd, shell=True, check=True, timeout=120)
        end = time.monotonic() + 60
        while time.monotonic() < end:
            try:
                if httpx.get(f"{lib.BASE}/health", timeout=2).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        raise AssertionError("no /health within 60 s of restart")
    return _r


# ---------------------------------------------------------------- sealed stage-1 service (E6)
import shutil
import socket
import tempfile


class Stage1Service:
    """A child process of the sealed stage-1 binary on a free port with its own empty data dir."""

    def __init__(self, binary):
        self.binary = binary
        self.dir = tempfile.mkdtemp(prefix="s1data-")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen([binary], env={**os.environ, "PORT": str(self.port), "DATA_DIR": self.dir},
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                if httpx.get(f"{self.base}/health", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        self.close()
        raise AssertionError("stage-1 binary did not become healthy")

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


@pytest.fixture
def stage1():
    """EXPOSURE1_BIN: path of a stage-1 binary built from the sealed stage-1/ tree."""
    binary = os.environ.get("EXPOSURE1_BIN")
    if not binary or not os.path.exists(binary):
        pytest.skip("EXPOSURE1_BIN not set (build stage-1/ from the sealed tree)")
    svc = Stage1Service(binary)
    yield svc
    svc.close()


@pytest.fixture
def stage2():
    """EXPOSURE2_BIN: path of a stage-2 binary built from the sealed stage-2/ tree (see build_prev.sh)."""
    binary = os.environ.get("EXPOSURE2_BIN")
    if not binary or not os.path.exists(binary):
        pytest.skip("EXPOSURE2_BIN not set (build stage-2/ from the sealed tree)")
    svc = Stage1Service(binary)
    yield svc
    svc.close()


@pytest.fixture
def stage3():
    """EXPOSURE3_BIN: path of a stage-3 binary built from the sealed stage-3/ tree (see build_prev.sh)."""
    binary = os.environ.get("EXPOSURE3_BIN")
    if not binary or not os.path.exists(binary):
        pytest.skip("EXPOSURE3_BIN not set (build stage-3/ from the sealed tree)")
    svc = Stage1Service(binary)
    yield svc
    svc.close()
