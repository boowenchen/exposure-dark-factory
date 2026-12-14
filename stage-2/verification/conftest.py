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
