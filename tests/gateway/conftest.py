"""Pytest hooks for the gateway tests: a Linux guard, coroutine tests and chains of tests that share state."""
import asyncio
import inspect
import sys

import pytest

LINUX_ONLY = ("The gateway needs Linux and its pinned dependencies, so run these tests in the gateway test "
              "image as docs/deployment.md describes")
FAILED = pytest.StashKey[dict]()


class LinuxOnly(pytest.File):
    def collect(self):
        pytest.skip(LINUX_ONLY, allow_module_level=True)


@pytest.hookimpl(tryfirst=True)
def pytest_pycollect_makemodule(module_path, parent):
    if sys.platform != "linux":
        return LinuxOnly.from_parent(parent, path=module_path)
    return None


@pytest.fixture(scope="module")
def loop():
    with asyncio.Runner() as runner:
        yield runner


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem):
    if not inspect.iscoroutinefunction(pyfuncitem.obj):
        return None
    arguments = {name: pyfuncitem.funcargs[name] for name in inspect.signature(pyfuncitem.obj).parameters}
    runner = pyfuncitem.funcargs.get("loop")
    coroutine = pyfuncitem.obj(**arguments)
    if runner:
        runner.run(coroutine)
    else:
        asyncio.run(coroutine)
    return True


def pytest_runtest_makereport(item, call):
    if (call.excinfo and item.get_closest_marker("incremental")
            and not call.excinfo.errisinstance(pytest.skip.Exception)):
        item.session.stash.setdefault(FAILED, {}).setdefault(item.path, item.name)


def pytest_runtest_setup(item):
    failed = item.session.stash.get(FAILED, {}).get(item.path)
    if failed and item.get_closest_marker("incremental"):
        pytest.skip(f"{failed} failed, and this test depends on the state it leaves")
