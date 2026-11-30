"""Pytest hooks for the gateway tests: a Linux guard, a guard for suites that need their own process, coroutine tests and chains of tests that share state."""
import asyncio
import inspect
import re
import sys

import pytest

LINUX_ONLY = ("The gateway needs Linux and its pinned dependencies, so run these tests in the gateway test "
              "image as docs/deployment.md describes")
IMPORTS_GATEWAY = re.compile(r'^\s*import server$|import_module\("server"\)', re.M)
FAILED = pytest.StashKey[set]()


class LinuxOnly(pytest.File):
    def collect(self):
        pytest.skip(LINUX_ONLY, allow_module_level=True)


@pytest.hookimpl(tryfirst=True)
def pytest_pycollect_makemodule(module_path, parent):
    if sys.platform != "linux":
        return LinuxOnly.from_parent(parent, path=module_path)
    return None


def pytest_collection_modifyitems(items):
    paths = {item.path for item in items}
    gateway = sorted(path.name for path in paths if IMPORTS_GATEWAY.search(path.read_text()))
    if gateway and len(paths) > 1:
        pytest.exit("Run each suite that imports the gateway alone in its own pytest process, as docs/deployment.md "
                    f"describes; this run collected {', '.join(gateway)} with other test files",
                    pytest.ExitCode.USAGE_ERROR)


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
    failed = item.session.stash.setdefault(FAILED, set())
    if (call.excinfo and item.get_closest_marker("incremental") and item.path not in failed
            and not call.excinfo.errisinstance(pytest.skip.Exception)):
        failed.add(item.path)
        skip = pytest.mark.skip(reason=f"{item.name} failed, and this test depends on the state it leaves")
        for later in item.session.items[item.session.items.index(item) + 1:]:
            if later.path == item.path and later.get_closest_marker("incremental"):
                later.add_marker(skip)
