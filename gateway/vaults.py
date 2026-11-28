from pathlib import Path


def root():
    return Path("/vault")


def socket_path():
    return "/run/brain-conflicts/status.sock"
