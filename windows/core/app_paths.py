import sys
from pathlib import Path


def get_base_dir() -> Path:
    """
    Returns the bundle extraction directory when frozen with PyInstaller,
    or the repository root when running from source.
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent.parent.parent


def get_resource_path(relative_path: str) -> Path:
    return get_base_dir() / relative_path
