"""Fetch the pinned Arch packages and optional warm-QEMU source archive."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import shutil
import tempfile
import time
import urllib.request

HERE = Path(__file__).resolve().parent
SNAPSHOT = "https://archive.archlinux.org/repos/2026/06/19"
QEMU_SOURCE = "https://download.qemu.org/qemu-11.0.1.tar.xz"
QEMU_SOURCE_SHA256 = "0d235f5820278d914a3155ec27af8e4258d697ea892895570807d69c0cb8cd64"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch_file(cache, url, filename, expected):
    target = cache / filename
    if target.is_file() and sha(target) == expected:
        return target
    for attempt in range(3):
        try:
            with tempfile.NamedTemporaryFile(dir=cache, delete=False) as tmp:
                partial = Path(tmp.name)
                try:
                    with urllib.request.urlopen(url, timeout=90) as response:
                        shutil.copyfileobj(response, tmp)
                    tmp.flush()
                    if sha(partial) != expected:
                        raise ValueError(f"{filename}: SHA-256 differs from recipe")
                    partial.replace(target)
                finally:
                    partial.unlink(missing_ok=True)
            return target
        except OSError:
            if attempt == 2:
                raise
            time.sleep(attempt + 1)


def fetch_all(cache, lock=HERE / "packages.lock"):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    records = [line.split() for line in lock.read_text().splitlines()]

    def fetch(row):
        repo, name, version, filename, expected = row
        return fetch_file(cache, f"{SNAPSHOT}/{repo}/os/x86_64/{filename}", filename, expected)

    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(fetch, records))
