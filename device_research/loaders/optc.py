"""Indexes and fetches the corrected DARPA OpTC release (Majorczyk, Pilastre, Dijoud; doi:10.57745/UXCWOC).

The release is one uncompressed tar per day; each member is one host's gzipped eCAR JSON lines for that day
(AIA-XXX-YYY/AIA-XXX-YYY.ecar-YYYY-MM-DD-sysclient0ZZZ.json.gz). The repository serves files from S3 with HTTP
range support, so this script reads only the 512-byte tar headers to build an index, and can then fetch single
host-day members by byte range without downloading whole days.

    python -m device_research.loaders.optc index                 # headers only, writes DATA_DIR/optc/index.csv
    python -m device_research.loaders.optc plan                  # sizes for the configured hosts
    python -m device_research.loaders.optc fetch                 # downloads the configured hosts (several GB)
    python -m device_research.loaders.optc verify                # sizes against the index and a full gzip CRC check
"""

import argparse
import csv
import gzip
import re
import ssl
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from device_research.settings import data_dir, load_config


# SETTINGS ------

ACCESS_URL = "https://entrepot.recherche.data.gouv.fr/api/access/datafile/{}"
MEMBER_RE = re.compile(r"sysclient0*(\d+)\.json\.gz$", re.I)
CHUNK = 8 * 1024 * 1024


def tls_context():
    """Return a verifying TLS context; certifi's CA bundle when installed (some Python builds lack a CA the
    repository's certificate chain needs)."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


TLS = tls_context()


def cfg():
    """Return the optc section of config/research.yaml."""
    return load_config()["optc"]


def root():
    """Return the OpTC folder under DATA_DIR."""
    return data_dir() / cfg()["dir"]


def index_path():
    """Return the tar member index file."""
    return root() / "index.csv"


# HTTP ------

def resolve(file_id):
    """Return (presigned S3 URL, total size) for one repository file, via a 1-byte range request."""
    req = urllib.request.Request(ACCESS_URL.format(file_id), headers={"Range": "bytes=0-0"})
    with urllib.request.urlopen(req, context=TLS) as r:
        return r.geturl(), int(r.headers["Content-Range"].split("/")[1])


def read_range(url, start, length):
    """Return `length` bytes from `start`."""
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{start + length - 1}"})
    with urllib.request.urlopen(req, context=TLS) as r:
        return r.read()


# INDEX ------

def tar_members(url, total):
    """Yield (name, size, data offset) for each regular file in an uncompressed tar, reading headers only."""
    off = 0
    while off + 512 <= total:
        h = read_range(url, off, 512)
        if not h.strip(b"\0"):
            return
        name = h[:100].split(b"\0")[0].decode()
        prefix = h[345:500].split(b"\0")[0].decode()
        size = int(h[124:136].split(b"\0")[0].strip() or b"0", 8)
        if h[156:157] in (b"0", b"\0"):
            yield (f"{prefix}/{name}" if prefix else name), size, off + 512
        off += 512 + (size + 511) // 512 * 512


def build_index():
    """Walk every day's tar headers and write one row per host-day member."""
    rows = []
    for day, file_id in cfg()["day_files"].items():
        url, total = resolve(file_id)
        for name, size, offset in tar_members(url, total):
            m = MEMBER_RE.search(name)
            rows.append({"day": day, "host": int(m.group(1)) if m else -1, "size": size, "offset": offset,
                         "file_id": file_id, "member": name})
        print(f"{day}: {sum(1 for r in rows if r['day'] == day)} host files", flush=True)
    root().mkdir(parents=True, exist_ok=True)
    with open(index_path(), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def read_index():
    """Return the index rows."""
    with open(index_path(), encoding="utf-8") as f:
        return [dict(r, host=int(r["host"]), size=int(r["size"]), offset=int(r["offset"])) for r in csv.DictReader(f)]


# PLAN AND FETCH ------

def selected(rows, hosts=None):
    """Return the index rows of the given hosts (default: the configured hosts)."""
    hosts = set(cfg()["hosts"] if hosts is None else hosts)
    return sorted((r for r in rows if r["host"] in hosts), key=lambda r: (r["host"], r["day"]))


def plan(hosts=None):
    """Print per host and day sizes for the configured (or given) hosts and the total."""
    rows = selected(read_index(), hosts)
    for r in rows:
        print(f"host {r['host']:04d} {r['day']} {r['size'] / 1e9:7.3f} GB")
    print(f"total {sum(r['size'] for r in rows) / 1e9:.2f} GB in {len(rows)} files")


def fetch_one(r, url):
    """Download one host-day member by byte range, unless a complete copy is already there."""
    out = root() / "raw" / r["day"] / f"sysclient{r['host']:04d}.json.gz"
    if out.exists() and out.stat().st_size == r["size"]:
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    part = out.with_suffix(".part")
    with open(part, "wb") as f:
        done = 0
        while done < r["size"]:
            n = min(CHUNK, r["size"] - done)
            f.write(read_range(url, r["offset"] + done, n))
            done += n
    part.replace(out)
    print(f"{out.name} {r['day']}: {r['size'] / 1e9:.3f} GB", flush=True)


def fetch(hosts=None, workers=4):
    """Download the configured (or given) hosts' members to DATA_DIR/optc/raw/<day>/sysclient<host>.json.gz."""
    rows = selected(read_index(), hosts)
    urls = {fid: resolve(fid)[0] for fid in {r["file_id"] for r in rows}}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for f in [pool.submit(fetch_one, r, urls[r["file_id"]]) for r in rows]:
            f.result()


def verify_one(r):
    """Return (file, problem or None): size equal to the tar member, and a full gzip read (CRC32 and length)."""
    path = root() / "raw" / r["day"] / f"sysclient{r['host']:04d}.json.gz"
    if not path.exists():
        return path.name, "missing"
    if path.stat().st_size != r["size"]:
        return path.name, f"size {path.stat().st_size} != {r['size']}"
    try:
        with gzip.open(path, "rb") as f:
            while f.read(CHUNK):
                pass
    except (OSError, EOFError) as e:
        return path.name, f"gzip: {e}"
    return path.name, None


def verify(hosts=None, workers=6):
    """Check every configured (or given) host-day file and print the result; return the number of bad files."""
    rows = selected(read_index(), hosts)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(verify_one, rows))
    bad = [(r["day"], name, problem) for r, (name, problem) in zip(rows, results) if problem]
    for day, name, problem in bad:
        print(f"BAD {day} {name}: {problem}")
    print(f"verified {len(rows) - len(bad)} of {len(rows)} files (size and gzip CRC)")
    return len(bad)


# MAIN ------

def main():
    """Run index, plan or fetch."""
    parser = argparse.ArgumentParser(description="Index or fetch the corrected OpTC release")
    parser.add_argument("action", choices=["index", "plan", "fetch", "verify"])
    parser.add_argument("--hosts", help="comma-separated host numbers instead of the configured hosts")
    a = parser.parse_args()
    hosts = [int(h) for h in a.hosts.split(",")] if a.hosts else None
    if a.action == "index":
        build_index()
    else:
        {"plan": plan, "fetch": fetch, "verify": verify}[a.action](hosts)


if __name__ == "__main__":
    main()
