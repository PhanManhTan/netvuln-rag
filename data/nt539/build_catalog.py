"""Build the offline CVE ID list from the pinned official CVE List release."""
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import sys
from tempfile import TemporaryFile
from zipfile import ZipFile

SHA = "71544b4b62943e79200d7b32290a4d8e2c2f72d3b0f4395d2e1eccc8e614b86c"
URL = ("https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-20_1900Z/"
       "2026-12-20_all_CVEs_at_midnight.zip.zip")


def build(archive, target):
    digest = sha256()
    with archive.open("rb") as file:
        for block in iter(lambda: file.read(2**20), b""):
            digest.update(block)
    if digest.hexdigest() != SHA:
        raise ValueError("Unexpected CVE List archive hash")
    ids = set()
    with ZipFile(archive) as outer, TemporaryFile(dir=archive.parent) as inner:
        with outer.open("cves.zip") as stream:
            shutil.copyfileobj(stream, inner, 2**20)
        with ZipFile(inner) as records:
            for path in records.namelist():
                name = path.rsplit("/", 1)[-1]
                if name.startswith("CVE-") and name.endswith(".json"):
                    identifier = name[:-5]
                    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier) or identifier in ids:
                        raise ValueError(f"Invalid or duplicate entry {name}")
                    ids.add(identifier)
    if len(ids) < 400000:
        raise ValueError("Unexpectedly small CVE List")
    target.mkdir(parents=True, exist_ok=True)
    body = "".join(key + "\n" for key in sorted(ids)).encode("ascii")
    file = target / "all_cve_ids.txt"
    file.write_bytes(body)
    metadata = dict(source=URL, archive_sha256=SHA, snapshot="2026-12-20T00:00:00Z",
                    includes_rejected=True, scope="CVE List record filenames, all products",
                    file=file.name, cve_count=len(ids), sha256=sha256(body).hexdigest())
    (target / "manifest.json").write_bytes((json.dumps(metadata, indent=2) + "\n").encode())
    print(len(ids), metadata["sha256"])


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(__file__).parent / "catalog")
