"""Restore the pinned public NT539 dataset without overwriting local edits."""

import argparse
import hashlib
import shutil
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
REPO = "phanmanhtan/netvuln-nt539"
REVISION = "68a4f4ae929c589e554e0905bacc3aecb4a3fdfd"
SNAPSHOT_SHA256 = "611625d54064efc55530423a8396cfe84e06b280adbd587a74479b46f14b821b"


def download() -> Path:
    from huggingface_hub import hf_hub_download

    return Path(
        hf_hub_download(
            repo_id=REPO,
            repo_type="dataset",
            filename="snapshot.zip",
            revision=REVISION,
            token=False,
            endpoint="https://huggingface.co",
        )
    )


def destination(root: Path, name: str) -> Path:
    """Allow only project-relative data paths, including when a folder is a symlink."""
    relative = PurePosixPath(name)
    if (
        not name.startswith(
            ("data/", "evaluation/datasets/", "evaluation/results/retrieval-en/", ".kaggle-outputs/")
        )
        or ".." in relative.parts
        or "\\" in name
        or ":" in name
    ):
        raise ValueError(f"Unexpected dataset path: {name}")
    target = root / relative
    if not target.resolve().is_relative_to(root.resolve()) or target.is_symlink():
        raise ValueError(f"Dataset path leaves the checkout or points to a symlink: {name}")
    return target


def restore(archive: Path, root: Path, *, check: bool = False) -> int:
    """Validate the entire archive and all existing files before installing missing ones."""
    with archive.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != SNAPSHOT_SHA256:
            raise ValueError("Dataset checksum mismatch. No files were changed.")
        file.seek(0)
        with ZipFile(file) as snapshot:
            missing = {}
            conflicts = []
            for entry in snapshot.infolist():
                path = destination(root, entry.filename)
                if not path.exists():
                    missing[path] = entry
                elif not path.is_file() or path.read_bytes() != snapshot.read(entry):
                    conflicts.append(entry.filename)

            if conflicts:
                raise ValueError("Local files differ. No files were changed.\n" + "\n".join(conflicts))
            if check and missing:
                raise ValueError(f"{len(missing)} files missing. Run python scripts/fetch_data.py first.")

            for path, entry in missing.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                with snapshot.open(entry) as source, path.open("xb") as output:
                    shutil.copyfileobj(source, output)
            return len(missing)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="Use an existing snapshot.zip without network access")
    parser.add_argument("--check", action="store_true", help="Verify files without installing anything")
    args = parser.parse_args()
    try:
        added = restore(args.archive or download(), ROOT, check=args.check)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(f"Verified {REPO} at {REVISION}. Restored {added} files.")


if __name__ == "__main__":
    main()
