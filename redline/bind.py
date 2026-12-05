"""Git binding: before/after file SHA-256 via git blobs. No content leaves."""
import hashlib
import subprocess


def _git(repo, *args) -> str:
    out = subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True, text=True, check=False,
    )
    return out.stdout.strip()


def head_sha(repo) -> str:
    return _git(repo, "rev-parse", "HEAD")


def blob_sha_at(repo, ref: str, path: str):
    """SHA-256 of the file bytes at ref:path (or working tree if ref==":0")."""
    if ref in (":0", "WORKTREE", ""):
        try:
            with open(f"{repo}/{path}", "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return None
    data = subprocess.run(
        ["git", "-C", repo, "show", f"{ref}:{path}"],
        capture_output=True, check=False,
    )
    if data.returncode != 0:
        return None
    return hashlib.sha256(data.stdout).hexdigest()


def commit_of(repo) -> str:
    return head_sha(repo)