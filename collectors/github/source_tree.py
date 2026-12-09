"""Read an immutable GitHub source tree without executing repository code."""
import re
import shutil
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from collectors.github.commits import Gh, SHA_RE, branch_sha, default_branch
from collectors.runtime import CollectionError

MAX_FILES = 100_000
MAX_UNPACKED_BYTES = 750 * 1024 * 1024
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def unpack(file, destination):
    """Materialize regular files and bounded in-tree file aliases."""
    destination = destination.resolve()
    root, written, aliases, total = None, set(), {}, 0
    with tarfile.open(fileobj=file, mode="r|gz") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if not path.parts or path.is_absolute() or ".." in path.parts:
                raise CollectionError("invalid path in source archive")
            if root is None:
                root = path.parts[0]
            if path.parts[0] != root:
                raise CollectionError("source archive has multiple roots")
            if member.isdir():
                continue
            if len(path.parts) < 2 or not (member.isfile() or member.issym()):
                raise CollectionError("source archive contains an unsupported file type")
            name = Path(*path.parts[1:])
            total += member.size
            if name in written or name in aliases or len(written) + len(aliases) >= MAX_FILES or total > MAX_UNPACKED_BYTES:
                raise CollectionError("source archive exceeds file limits or contains duplicate paths")
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.issym():
                aliases[name] = member.linkname
                continue
            with archive.extractfile(member) as content, target.open("xb") as output:
                shutil.copyfileobj(content, output)
            written.add(name)
    for name, link in aliases.items():
        target = destination / name
        original = (target.parent / link).resolve()
        if not original.is_relative_to(destination) or original.relative_to(destination) not in written:
            raise CollectionError("source archive contains a link outside its regular source files")
        total += original.stat().st_size
        if total > MAX_UNPACKED_BYTES:
            raise CollectionError("source archive exceeds file limits")
        with original.open("rb") as content, target.open("xb") as output:
            shutil.copyfileobj(content, output)
    if not written:
        raise CollectionError("source archive contains no readable files")


@contextmanager
def checkout(repository, revision):
    """Download an authenticated archive for exactly the requested Git commit."""
    if not REPOSITORY.fullmatch(repository) or not SHA_RE.fullmatch(revision):
        raise CollectionError("source archive requires a repository and exact commit")
    with tempfile.TemporaryDirectory(prefix="rsc-source-") as temporary, tempfile.TemporaryFile() as archive:
        result = subprocess.run(["gh", "api", f"repos/{repository}/tarball/{revision}"],
                                stdout=archive, stderr=subprocess.PIPE, timeout=180, check=False)
        if result.returncode:
            raise CollectionError("could not download pinned source archive")
        archive.seek(0)
        try:
            unpack(archive, Path(temporary))
        except tarfile.TarError as error:
            raise CollectionError("could not read pinned source archive") from error
        yield Path(temporary)


@contextmanager
def pinned_source(repository, branch=None, gh=None):
    """Yield the resolved branch, full revision and temporary source directory."""
    gh = gh or Gh()
    branch = branch or default_branch(gh, repository)
    revision = branch_sha(gh, repository, branch)
    with checkout(repository, revision) as root:
        yield branch, revision, root
