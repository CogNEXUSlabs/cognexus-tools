"""``artzain local`` — the self-serve in-boundary installer (WS-B).

One command stands the engine up beside a local dashboard:

* ``up``       the first run installs the channel's release; every later run
               starts the installed release and changes nothing else.
* ``doctor``   preflight; every failure prints one remedial sentence.
* ``status``   health, trial standing, and whether an update is available.
* ``upgrade``  the only command that moves the engine: preview it with
               ``--check``; it takes a backup FIRST, then re-pins to the
               channel's digests, and can be run again if it stops midway.
* ``backup``   one private archive: database, audit signing keys, settings.
* ``restore``  put such an archive back.
* ``rollback`` return to the release before the last upgrade.
* ``logs``     the stack's logs, by service.
* ``restart``  restart the installed release and wait for healthy.
* ``down``     stop (data stays); ``--purge`` destroys volumes after an
               explicit confirmation naming the install.
* ``reset``    the dirty-reinstall path: the same confirmation, then purge.
* ``create-admin``  headless first-run (the /welcome page without a browser).

The workspace is ``~/.cognexus`` (override: ``COGNEXUS_LOCAL_HOME``):
``compose.yaml`` is rendered from the applied pins and never hand-edited;
``.env`` is generated with real random secrets and repaired in place if keys
are missing — existing values are never overwritten; ``pins.json`` records
which release is applied, the one before it (``previous``), an upgrade
that has started and not finished (``pending``), and the install id, so
``--purge`` can name it even with the stack stopped; ``backups/`` holds the
backup archives.

Digests, not tags: the stable-channel manifest (WS-A) names an image digest
per repository — the same digest the release's cosign signature covers — and
the rendered compose file bakes those digests in. The postgres base image is
digest-pinned in the template for the same reason. Nothing here pulls a
bare tag.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import re
import secrets as _secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from artzain._private_files import open_private, private_dir, replace_file, write_private

__all__ = [
    "DEFAULT_MANIFEST_URL",
    "LocalError",
    "doctor_checks",
    "ensure_workspace",
    "image_refs",
    "load_manifest",
    "render_compose",
    "workspace_dir",
]

DEFAULT_MANIFEST_URL = "https://cognexuslabs.ai/downloads/stable.json"
_COMPOSE_TEMPLATE = "_local_compose.yaml.tpl"
_PROJECT = "cognexus"
_UI_PORT_DEFAULT = 8080
_HEALTH_TIMEOUT_S = 240
_MIN_DUMP_BYTES = 1024  # matches the compose backup floor in the engine repo
_MIN_FREE_BYTES = 2 * 1024**3
#: The install page asks for 2 GB of memory; a 2 GB setting in Docker
#: Desktop reports a little under 2 GiB, so the floor sits below it.
_MIN_MEMORY_BYTES = int(1.8 * 1024**3)
#: The first Docker Engine with the compose plugin, and Compose v2 itself.
_MIN_DOCKER = (20, 10)
_MIN_COMPOSE = (2, 0)
_MAX_CLOCK_SKEW_S = 60

_REQUIRED_IMAGES = ("cognexus-core", "cognexus-frontend")
#: Compose prefixes a volume with the project name.
_DB_VOLUME = f"{_PROJECT}_cognexus-pg-data"
_KEYS_VOLUME = f"{_PROJECT}_cognexus-audit-keys"
#: The stack's containers, as compose.yaml names them.
_CONTAINERS = ("cognexus-local-frontend", "cognexus-local-analyzer",
               "cognexus-local-postgres")
#: What a person calls each service, and the name compose.yaml gives it.
_SERVICES = {
    "engine": "analyzer", "analyzer": "analyzer",
    "dashboard": "frontend", "frontend": "frontend",
    "database": "postgres", "postgres": "postgres",
}
#: Where the engine keeps its Ed25519 audit signing keys (compose.yaml).
_KEYS_DIR = "/var/cognexus/audit-keys"
#: A backup archive: one tar, these members, nothing else is read from it.
_BACKUP_FORMAT = 1
_BACKUP_PARTS = ("backup.json", "database.sql.gz", "audit-keys.tar", "env",
                 "pins.json")
#: `backup --prune` keeps this many pre-upgrade archives, and every other.
_KEEP_PRE_UPGRADE = 5
#: How long an upgrade waits for the engine to finish updating its database.
_SCHEMA_TIMEOUT_S = 600
_CHUNK = 256 * 1024
#: How long a start waits for the channel before it goes on without it.
_NOTICE_TIMEOUT_S = 5.0
_RELEASE_DATE_RE = re.compile(r"^(\d{4})\.(\d{2})\.(\d{2})(?:\D|$)")
_PINNED_IMAGE_RE = re.compile(
    r"^\s*image:\s*(\S+)/(cognexus-core|cognexus-frontend)@(sha256:[0-9a-f]{64})\s*$",
    re.MULTILINE)
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
#: A variable the compose template interpolates: ``${NAME}``, ``${NAME:-x}``.
_INTERPOLATED_RE = re.compile(r"\$\{(\w+)")

#: Secrets the workspace .env must carry. Generation is per-key so a
#: hand-created file (e.g. someone editing the port before first run) is
#: repaired in place rather than silently left without a Postgres password —
#: the all-or-nothing version of this bricked exactly that path.
_ENV_SECRET_KEYS = (
    ("POSTGRES_PASSWORD", 24),
    ("JWT_SECRET_KEY", 48),
    ("COGNEXUS_API_KEY_PEPPER", 32),
    ("COGNEXUS_BOOTSTRAP_TOKEN", 24),
)

_ENV_HEADER = (
    "# Generated by `artzain local up`. Secrets are per-install; keep the\n"
    "# file. Deleting it (or `artzain local reset`) strands the install's\n"
    "# JWTs and API-key hashes.\n"
)


class LocalError(RuntimeError):
    """A failure with its remedy in the message — print, don't traceback."""


# ---------------------------------------------------------------------------
# Workspace
# ---------------------------------------------------------------------------


def workspace_dir() -> Path:
    override = (os.environ.get("COGNEXUS_LOCAL_HOME") or "").strip()
    return Path(override) if override else Path.home() / ".cognexus"


def _compose_path() -> Path:
    return workspace_dir() / "compose.yaml"


def _env_path() -> Path:
    return workspace_dir() / ".env"


def _pins_path() -> Path:
    return workspace_dir() / "pins.json"


def backups_dir() -> Path:
    return workspace_dir() / "backups"


def _write_atomic(path: Path, text: str, *, private: bool = False) -> None:
    """Never hand a half-written file to a concurrent reader (compose runs
    ``-f`` on these). With *private*, the file is ``0600`` from the moment it
    exists, so a secret in it is never readable by another user, not even
    between the write and a chmod (survey 25 Sep 2026, row 37)."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    if private:
        write_private(tmp, text.encode("utf-8"))
    else:
        tmp.write_text(text, encoding="utf-8")
    replace_file(tmp, path)


@contextmanager
def _workspace_lock():
    """One mutating ``artzain local`` command at a time.

    Two concurrent ``up``s each generating secrets can initialise the
    Postgres volume with one password while ``.env`` keeps the other — an
    install nothing short of ``--purge`` recovers. O_EXCL is the portable
    atomic primitive; the lock file names its holder for the stale case.
    """
    private_dir(workspace_dir())
    lock = workspace_dir() / ".lock"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    try:
        fd = os.open(str(lock), flags)
    except FileExistsError:
        # A run that was killed leaves its lock behind: when the process it
        # names is gone, the lock is too.
        fd = -1
        if _lock_state() == "cleared":
            try:
                fd = os.open(str(lock), flags)
            except FileExistsError:
                fd = -1
        if fd < 0:
            raise LocalError(
                f"Another `artzain local` command appears to be running (lock: "
                f"{lock}). If that is wrong — e.g. a previous run was killed — "
                "delete the lock file and retry.") from None
    try:
        os.write(fd, f"pid={os.getpid()}\n".encode())
        os.close(fd)
        yield
    finally:
        try:
            lock.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Channel manifest
# ---------------------------------------------------------------------------


def manifest_source(explicit: str | None = None) -> str:
    """Precedence: --manifest flag, COGNEXUS_CHANNEL_MANIFEST, the default."""
    return (
        (explicit or "").strip()
        or (os.environ.get("COGNEXUS_CHANNEL_MANIFEST") or "").strip()
        or DEFAULT_MANIFEST_URL
    )


def load_manifest(source: str, timeout: float = 30.0) -> dict[str, Any]:
    """Fetch and validate a stable-channel manifest (URL or local file)."""
    if source.startswith(("http://", "https://")):
        req = urllib.request.Request(
            source, headers={"Accept": "application/json",
                             "User-Agent": "artzain-local"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
        except (urllib.error.URLError, OSError) as exc:
            raise LocalError(
                f"Could not fetch the channel manifest from {source} ({exc}). "
                "Pass --manifest <url-or-file> (e.g. the stable.json artifact "
                "from the release run) or set COGNEXUS_CHANNEL_MANIFEST."
            ) from exc
    else:
        path = Path(source)
        if not path.is_file():
            raise LocalError(
                f"Manifest file not found: {path}. Pass --manifest with the "
                "path to a stable.json.")
        raw = path.read_text(encoding="utf-8")

    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LocalError(
            f"The manifest at {source} is not valid JSON — expected the "
            "stable.json the release workflow publishes.") from exc
    return validate_manifest(manifest, source)


def validate_manifest(manifest: Any, source: str = "<manifest>") -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise LocalError(f"The manifest at {source} is not a JSON object.")
    registry = str(manifest.get("registry") or "").strip().rstrip("/")
    version = str(manifest.get("version") or "").strip()
    images = manifest.get("images")
    if not registry or not version or not isinstance(images, dict):
        raise LocalError(
            f"The manifest at {source} is missing registry/version/images — "
            "it does not look like a stable-channel manifest.")
    for name in _REQUIRED_IMAGES:
        entry = images.get(name)
        digest = str((entry or {}).get("digest") or "")
        if not _DIGEST_RE.match(digest):
            raise LocalError(
                f"The manifest at {source} has no sha256 digest for {name} — "
                "refusing to install from an unpinned manifest.")
    return manifest


def image_refs(manifest: dict[str, Any]) -> dict[str, str]:
    """``repo -> registry/repo@sha256:...`` — digests only, never tags."""
    registry = str(manifest["registry"]).rstrip("/")
    return {
        name: f"{registry}/{name}@{manifest['images'][name]['digest']}"
        for name in _REQUIRED_IMAGES
    }


def _release_moment(release: dict[str, Any]) -> tuple[tuple[int, int, int] | None,
                                                    datetime | None]:
    """A release's date (from its version) and when its manifest was written."""
    day = None
    match = _RELEASE_DATE_RE.match(str(release.get("version") or ""))
    if match:
        day = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    written = None
    raw = str(release.get("generated_at") or "").strip()
    if raw:
        try:
            written = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if written.tzinfo is None:
                written = written.replace(tzinfo=timezone.utc)
        except ValueError:
            written = None
    return day, written


def compare_releases(candidate: dict[str, Any],
                     installed: dict[str, Any]) -> int | None:
    """``1`` when *candidate* is newer than *installed*, ``-1`` when older,
    ``0`` for the same release, ``None`` when the two cannot be ordered.

    A version is ``YYYY.MM.DD-<commit>``: the date orders two releases, and
    the time the manifest was written orders two of the same day. A commit
    id says nothing about order.
    """
    if candidate.get("version") == installed.get("version"):
        return 0
    c_day, c_written = _release_moment(candidate)
    i_day, i_written = _release_moment(installed)
    if c_day is None or i_day is None:
        return None
    if c_day != i_day:
        return 1 if c_day > i_day else -1
    if c_written is None or i_written is None or c_written == i_written:
        return None
    return 1 if c_written > i_written else -1


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_compose(manifest: dict[str, Any]) -> str:
    refs = image_refs(manifest)
    template = resources.files("artzain").joinpath(_COMPOSE_TEMPLATE).read_text(
        encoding="utf-8")
    return (template
            .replace("__CORE_IMAGE__", refs["cognexus-core"])
            .replace("__FRONTEND_IMAGE__", refs["cognexus-frontend"]))


def _render_env(existing: dict[str, str],
                ui_port_choice: int | None) -> tuple[str, bool]:
    """The .env content: keep existing values, generate only the missing.

    Returns ``(text, changed)``. ``ui_port_choice`` overrides the stored
    port when explicitly given (the ``--port`` flag); otherwise the stored
    value — or the default — stands.
    """
    values = dict(existing)
    changed = False
    for key, entropy in _ENV_SECRET_KEYS:
        if not values.get(key):
            values[key] = _secrets.token_urlsafe(entropy)
            changed = True
    if ui_port_choice is not None:
        if values.get("COGNEXUS_UI_PORT") != str(ui_port_choice):
            changed = True
        values["COGNEXUS_UI_PORT"] = str(ui_port_choice)
    elif not values.get("COGNEXUS_UI_PORT"):
        values["COGNEXUS_UI_PORT"] = str(_UI_PORT_DEFAULT)
        changed = True
    managed = [k for k, _ in _ENV_SECRET_KEYS] + ["COGNEXUS_UI_PORT"]
    lines = [f"{key}={values[key]}" for key in managed]
    # Preserve any extra keys the operator added (they own this file too).
    extras = [f"{k}={v}" for k, v in values.items() if k not in managed]
    return _ENV_HEADER + "\n".join(lines + extras) + "\n", changed


def read_env() -> dict[str, str]:
    env_file = _env_path()
    values: dict[str, str] = {}
    if not env_file.is_file():
        return values
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        val = val.strip()
        # Hand-edited files often quote values dotenv-style; compose strips
        # quotes, so this parser must too or the two disagree about the port.
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        values[key.strip()] = val
    return values


def ui_port() -> int:
    try:
        return int(read_env().get("COGNEXUS_UI_PORT") or _UI_PORT_DEFAULT)
    except ValueError:
        return _UI_PORT_DEFAULT


def base_url() -> str:
    """The dashboard's address, for links printed to the user."""
    return f"http://localhost:{ui_port()}"


def request_base_url() -> str:
    """The address this CLI's own requests use. The dashboard is published
    on 127.0.0.1 only, and ``localhost`` can resolve to ``::1`` first, where
    each connection would be refused (Windows took 2 s to try) before IPv4."""
    return f"http://127.0.0.1:{ui_port()}"


def _ensure_env(ui_port_choice: int | None = None) -> tuple[bool, bool]:
    """Create or REPAIR the .env; returns ``(created, repaired)``.

    Existing secret values are never overwritten; missing ones are filled
    in, so a hand-created .env (or one from an interrupted run) cannot
    leave the stack without a Postgres password.
    """
    # The workspace holds the stack's secrets and database dumps: its user's
    # alone, folders and files from the moment they exist.
    private_dir(workspace_dir())
    private_dir(backups_dir())
    existing = read_env()
    env_text, env_changed = _render_env(existing, ui_port_choice)
    if env_changed or not _env_path().is_file():
        _write_atomic(_env_path(), env_text, private=True)
    return not existing, bool(existing) and env_changed


def _save_pins(pins: dict[str, Any]) -> None:
    _write_atomic(_pins_path(), json.dumps(pins, indent=2, sort_keys=True))


def _release_fields(manifest: dict[str, Any]) -> dict[str, Any]:
    """What pins.json keeps of a release: enough to render it again with no
    manifest at hand, and to order it against another."""
    return {
        "version": manifest.get("version"),
        "registry": manifest.get("registry"),
        "images": manifest.get("images"),
        "source_commit": manifest.get("source_commit"),
        "generated_at": manifest.get("generated_at"),
        # Declared by the release when it has one: two releases with the
        # same epoch can read each other's database.
        "schema_epoch": manifest.get("schema_epoch"),
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _human(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    for unit, scale in (("KB", 1024), ("MB", 1024**2)):
        if size < scale * 1024:
            return f"{size / scale:.1f} {unit}"
    return f"{size / 1024**3:.1f} GB"


def _version_numbers(text: Any) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", str(text).split("+")[0])[:3])


def _cli_version() -> str:
    from artzain import __version__

    return __version__


def _cli_meets(minimum: Any) -> bool:
    """Whether this CLI is at least the ``min_cli`` a release declares."""
    wanted = _version_numbers(minimum or "")
    return not wanted or _version_numbers(_cli_version()) >= wanted


def _cli_too_old(release: dict[str, Any]) -> str | None:
    minimum = str(release.get("min_cli") or "").strip()
    if _cli_meets(minimum):
        return None
    return (f"Release {release.get('version')} needs artzain {minimum} or "
            f"later, and this is {_cli_version()}. Upgrade the CLI first: "
            "pip install -U artzain")


def ensure_workspace(manifest: dict[str, Any],
                     ui_port_choice: int | None = None) -> dict[str, Any]:
    """Apply a release: write compose.yaml + pins.json; create or repair
    the .env (see :func:`_ensure_env`).

    This is what changes the installed release. ``up`` calls it once, on
    the first run; after that only ``upgrade`` does.
    """
    env_created, env_repaired = _ensure_env(ui_port_choice)

    _write_atomic(_compose_path(), render_compose(manifest))
    pins = applied_pins() or {}
    pins.update(_release_fields(manifest))
    pins["applied_at"] = _now()
    _save_pins(pins)
    return {"workspace": str(workspace_dir()), "env_created": env_created,
            "env_repaired": env_repaired, "version": pins["version"]}


def applied_pins() -> dict[str, Any] | None:
    try:
        return json.loads(_pins_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _remember_install_id(payload: dict[str, Any]) -> None:
    """Persist the install id so ``--purge`` can demand it even when the
    stack is stopped — the normal state in which purges happen."""
    install_id = str(payload.get("install_id") or "").strip()
    pins = applied_pins()
    if not install_id or not pins or pins.get("install_id") == install_id:
        return
    pins["install_id"] = install_id
    _save_pins(pins)


def _is_release(pins: Any) -> bool:
    """Whether *pins* names a release well enough to render it."""
    try:
        validate_manifest(pins, str(_pins_path()))
    except LocalError:
        return False
    return True


def _pins_from_compose() -> dict[str, Any] | None:
    """The release compose.yaml was last rendered for, read back from its
    digest-pinned image lines. The version is not in that file."""
    try:
        text = _compose_path().read_text(encoding="utf-8")
    except OSError:
        return None
    found = {name: (registry, digest)
             for registry, name, digest in _PINNED_IMAGE_RE.findall(text)}
    if set(found) != set(_REQUIRED_IMAGES):
        return None
    registries = {registry for registry, _ in found.values()}
    if len(registries) != 1:
        return None
    return {
        "version": "unknown",
        "registry": registries.pop(),
        "images": {name: {"digest": digest}
                   for name, (_, digest) in found.items()},
        "recovered_from": "compose.yaml",
    }


def installed_release() -> dict[str, Any] | None:
    """The release this workspace runs, or ``None`` before the first install.

    pins.json is the record. When it is missing or damaged but compose.yaml
    is there, the record is rebuilt from the digests that file pins, so a
    start stays a start and never becomes an install of whatever the
    channel names today.
    """
    pins = applied_pins()
    if _is_release(pins):
        return pins
    recovered = _pins_from_compose()
    if recovered is None:
        return None
    if isinstance(pins, dict) and pins.get("install_id"):
        recovered["install_id"] = pins["install_id"]
    _save_pins(recovered)
    return recovered


def _db_volume_exists() -> bool:
    return _volume_exists(_DB_VOLUME)


def _refuse_orphaned_database() -> None:
    """A database volume whose password is gone cannot be opened by a new
    one: stop before a fresh .env is written over the gap."""
    if read_env().get("POSTGRES_PASSWORD"):
        return
    if not _db_volume_exists():
        return
    raise LocalError(
        "A database from an earlier install is here, but its settings file "
        f"is missing ({_env_path()}). Restore it from a backup with: "
        "artzain local restore <archive>. To start empty, run: "
        "artzain local down --purge")


# ---------------------------------------------------------------------------
# Doctor
# ---------------------------------------------------------------------------


def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _port_free(port: int) -> bool:
    """Whether the dashboard's port can be taken.

    A bind that is refused does not settle it. After a listener that had
    connections closes, the system keeps those closed connections for about
    a minute and refuses a plain bind for as long: `down` and then `up`
    within the minute met exactly that. Docker binds with address reuse and
    is not refused, so when the bind fails the port is taken only if
    something answers on it.
    """
    return _port_bindable(port) or not _port_answers(port)


def _port_answers(port: int) -> bool:
    """Whether a listener takes a connection on the port. Anything but a
    plain refusal (a timeout, say) counts as an answer: the cautious
    reading."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3.0):
            return True
    except ConnectionRefusedError:
        return False
    except OSError:
        return True


def _port_bindable(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        # No SO_REUSEADDR: on Windows it lets the bind SUCCEED against a
        # port that is actively in use, making this check pass exactly when
        # it should fail. SO_EXCLUSIVEADDRUSE (Windows-only) asks for the
        # strict semantics explicitly.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _arch() -> str:
    import platform

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("arm64", "aarch64"):
        return "arm64"
    return machine


def _on_windows() -> bool:
    return sys.platform == "win32"


def _docker_info() -> dict[str, Any] | None:
    """``docker info`` as fields. ``None``: the daemon did not answer.
    ``{}``: it answered in a form this CLI cannot read, so the checks that
    need a field are left out, not failed."""
    try:
        proc = _run(["docker", "info", "--format", "{{json .}}"])
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        info = json.loads(proc.stdout or "")
    except ValueError:
        return {}
    return info if isinstance(info, dict) else {}


def _compose_version() -> tuple[bool, str]:
    """``(present, version)``; the version is empty when it cannot be read."""
    try:
        proc = _run(["docker", "compose", "version", "--short"])
    except (OSError, subprocess.TimeoutExpired):
        return False, ""
    if proc.returncode != 0:
        return False, ""
    version = (proc.stdout or "").strip().lstrip("v")
    return True, version if _version_numbers(version) else ""


def _disk_folder(info: dict[str, Any]) -> Path:
    """Where the images and volumes land. Docker Desktop keeps them inside
    its VM, at a path this machine does not have: the workspace's disk is
    then the closest answer."""
    root = str(info.get("DockerRootDir") or "").strip()
    if root and Path(root).is_dir():
        return Path(root)
    return workspace_dir().parent


def _lock_state() -> str:
    """``free``, ``own`` (this process holds it), ``cleared`` (its process
    was gone, and the file is now removed), or ``held``."""
    lock = workspace_dir() / ".lock"
    try:
        text = lock.read_text(encoding="utf-8")
    except OSError:
        return "free"
    match = re.search(r"pid=(\d+)", text)
    if not match:
        return "held"
    pid = int(match.group(1))
    if pid == os.getpid():
        return "own"
    if _pid_alive(pid):
        return "held"
    try:
        lock.unlink()
    except OSError:
        return "held"
    return "cleared"


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        # os.kill(pid, 0) ENDS the process on Windows: ask for its exit code.
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied: it exists
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _registry_probe(registry: Any,
                    timeout: float = 10) -> tuple[bool, datetime | None]:
    """``(answered, the registry's clock)``. Any HTTP status is an answer:
    a registry asks an anonymous caller to sign in with a 401."""
    from email.utils import parsedate_to_datetime

    host = _registry_host(registry)
    if not host:
        return False, None
    local_host = host.split(":")[0] in ("localhost", "127.0.0.1")
    for scheme in ("https", "http") if local_host else ("https",):
        headers = None
        try:
            with urllib.request.urlopen(  # noqa: S310 - http(s) only, built here
                    urllib.request.Request(
                        f"{scheme}://{host}/v2/",
                        headers={"User-Agent": "artzain-local"}),
                    timeout=timeout) as resp:
                headers = resp.headers
        except urllib.error.HTTPError as exc:
            headers = exc.headers
        except (urllib.error.URLError, OSError):
            continue
        try:
            stamp = parsedate_to_datetime(str(headers.get("Date") or ""))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError, AttributeError):
            stamp = None
        return True, stamp
    return False, None


def _registry_answers(registry: Any) -> bool:
    return _registry_probe(registry)[0]


def _required_checks(port: int | None) -> list[tuple[str, bool, str]]:
    checks: list[tuple[str, bool, str]] = []
    port = port or ui_port()

    docker = shutil.which("docker") is not None
    checks.append((
        "docker installed", docker,
        "Install Docker Desktop (or Docker Engine + the compose plugin) from "
        "docs.docker.com/get-docker and re-run.",
    ))

    info: dict[str, Any] = {}
    if docker:
        answered = _docker_info()
        info = answered or {}
        checks.append((
            "docker daemon running", answered is not None,
            "Start Docker Desktop (or `systemctl start docker`) and wait for "
            "it to report running.",
        ))
        compose_v2, compose = _compose_version()
        checks.append((
            "docker compose v2", compose_v2,
            "Update Docker Desktop, or install the compose plugin "
            "(docs.docker.com/compose/install).",
        ))
        engine = str(info.get("ServerVersion") or "").strip()
        if _version_numbers(engine):
            checks.append((
                f"Docker Engine {engine}",
                _version_numbers(engine)[:2] >= _MIN_DOCKER,
                "Update Docker to 20.10 or later (docs.docker.com/get-docker).",
            ))
        if compose:
            checks.append((
                f"Docker Compose {compose}",
                _version_numbers(compose)[:2] >= _MIN_COMPOSE,
                "Update Docker Compose to 2.0 or later "
                "(docs.docker.com/compose/install).",
            ))
        memory = info.get("MemTotal")
        if isinstance(memory, int) and memory > 0:
            checks.append((
                f"memory for Docker ({_human(memory)})",
                memory >= _MIN_MEMORY_BYTES,
                "Give Docker at least 2 GB of memory (Docker Desktop: "
                "Settings, Resources), then run this again.",
            ))

    arch = _arch()
    checks.append((
        f"cpu architecture ({arch})", arch in ("amd64", "arm64"),
        "Published images cover amd64 and arm64 only — run on an x86-64 or "
        "ARM64 host.",
    ))

    running = _stack_running()
    port_ok = _port_free(port) or running
    checks.append((
        f"port {port} available", port_ok,
        f"Something else is listening on {port} — stop it, or re-run with "
        f"`artzain local up --port <port>` (stored in {_env_path()}).",
    ))

    try:
        free = shutil.disk_usage(str(_disk_folder(info))).free
    except OSError:
        free = _MIN_FREE_BYTES
    checks.append((
        "free disk (>= 2 GB)", free >= _MIN_FREE_BYTES,
        "Free some disk space — the images and database need about 2 GB.",
    ))

    if docker:
        orphaned = (not read_env().get("POSTGRES_PASSWORD")
                    and _db_volume_exists())
        checks.append((
            "the database has its settings file", not orphaned,
            "A database from an earlier install is here without its "
            f"settings file ({_env_path()}): restore it with `artzain local "
            "restore <archive>`, or start empty with `artzain local down "
            "--purge`.",
        ))

    lock = _lock_state()
    checks.append((
        ("a stale lock was cleared" if lock == "cleared"
         else "no other artzain local command is running"),
        lock != "held",
        "Another `artzain local` command holds the lock. Wait for it to "
        f"finish, or if none is running delete {workspace_dir() / '.lock'}.",
    ))
    return checks


def doctor_checks(port: int | None = None) -> list[tuple[str, bool, str]]:
    """``(name, ok, remedy)`` triples; remedy is one actionable sentence.

    These are the checks a start depends on. None of them uses the network,
    so `up` works offline."""
    return _required_checks(port)


def _advisory_checks(info: dict[str, Any]) -> list[tuple[str, bool, str]]:
    """What an install or an upgrade needs from the network, and what is
    worth knowing. A failure here is a warning."""
    checks: list[tuple[str, bool, str]] = []
    source = manifest_source(None)
    try:
        channel: dict[str, Any] | None = load_manifest(
            source, timeout=_NOTICE_TIMEOUT_S)
    except LocalError:
        channel = None
    checks.append((
        "the channel manifest answers", channel is not None,
        f"{source} did not answer. A start does not need it; an install or "
        "an upgrade does.",
    ))
    registry = (channel or applied_pins() or {}).get("registry")
    if registry:
        answered, there = _registry_probe(registry)
        checks.append((
            f"the image registry answers ({_registry_host(registry)})",
            answered,
            "The image registry did not answer. A start of an installed "
            "release does not need it; pulling images does.",
        ))
        if there is not None:
            skew = abs((datetime.now(timezone.utc) - there).total_seconds())
            checks.append((
                "this machine's clock agrees with the registry's",
                skew <= _MAX_CLOCK_SKEW_S,
                f"This machine's clock is {int(skew)} seconds away from the "
                "registry's. Set the clock: image pulls and signature "
                "checks fail on a wrong one.",
            ))
    if channel is not None:
        checks.append((
            f"this CLI ({_cli_version()}) can install the channel's release",
            _cli_too_old(channel) is None,
            "Upgrade the CLI first: pip install -U artzain",
        ))
    if _on_windows() and info.get("KernelVersion"):
        kernel = str(info.get("KernelVersion")).lower()
        checks.append((
            "Docker runs on WSL 2", "wsl2" in kernel or "microsoft" in kernel,
            "Docker Desktop is not using WSL 2. Turn on Settings, General, "
            "Use the WSL 2 based engine: the stack is tested on it.",
        ))
    return checks


def doctor_report(port: int | None = None,
                  network: bool = False) -> list[dict[str, Any]]:
    """Every check as fields. ``level`` is ``required`` or ``advisory``."""
    report = [{"name": name, "ok": ok, "level": "required", "remedy": remedy}
              for name, ok, remedy in doctor_checks(port)]
    if network:
        info = _docker_info() or {} if shutil.which("docker") else {}
        report += [{"name": name, "ok": ok, "level": "advisory",
                    "remedy": remedy}
                   for name, ok, remedy in _advisory_checks(info)]
    return report


def _stack_running() -> bool:
    if not _compose_path().is_file():
        return False
    try:
        out = _compose(["ps", "--quiet"], check=False)
        return bool(out.stdout.strip())
    except LocalError:
        return False


# ---------------------------------------------------------------------------
# Compose + HTTP plumbing
# ---------------------------------------------------------------------------


def _compose_cmd(args: list[str]) -> list[str]:
    return ["docker", "compose", "-f", str(_compose_path()),
            "--env-file", str(_env_path()), "-p", _PROJECT, *args]


def _compose_env() -> dict[str, str]:
    """This process's environment minus every variable compose.yaml
    interpolates.

    Compose ranks the calling shell's variables above ``--env-file``, so an
    exported ``COGNEXUS_UNREGISTERED_AGENTS=allow`` (a shell profile, a CI
    job, a leftover dev export) would silently undo ``deny`` in the
    workspace .env, and an exported ``POSTGRES_PASSWORD`` would not match
    the volume it initialised. The .env is the only source for them.
    """
    template = resources.files("artzain").joinpath(_COMPOSE_TEMPLATE).read_text(
        encoding="utf-8")
    interpolated = set(_INTERPOLATED_RE.findall(template))
    return {k: v for k, v in os.environ.items() if k not in interpolated}


def _compose(args: list[str], check: bool = True,
             timeout: int | None = 900,
             stream: bool = False) -> subprocess.CompletedProcess:
    """Run ``docker compose`` on the workspace's stack.

    With *stream*, compose writes straight to the terminal: a first pull
    moves about a gigabyte, and captured output showed nothing for as long
    as that took.
    """
    capture: dict[str, Any] = {} if stream else {"capture_output": True,
                                                 "text": True}
    try:
        proc = subprocess.run(_compose_cmd(args), timeout=timeout,
                              env=_compose_env(), **capture)
    except FileNotFoundError as exc:
        raise LocalError("docker is not installed — run `artzain local "
                         "doctor` for the fix.") from exc
    except subprocess.TimeoutExpired as exc:
        raise LocalError(f"`docker compose {args[0]}` timed out after "
                         f"{timeout}s.") from exc
    if check and proc.returncode != 0:
        if stream:
            raise LocalError(f"`docker compose {' '.join(args)}` failed. "
                             "The lines above show why.")
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-8:]
        raise LocalError(
            f"`docker compose {' '.join(args)}` failed:\n  " + "\n  ".join(tail))
    return proc


def _get_json(path: str, timeout: float = 5.0) -> dict[str, Any] | None:
    """GET a local engine endpoint; ``None`` means unreachable/not JSON —
    an answer, not an error, on a stack that may simply not be up yet."""
    try:
        with urllib.request.urlopen(f"{request_base_url()}{path}",
                                    timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


def fetch_health(timeout: float = 5.0) -> dict[str, Any] | None:
    return _get_json("/health", timeout=timeout)


def wait_healthy(timeout_s: int = _HEALTH_TIMEOUT_S,
                 sleep: Callable[[float], None] | None = None,
                 log: Callable[[str], None] = lambda s: None) -> dict[str, Any]:
    import time

    sleep = sleep or time.sleep
    deadline = time.monotonic() + timeout_s
    last = "the engine to answer /health"
    while time.monotonic() < deadline:
        payload = fetch_health()
        if payload:
            status = payload.get("status")
            if status == "healthy":
                return payload
            last = f"status={status} (db={payload.get('db_connected')})"
        log(f"waiting on {last} ...")
        sleep(3)
    raise LocalError(
        f"The engine did not report healthy within {timeout_s}s (last: "
        f"{last}). `artzain local logs engine` shows why.")


def _api_post(path: str, body: dict[str, Any],
              timeout: float = 30.0) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{request_base_url()}{path}", data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            # A gateway's HTML error page is still the only diagnostic the
            # caller has — keep it, don't flatten it to {}.
            return exc.code, {"detail": raw[:300]}
    except (urllib.error.URLError, OSError) as exc:
        raise LocalError(f"Could not reach the engine at {request_base_url()}: "
                         f"{exc}") from exc


def login_session(email: str, password: str) -> str:
    """Email/password login against the LOCAL engine; returns the JWT.

    The activate flow's fallback for operators who never minted an API key
    — which, on an expired trial, they can no longer do.
    """
    status, payload = _api_post("/api/auth/login",
                                {"email": email, "password": password})
    if status == 200 and payload.get("mfa_required"):
        raise LocalError(
            "This account has two-factor enabled, which the CLI login cannot "
            "complete. Sign in on the dashboard and create an API key there "
            "(Account -> API keys), then set COGNEXUS_API_KEY and retry.")
    token = payload.get("token") if status == 200 else None
    if not token:
        detail = payload.get("detail")
        raise LocalError(f"Sign-in failed (HTTP {status}): "
                         f"{detail or 'invalid email or password'}")
    return str(token)


def bootstrap_state(retries: int = 3,
                    sleep: Callable[[float], None] | None = None) -> dict[str, Any]:
    """The /welcome pre-check, with the *reason* preserved.

    ``unreachable`` (transient) must never be mistaken for
    ``already_bootstrapped`` — that mistake sent fresh installs to a login
    page with zero accounts.
    """
    import time

    sleep = sleep or time.sleep
    for attempt in range(retries):
        state = _get_json("/api/auth/bootstrap-status", timeout=10)
        if isinstance(state, dict) and "available" in state:
            return state
        if attempt < retries - 1:
            sleep(2)
    return {"available": False, "reason": "unreachable"}


def first_run_plan() -> tuple[str, str]:
    """``(url, note)`` for the end of ``up`` — a pure decision, testable.

    * available            -> the one-time /welcome URL.
    * already_bootstrapped -> /login.
    * disabled             -> /login, with a note (no token configured).
    * unreachable/unavailable -> STILL the /welcome URL (the page guards
      itself), plus an honest note and the headless fallback.
    """
    token = read_env().get("COGNEXUS_BOOTSTRAP_TOKEN") or ""
    state = bootstrap_state()
    reason = state.get("reason")
    welcome = f"{base_url()}/welcome?token={token}" if token else ""
    if state.get("available") and welcome:
        return welcome, "The account you create there is the platform admin."
    if reason == "already_bootstrapped" or not welcome:
        return f"{base_url()}/login", "This install already has an account."
    if reason == "disabled":
        return (f"{base_url()}/login",
                "Bootstrap is disabled on this deployment (no token "
                "configured server-side).")
    return (welcome,
            "The first-run status probe did not answer; if that page says "
            "the install is already set up, sign in at /login instead — or "
            "run `artzain local create-admin --email you@example.com`.")


# ---------------------------------------------------------------------------
# Commands (printing lives here; cli.py stays a thin veneer)
# ---------------------------------------------------------------------------


def run_doctor(port: int | None = None, out=None, network: bool = False,
               as_json: bool = False) -> bool:
    """Print the checks; ``True`` when every required one passes.

    With *network*, the advisory checks run too (the channel, the registry,
    the clock). They warn and never fail: a start works offline.
    """
    out = out or sys.stdout
    report = doctor_report(port, network=network)
    ok_all = all(check["ok"] for check in report
                 if check["level"] == "required")
    if as_json:
        print(json.dumps({"ok": ok_all, "checks": report}, indent=2), file=out)
        return ok_all
    for check in report:
        mark = ("ok " if check["ok"]
                else "FAIL" if check["level"] == "required" else "warn")
        print(f"  [{mark}] {check['name']}", file=out)
        if not check["ok"]:
            print(f"        -> {check['remedy']}", file=out)
    return ok_all


def newer_release(installed: dict[str, Any],
                  timeout: float = _NOTICE_TIMEOUT_S) -> dict[str, Any] | None:
    """The channel's release when it is newer than *installed*; ``None``
    when it is not, when the channel does not answer in time, or when
    ``ARTZAIN_NO_UPDATE_CHECK`` is set. Never raises: a start does not
    depend on the channel."""
    if (os.environ.get("ARTZAIN_NO_UPDATE_CHECK") or "").strip() not in ("", "0"):
        return None
    try:
        manifest = load_manifest(manifest_source(None), timeout=timeout)
    except LocalError:
        return None
    return manifest if compare_releases(manifest, installed) in (1, None) else None


def _start_installed(installed: dict[str, Any], manifest_src: str | None,
                     port: int | None, out) -> None:
    """Render the installed release again and leave it as it is."""
    pending = installed.get("pending")
    if isinstance(pending, dict):
        raise LocalError(
            f"An upgrade to {pending.get('version')} did not finish. To "
            "resume it, run: artzain local upgrade. To go back, run: "
            "artzain local rollback")
    asked = (manifest_src or "").strip()
    if asked and load_manifest(asked).get("version") != installed.get("version"):
        raise LocalError(
            f"ArtzAIn is already installed (release {installed.get('version')}). "
            "To change the release, run: artzain local upgrade")
    _, env_repaired = _ensure_env(port)
    _write_atomic(_compose_path(), render_compose(installed))
    note = ", .env repaired" if env_repaired else ""
    print(f"Workspace: {workspace_dir()} "
          f"(release {installed.get('version')}{note})", file=out)


def run_up(manifest_src: str | None, open_browser: bool = True,
           port: int | None = None, out=None) -> None:
    """Install on the first run; start the installed release on every other.

    Only ``upgrade`` moves the engine. A start that re-pinned to the
    channel's release was an upgrade nobody asked for, taken with no backup.
    """
    out = out or sys.stdout
    with _workspace_lock():
        print("Preflight:", file=out)
        if not run_doctor(port=port, out=out):
            raise LocalError("Fix the checks above and re-run "
                             "`artzain local up`.")
        _refuse_orphaned_database()

        installed = installed_release()
        if installed is None:
            source = manifest_source(manifest_src)
            print(f"Channel manifest: {source}", file=out)
            manifest = load_manifest(source)
            too_old = _cli_too_old(manifest)
            if too_old:
                raise LocalError(too_old)
            state = ensure_workspace(manifest, ui_port_choice=port)
            note = (", secrets generated" if state["env_created"]
                    else ", .env repaired" if state["env_repaired"] else "")
            print(f"Workspace: {state['workspace']} "
                  f"(release {state['version']}{note})", file=out)
            print("Starting the stack. The first run pulls the images, "
                  "about 1 GB.", file=out)
        else:
            _start_installed(installed, manifest_src, port, out)
            print("Starting the stack.", file=out)

        _compose(["up", "-d", "--remove-orphans"], stream=True)
        payload = wait_healthy(log=lambda s: print(f"  {s}", file=out))
        _remember_install_id(payload)
        print(f"Engine healthy - profile={payload.get('profile')}, "
              f"install {payload.get('install_id') or 'pending'}", file=out)

    if installed is not None:
        newer = newer_release(installed)
        if newer is not None:
            print(f"A newer release is available: {newer.get('version')}. "
                  "Run: artzain local upgrade", file=out)

    url, note = first_run_plan()
    print(f"\nFirst run: open {url}", file=out)
    print(f"  {note}", file=out)
    if open_browser:
        import webbrowser

        webbrowser.open(url)
    print("\n  status : artzain local status\n  stop   : artzain local down",
          file=out)


def _require_install() -> None:
    if not _compose_path().is_file():
        raise LocalError("Nothing installed yet. Run: artzain local up")


def run_logs(service: str | None, follow: bool = False,
             since: str | None = None) -> None:
    """The stack's logs, so no instruction has to name the compose project."""
    _require_install()
    args = ["logs"]
    if follow:
        args.append("--follow")
    elif not since:
        args += ["--tail", "200"]
    if since:
        args += ["--since", since]
    if service:
        name = _SERVICES.get(service.strip().lower())
        if name is None:
            raise LocalError(
                f"Unknown service: {service}. Choose engine, dashboard or "
                "database, or leave it out for all three.")
        args.append(name)
    try:
        # No deadline: a followed log runs until the user stops it.
        _compose(args, check=not follow, timeout=None, stream=True)
    except KeyboardInterrupt:
        pass


def run_restart(out=None) -> None:
    """Restart the installed release. Changes nothing else."""
    out = out or sys.stdout
    _require_install()
    with _workspace_lock():
        _compose(["restart"])
        payload = wait_healthy(log=lambda s: print(f"  {s}", file=out))
        _remember_install_id(payload)
    print(f"Restarted. The engine is {payload.get('status')}.", file=out)


def run_status(manifest_src: str | None, out=None) -> None:
    out = out or sys.stdout
    pins = applied_pins()
    print(f"Workspace : {workspace_dir()}", file=out)
    print(f"Applied   : {pins.get('version') if pins else '(never installed)'}",
          file=out)
    payload = fetch_health()
    if not payload:
        print(f"Engine    : not reachable at {base_url()} — "
              "`artzain local up` starts it.", file=out)
    else:
        print(f"Engine    : {payload.get('status')} "
              f"(profile={payload.get('profile')})", file=out)
        trial = payload.get("trial") or {}
        # The end date is what an operator checks after applying a trial
        # extension: /health carries it, the days added need a signed-in read.
        ends = str(trial.get("expires_at") or "")[:10]
        if trial.get("applies"):
            if trial.get("expired"):
                print("Trial     : EXPIRED" + (f" (ended {ends})" if ends else "") +
                      " — new connectors/agents/keys are paused; decisions "
                      "keep sealing. Import a licence certificate or a trial "
                      "extension file from CogNEXUS: artzain local activate "
                      "<file.json> (it can sign you in with your dashboard "
                      "email — no API key needed).", file=out)
            else:
                print(f"Trial     : {trial.get('days_remaining')} day(s) "
                      "remaining" + (f", ends {ends}" if ends else ""), file=out)
        print(f"Dashboard : {base_url()}/dashboard.html", file=out)
    if pins:
        try:
            manifest = load_manifest(manifest_source(manifest_src))
            order = compare_releases(manifest, pins)
            if order == 0:
                print("Update    : up to date with the stable channel.",
                      file=out)
            elif order == -1:
                print(f"Update    : none. The channel's release "
                      f"({manifest.get('version')}) is older than this one.",
                      file=out)
            else:
                print(f"Update    : {manifest.get('version')} is available — "
                      "`artzain local upgrade`.", file=out)
        except LocalError:
            print("Update    : channel manifest unreachable (offline is "
                  "fine — check again later).", file=out)
        pending = pins.get("pending")
        if isinstance(pending, dict):
            print(f"Upgrade   : an upgrade to {pending.get('version')} did not "
                  "finish. Resume it with `artzain local upgrade`, or go back "
                  "with `artzain local rollback`.", file=out)
    files = _backup_files()
    if files:
        total = sum(path.stat().st_size for path in files)
        print(f"Backups   : {len(files)} file(s), {_human(total)} in "
              f"{backups_dir()}", file=out)


# ---------------------------------------------------------------------------
# Backup archives
# ---------------------------------------------------------------------------


def _run_out(cmd: list[str], sink, timeout: int = 1800) -> tuple[int, int, str]:
    """Run *cmd* and copy its stdout into *sink*, byte for byte.

    Returns ``(returncode, bytes, the end of stderr)``. Binary end to end:
    a text-mode capture decoded with the locale codec (cp1252 on Windows)
    either crashed on the first emoji or silently changed the one artifact
    a backup exists to protect, and held the whole dump in memory besides.
    Stderr goes to a file, so a process that writes a lot of it cannot
    stall on a full pipe.
    """
    written = 0
    with tempfile.TemporaryFile() as err:
        # No stdin: `compose exec` and `compose run` read it when it is
        # there, and it may hold the answer to a question still to be asked.
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=err,
                                env=_compose_env())
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(_CHUNK)
            if not chunk:
                break
            sink.write(chunk)
            written += len(chunk)
        returncode = proc.wait(timeout=timeout)
        err.seek(0)
        tail = err.read()[-500:].decode("utf-8", errors="replace").strip()
    return returncode, written, tail


def _run_in(cmd: list[str], chunks: Iterable[bytes],
            timeout: int = 3600) -> tuple[int, str]:
    """Run *cmd* and feed it *chunks* on stdin; ``(returncode, stderr end)``."""
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                stdout=subprocess.DEVNULL, stderr=err,
                                env=_compose_env())
        assert proc.stdin is not None
        try:
            for chunk in chunks:
                proc.stdin.write(chunk)
            proc.stdin.close()
        except OSError:
            # The process ended before it read everything: its status and
            # stderr say why.
            pass
        returncode = proc.wait(timeout=timeout)
        err.seek(0)
        tail = err.read()[-500:].decode("utf-8", errors="replace").strip()
    return returncode, tail


def _read_chunks(fileobj) -> Iterator[bytes]:
    while True:
        chunk = fileobj.read(_CHUNK)
        if not chunk:
            return
        yield chunk


def _backup_files() -> list[Path]:
    """The archives (and earlier versions' dumps) in the backup folder."""
    try:
        return sorted(p for p in backups_dir().iterdir()
                      if p.is_file() and not p.name.startswith("."))
    except OSError:
        return []


def _when(meta: dict[str, Any]) -> str:
    """``2027-01-12 at 14:02 UTC`` from an archive's ``created_at``."""
    taken = str(meta.get("created_at") or "")
    if len(taken) < 16:
        return "an unknown time"
    return f"{taken[:10]} at {taken[11:16]} UTC"


def _add_member(tar: tarfile.TarFile, name: str, source: Path | bytes) -> None:
    """One plain 0600 member: no owner, no path from this machine."""
    info = tarfile.TarInfo(name)
    info.mode = 0o600
    info.mtime = int(time.time())
    if isinstance(source, bytes):
        info.size = len(source)
        tar.addfile(info, io.BytesIO(source))
        return
    info.size = source.stat().st_size
    with source.open("rb") as fh:
        tar.addfile(info, fh)


def create_backup(kind: str, out=None, target: Path | None = None) -> Path:
    """Write one private archive of this install and return its path.

    It holds the database dump, the audit signing keys, ``.env`` and
    ``pins.json``: without the keys a restored ledger cannot be verified,
    and without ``.env`` it cannot be opened. Nothing is left behind when a
    part cannot be read.
    """
    out = out or sys.stdout
    installed = installed_release()
    if installed is None:
        raise LocalError("Nothing installed yet. Run: artzain local up")
    private_dir(backups_dir())
    if target is None:
        target = _backup_target(kind)
    work = backups_dir() / f".partial-{target.stem}"
    partial = target.with_name(target.name + ".partial")
    refusing = ("; refusing to upgrade without one" if kind == "pre-upgrade"
                else "")

    def failed(what: str, detail: str = "", hint: str = "") -> LocalError:
        return LocalError(
            f"{what}, so no backup was written{refusing}.{hint}"
            f"{' Details: ' + detail if detail else ''}")

    try:
        try:
            env_bytes = _env_path().read_bytes()
            pins_bytes = _pins_path().read_bytes()
        except OSError as exc:
            raise failed(f"The settings of this install could not be read "
                         f"({exc})") from exc
        private_dir(work)
        dump = work / "database.sql.gz"
        # The whole database: 0600 from the moment the file exists.
        with os.fdopen(open_private(dump), "wb") as raw, \
                gzip.GzipFile(filename="database.sql", mode="wb",
                              fileobj=raw) as fh:
            returncode, written, detail = _run_out(_compose_cmd(
                ["exec", "-T", "postgres", "pg_dump", "-U", "cognexus",
                 "-d", "cognexus"]), fh)
        if returncode != 0 or written < _MIN_DUMP_BYTES:
            raise failed("The database could not be dumped", detail,
                         " Is the stack running? Start it with: "
                         "artzain local up")
        keys = work / "audit-keys.tar"
        with os.fdopen(open_private(keys), "wb") as fh:
            # A one-off container, so the keys are read whether or not the
            # engine itself is up.
            returncode, _, detail = _run_out(_compose_cmd(
                ["run", "--rm", "--no-deps", "-T", "analyzer", "tar", "-C",
                 _KEYS_DIR, "-cf", "-", "."]), fh)
        if returncode != 0:
            raise failed("The audit signing keys could not be copied", detail)
        meta = {
            "format": _BACKUP_FORMAT,
            "kind": kind,
            "created_at": _now(),
            "install_id": installed.get("install_id"),
            "version": installed.get("version"),
            "cli": _cli_version(),
            "database_bytes": written,
        }
        with os.fdopen(open_private(partial), "wb") as raw, \
                tarfile.open(fileobj=raw, mode="w") as tar:
            _add_member(tar, "backup.json",
                        json.dumps(meta, indent=2, sort_keys=True).encode())
            _add_member(tar, "database.sql.gz", dump)
            _add_member(tar, "audit-keys.tar", keys)
            _add_member(tar, "env", env_bytes)
            _add_member(tar, "pins.json", pins_bytes)
        replace_file(partial, target)
    except FileNotFoundError as exc:
        raise LocalError("docker is not installed — run `artzain local "
                         "doctor` for the fix.") from exc
    except (OSError, subprocess.TimeoutExpired, tarfile.TarError) as exc:
        raise failed(f"The backup could not be written ({exc})") from exc
    finally:
        shutil.rmtree(work, ignore_errors=True)
        try:
            partial.unlink()
        except OSError:
            pass
    print(f"Backup: {target} ({_human(target.stat().st_size)})", file=out)
    print("This file contains your signing keys and secrets. Keep it as you "
          "keep a password.", file=out)
    return target


def _backup_target(kind: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = backups_dir() / f"{kind}-{stamp}.tar"
    serial = 1
    while target.exists():
        serial += 1
        target = backups_dir() / f"{kind}-{stamp}-{serial}.tar"
    return target


def read_backup(path: Path) -> dict[str, Any]:
    """An archive's ``backup.json``, after checking that every part is there."""
    path = Path(path)
    if not path.is_file():
        raise LocalError(f"No backup at {path}.")
    if path.name.endswith(".sql.gz"):
        raise LocalError(
            f"{path} is a database dump made by an earlier version of this "
            "CLI. It holds no signing keys and no settings, so it cannot be "
            "restored as a backup. `artzain local backup` writes one that can.")
    try:
        with tarfile.open(path) as tar:
            names = set(tar.getnames())
            for part in _BACKUP_PARTS:
                if part not in names:
                    raise LocalError(f"The backup at {path} is missing {part}.")
            source = tar.extractfile("backup.json")
            meta = json.load(source) if source is not None else None
    except (tarfile.TarError, OSError, ValueError) as exc:
        raise LocalError(f"{path} is not an ArtzAIn backup ({exc}).") from exc
    if not isinstance(meta, dict) or meta.get("format") != _BACKUP_FORMAT:
        raise LocalError(
            f"{path} is not an ArtzAIn backup this CLI can read. A newer "
            "CLI may have written it: pip install -U artzain")
    return meta


def prune_backups() -> int:
    """Remove pre-upgrade backups past the newest few; returns how many.

    Archives made by hand and the ones a rollback kept are never removed,
    and neither is the one the next rollback would need.
    """
    pins = applied_pins() or {}
    needed = {str(record.get("backup"))
              for record in (pins.get("previous"), pins.get("pending"))
              if isinstance(record, dict) and record.get("backup")}
    made_by_upgrades = sorted(
        (p for p in _backup_files() if p.name.startswith("pre-upgrade-")),
        key=lambda p: p.name, reverse=True)
    removed = 0
    for path in made_by_upgrades[_KEEP_PRE_UPGRADE:]:
        if str(path) in needed:
            continue
        try:
            path.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def run_backup(prune: bool = False, out=None) -> None:
    out = out or sys.stdout
    if installed_release() is None:
        raise LocalError("Nothing installed yet. Run: artzain local up")
    with _workspace_lock():
        if prune:
            removed = prune_backups()
            print(f"Removed {removed} backup(s). Kept: the newest "
                  f"{_KEEP_PRE_UPGRADE} taken by upgrades, the one a "
                  "rollback needs, and every backup made by hand.", file=out)
            return
        create_backup("backup", out=out)


# ---------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------


def _start_database() -> None:
    """Bring the database up alone and wait until it takes connections."""
    _compose(["up", "-d", "postgres"])
    for _ in range(40):
        ready = _compose(["exec", "-T", "postgres", "pg_isready", "-U",
                          "cognexus"], check=False, timeout=30)
        if ready.returncode == 0:
            return
        _sleep(2)
    raise LocalError("The database did not start. `artzain local logs "
                     "database` shows why.")


def _restore_archive(path: Path, out) -> dict[str, Any]:
    """Put an archive's four parts back and start the stack; returns the
    pins it restored. The caller holds the lock and has asked the user.

    Nothing of this install is replaced until the backup has loaded whole:
    the dump goes into a scratch database that takes the real one's name
    only at the end, and the keys are unpacked beside the live ones first.
    A backup that turns out to be unreadable leaves the install as it was.
    """
    stage = f"{_KEYS_DIR}/.restore"
    with tarfile.open(path) as tar:

        def member(name: str):
            source = tar.extractfile(name)
            if source is None:
                raise LocalError(f"The backup at {path} is missing {name}.")
            return source

        env_text = member("env").read().decode("utf-8")
        try:
            pins = json.loads(member("pins.json").read().decode("utf-8"))
        except ValueError as exc:
            raise LocalError(f"The backup at {path} does not say which "
                             "release it holds.") from exc
        if not _is_release(pins):
            raise LocalError(f"The backup at {path} does not say which "
                             "release it holds.")
        pins.pop("pending", None)
        password = ""
        for line in env_text.splitlines():
            key, _, value = line.strip().partition("=")
            if key == "POSTGRES_PASSWORD":
                password = value.strip().strip("\"'")

        private_dir(workspace_dir())
        private_dir(backups_dir())
        if _compose_path().is_file():
            print("Stopping the stack.", file=out)
            _compose(["down"])
        else:
            _write_atomic(_compose_path(), render_compose(pins))
        if not _env_path().is_file():
            # Nothing here to keep, and compose cannot run without one.
            _write_atomic(_env_path(), env_text, private=True)

        print("Starting the database.", file=out)
        _start_database()
        unchanged = ("Nothing of this install was replaced. Start it again "
                     "with: artzain local up")
        try:
            print("Reading the audit signing keys.", file=out)
            returncode, detail = _run_in(_compose_cmd(
                ["run", "--rm", "--no-deps", "-T", "analyzer", "sh", "-c",
                 f"rm -rf {stage} && mkdir {stage} && tar -C {stage} -xf -"]),
                _read_chunks(member("audit-keys.tar")))
            if returncode != 0:
                raise LocalError(
                    "The audit signing keys in the backup could not be "
                    f"read. {unchanged}"
                    f"{' Details: ' + detail if detail else ''}")

            print("Loading the database.", file=out)
            # The role takes the password of the restored .env, which the
            # engine will use: the volume may have been initialised with
            # another (a purge, then a fresh install). It travels on stdin,
            # never on a command line, and only once the load is whole.
            before = (
                "DROP DATABASE IF EXISTS cognexus_restore WITH (FORCE);\n"
                "CREATE DATABASE cognexus_restore OWNER cognexus;\n"
                "\\connect cognexus_restore\n").encode("utf-8")
            quoted = password.replace("'", "''")
            after = (
                "\n\\connect postgres\n"
                "DROP DATABASE IF EXISTS cognexus WITH (FORCE);\n"
                "ALTER DATABASE cognexus_restore RENAME TO cognexus;\n"
                f"ALTER ROLE cognexus PASSWORD '{quoted}';\n").encode("utf-8")

            def script() -> Iterator[bytes]:
                yield before
                with gzip.GzipFile(fileobj=member("database.sql.gz")) as dump:
                    yield from _read_chunks(dump)
                yield after

            returncode, detail = _run_in(_compose_cmd(
                ["exec", "-T", "postgres", "psql", "-U", "cognexus", "-d",
                 "postgres", "-v", "ON_ERROR_STOP=1", "-q"]), script())
            if returncode != 0:
                raise LocalError(
                    "The database in the backup could not be loaded. "
                    f"{unchanged}{' Details: ' + detail if detail else ''}")
        except FileNotFoundError as exc:
            raise LocalError("docker is not installed — run `artzain local "
                             "doctor` for the fix.") from exc
        except (OSError, subprocess.TimeoutExpired, EOFError) as exc:
            raise LocalError(f"The backup at {path} could not be read "
                             f"({exc}). {unchanged}") from exc

    # The backup is in. From here the install is the backup's.
    _compose(["run", "--rm", "--no-deps", "-T", "analyzer", "sh", "-c",
              f"find {_KEYS_DIR} -mindepth 1 -maxdepth 1 ! -name .restore "
              f"-exec rm -rf {{}} + && cp -a {stage}/. {_KEYS_DIR}/ && "
              f"rm -rf {stage}"])
    _write_atomic(_env_path(), env_text, private=True)
    _save_pins(pins)
    _write_atomic(_compose_path(), render_compose(pins))

    print("Starting the stack.", file=out)
    _compose(["up", "-d", "--remove-orphans"], stream=True)
    payload = wait_healthy(log=lambda s: print(f"  {s}", file=out))
    _remember_install_id(payload)
    return applied_pins() or pins


def run_restore(archive: str, force: bool = False,
                confirm: Callable[[str], str] = input, out=None) -> None:
    out = out or sys.stdout
    path = Path(archive).expanduser()
    meta = read_backup(path)
    with _workspace_lock():
        here = str((applied_pins() or {}).get("install_id") or "").strip()
        theirs = str(meta.get("install_id") or "").strip()
        if here and theirs and here != theirs and not force:
            raise LocalError(
                f"This backup is from another install ({theirs}); this "
                f"workspace is {here}. To restore it here anyway, add --force.")
        expected = theirs or "restore-cognexus"
        print("Restore replaces this install's database, audit signing keys "
              f"and settings with the backup taken on {_when(meta)} "
              f"(release {meta.get('version')}).", file=out)
        print("Decisions sealed after that time leave the ledger.", file=out)
        typed = confirm(f"Type '{expected}' to continue: ").strip()
        if typed != expected:
            print("Not confirmed. Nothing was changed.", file=out)
            return
        pins = _restore_archive(path, out)
    print(f"Restored release {pins.get('version')} from {path}. The engine "
          "is healthy.", file=out)


# ---------------------------------------------------------------------------
# Upgrade
# ---------------------------------------------------------------------------


def _database_bytes() -> int | None:
    """The database's size on disk, or ``None`` when it cannot be asked."""
    try:
        proc = _compose(["exec", "-T", "postgres", "psql", "-U", "cognexus",
                         "-d", "cognexus", "-Atc",
                         "select pg_database_size('cognexus')"],
                        check=False, timeout=30)
        return int((proc.stdout or "").strip()) if proc.returncode == 0 else None
    except (LocalError, ValueError):
        return None


def _free_bytes() -> int | None:
    for folder in (backups_dir(), workspace_dir(), workspace_dir().parent):
        try:
            return shutil.disk_usage(str(folder)).free
        except OSError:
            continue
    return None


def _registry_host(registry: Any) -> str:
    return str(registry or "").split("/")[0]


_ORDER_NAMES = {1: "newer", -1: "older", 0: "same", None: "unknown"}


def upgrade_plan(installed: dict[str, Any],
                 target: dict[str, Any]) -> dict[str, Any]:
    """What an upgrade to *target* would do, and what stops it. Reads only."""
    order = compare_releases(target, installed)
    blocked: list[str] = []
    if order == -1:
        blocked.append(
            f"{target.get('version')} is older than the installed "
            f"{installed.get('version')}. To go back, run: "
            "artzain local rollback")
    too_old = _cli_too_old(target)
    if too_old:
        blocked.append(too_old)
    min_from = str(target.get("min_from") or "").strip() or None
    if min_from and compare_releases({"version": min_from}, installed) == 1:
        blocked.append(f"Upgrade to {min_from} first, then run upgrade again")
    estimate = _database_bytes()
    free = _free_bytes()
    room = estimate is None or free is None or free >= 2 * estimate
    steps = [step for step in (target.get("manual_steps") or [])
             if isinstance(step, dict) and step.get("title")]
    minimum = str(target.get("min_cli") or "").strip() or None
    return {
        "installed": installed.get("version"),
        "target": target.get("version"),
        "order": _ORDER_NAMES[order],
        "notes_url": target.get("notes_url"),
        "cli": {"installed": _cli_version(), "minimum": minimum,
                "ok": too_old is None},
        "min_from": min_from,
        "backup": {"estimated_bytes": estimate, "free_bytes": free,
                   "ok": room},
        "manual_steps": steps,
        "blocked": blocked,
        "would_upgrade": order != 0 and not blocked and room,
    }


def _print_releases(plan: dict[str, Any], out) -> None:
    print(f"Installed: {plan['installed']}", file=out)
    notes = f"   Notes: {plan['notes_url']}" if plan.get("notes_url") else ""
    print(f"Available: {plan['target']}{notes}", file=out)


def _print_manual_steps(plan: dict[str, Any], out) -> None:
    if not plan["manual_steps"]:
        return
    print("This release has steps to do by hand:", file=out)
    for step in plan["manual_steps"]:
        notes = f" (notes: {step['notes']})" if step.get("notes") else ""
        print(f"  - {step['title']}{notes}", file=out)


def _upgrade_check(manifest_src: str | None, as_json: bool, out) -> None:
    installed = installed_release()
    if installed is None:
        raise LocalError("Nothing installed yet. Run: artzain local up")
    target = load_manifest(manifest_source(manifest_src))
    plan = upgrade_plan(installed, target)
    pending = installed.get("pending")
    if isinstance(pending, dict):
        plan["unfinished"] = pending.get("version")
    if as_json:
        print(json.dumps(plan, indent=2, sort_keys=True), file=out)
        return
    _print_releases(plan, out)
    if plan.get("unfinished"):
        print(f"An upgrade to {plan['unfinished']} did not finish. "
              "`artzain local upgrade` resumes it.", file=out)
    if plan["order"] == "same":
        print(f"Already on {plan['installed']}. Nothing to do.", file=out)
        return
    for reason in plan["blocked"]:
        print(f"Blocked: {reason}", file=out)
    backup = plan["backup"]
    if backup["estimated_bytes"] is None:
        print("Backup: the database size is not known (is the stack "
              "running?).", file=out)
    else:
        free = ("" if backup["free_bytes"] is None
                else f"; {_human(backup['free_bytes'])} free")
        print(f"Backup: the database is {_human(backup['estimated_bytes'])}"
              f"{free}.", file=out)
        if not backup["ok"]:
            print("Blocked: the backup may need twice the database's size, "
                  "and there is less than that free.", file=out)
    _print_manual_steps(plan, out)
    print("Nothing was changed. To upgrade, run: artzain local upgrade",
          file=out)


def _upgrade_preflight(plan: dict[str, Any], target: dict[str, Any],
                       out) -> bool:
    ok_all = True

    def line(ok: bool, text: str, remedy: str = "") -> None:
        nonlocal ok_all
        print(f"  [{'ok ' if ok else 'FAIL'}] {text}", file=out)
        if not ok:
            ok_all = False
            if remedy:
                print(f"        -> {remedy}", file=out)

    for name, ok, remedy in doctor_checks():
        line(ok, name, remedy)
    line(_stack_running(), "The stack is running",
         "Start it with `artzain local up`, then run upgrade again. The "
         "backup reads the running database.")
    backup = plan["backup"]
    free, estimate = backup["free_bytes"], backup["estimated_bytes"]
    if free is not None and estimate is not None:
        line(backup["ok"],
             f"{_human(free)} free, the backup may need {_human(2 * estimate)}",
             f"Free some disk space, or move older backups out of "
             f"{backups_dir()}.")
    line(plan["cli"]["ok"],
         f"This CLI ({plan['cli']['installed']}) can install {plan['target']}",
         "Upgrade the CLI first: pip install -U artzain")
    host = _registry_host(target.get("registry"))
    line(_registry_answers(target.get("registry")),
         f"The image registry answers ({host})",
         "Check the network connection, then run upgrade again.")
    return ok_all


def _wait_ready(out) -> dict[str, Any]:
    """Healthy, and the database updated when the engine reports that."""
    payload = wait_healthy(log=lambda s: print(f"  {s}", file=out))
    if not isinstance(payload.get("schema"), dict):
        # An engine from before it reported this: healthy is all it says.
        return payload
    deadline = time.monotonic() + _SCHEMA_TIMEOUT_S
    told = False
    while True:
        state = (payload.get("schema") or {}).get("state")
        if state == "ready":
            return payload
        if state == "failed" or time.monotonic() >= deadline:
            raise LocalError(
                "[FAIL] The engine did not finish updating its database. "
                "Your data is in the backup. Run: artzain local rollback")
        if not told:
            print("Waiting for the engine. Database update in progress.",
                  file=out)
            told = True
        _sleep(3)
        payload = fetch_health() or payload


def _apply_pending(pins: dict[str, Any], out) -> dict[str, Any]:
    """Start the pending release; record it as installed only once it is
    ready, so a run that stops here can be run again."""
    pending = pins["pending"]
    _write_atomic(_compose_path(), render_compose(pending))
    print(f"Starting {pending.get('version')}.", file=out)
    _compose(["up", "-d", "--remove-orphans"], stream=True)
    payload = _wait_ready(out)

    done = {k: v for k, v in pins.items()
            if k not in ("pending", "recovered_from", "rolled_back_from")}
    done["previous"] = {**_release_fields(pins),
                        "applied_at": pins.get("applied_at"),
                        "backup": pending.get("backup")}
    done.update(_release_fields(pending))
    done["applied_at"] = _now()
    install_id = str(payload.get("install_id") or "").strip()
    if install_id:
        done["install_id"] = install_id
    _save_pins(done)
    return payload


def run_upgrade(manifest_src: str | None, out=None, *, check: bool = False,
                as_json: bool = False, yes: bool = False,
                confirm: Callable[[str], str] = input) -> None:
    """Move the engine to the channel's release.

    The order is what makes it safe to run twice: preflight, backup, record
    the upgrade as pending, start the new images, wait until the engine is
    ready, and only then record the new release as installed.
    """
    out = out or sys.stdout
    if check:
        _upgrade_check(manifest_src, as_json, out)
        return
    with _workspace_lock():
        pins = installed_release()
        if pins is None:
            raise LocalError("Nothing installed yet. Run: artzain local up")
        pending = pins.get("pending")
        if isinstance(pending, dict) and _is_release(pending):
            print(f"An upgrade to {pending.get('version')} did not finish. "
                  "Resuming.", file=out)
            try:
                read_backup(Path(str(pending.get("backup") or "")))
            except LocalError:
                print("The backup taken before this upgrade is missing. "
                      "Taking a new one now. It holds the database as the "
                      "unfinished upgrade left it.", file=out)
                pending["backup"] = str(create_backup("pre-upgrade", out=out))
                _save_pins(pins)
        else:
            target = load_manifest(manifest_source(manifest_src))
            plan = upgrade_plan(pins, target)
            if plan["order"] == "same":
                print(f"Already on {plan['installed']}. Nothing to do.",
                      file=out)
                return
            if plan["blocked"]:
                raise LocalError(plan["blocked"][0])
            _print_releases(plan, out)
            print("Preflight:", file=out)
            if not _upgrade_preflight(plan, target, out):
                raise LocalError("Fix the checks above and run "
                                 "`artzain local upgrade` again.")
            _print_manual_steps(plan, out)
            if not yes:
                answer = confirm(f"Upgrade from {plan['installed']} to "
                                 f"{plan['target']}? [y/N] ").strip().lower()
                if answer not in ("y", "yes"):
                    print("Not upgraded. Nothing was changed.", file=out)
                    return
            backup = create_backup("pre-upgrade", out=out)
            pins["pending"] = {**_release_fields(target),
                               "started_at": _now(), "backup": str(backup)}
            _save_pins(pins)
        payload = _apply_pending(pins, out)
    version = (applied_pins() or {}).get("version")
    ready = isinstance(payload.get("schema"), dict)
    print(f"Upgraded to {version}. The engine is healthy"
          + (" and its database is ready." if ready else "."), file=out)
    print("To go back: artzain local rollback", file=out)


# ---------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------


def _same_schema(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Both releases declare a schema epoch, and it is the same one: the
    older image can read the database as the newer one left it."""
    return (a.get("schema_epoch") is not None
            and a.get("schema_epoch") == b.get("schema_epoch"))


def run_rollback(confirm: Callable[[str], str] = input, out=None) -> None:
    """Return to the release before the last upgrade.

    When the database layout did not move, only the images change. When it
    did, or when no release says, the pre-upgrade backup is restored, and
    the database as it is now is kept in an archive first: nothing sealed
    since leaves this machine unrecorded.
    """
    out = out or sys.stdout
    with _workspace_lock():
        pins = installed_release()
        if pins is None:
            raise LocalError("Nothing installed yet. Run: artzain local up")
        pending, previous = pins.get("pending"), pins.get("previous")
        if isinstance(pending, dict):
            # The upgrade never finished: the installed release is still
            # the one to return to.
            leaving, target, backup = pending, pins, pending.get("backup")
        elif isinstance(previous, dict) and _is_release(previous):
            leaving, target, backup = pins, previous, previous.get("backup")
        else:
            raise LocalError("There is no earlier release to go back to.")
        going_to = target.get("version")

        if _same_schema(leaving, target):
            print(f"Going back from {leaving.get('version')} to {going_to}. "
                  "Both releases use the same database layout, so only the "
                  "images change. No data is touched.", file=out)
            answer = confirm(f"Go back to {going_to}? [y/N] ").strip().lower()
            if answer not in ("y", "yes"):
                print("Not confirmed. Nothing was changed.", file=out)
                return
            done = {k: v for k, v in pins.items() if k != "pending"}
            if target is not pins:
                done["previous"] = {**_release_fields(pins),
                                    "applied_at": pins.get("applied_at"),
                                    "backup": None}
                done.update(_release_fields(target))
                done["applied_at"] = _now()
            _save_pins(done)
            _write_atomic(_compose_path(), render_compose(done))
            _compose(["up", "-d", "--remove-orphans"], stream=True)
            _wait_ready(out)
        else:
            if not backup:
                raise LocalError(
                    "No backup was recorded for the earlier release, so its "
                    "database cannot be put back.")
            try:
                meta = read_backup(Path(str(backup)))
            except LocalError as exc:
                raise LocalError(
                    f"Rollback needs the backup taken before the upgrade. "
                    f"{exc}") from exc
            install_id = (str(pins.get("install_id") or "").strip()
                          or str(meta.get("install_id") or "").strip()
                          or "rollback-cognexus")
            kept = _backup_target("pre-rollback")
            print(f"Rollback restores the backup taken on {_when(meta)}.",
                  file=out)
            print("Decisions sealed after that time leave the ledger.",
                  file=out)
            print(f"They are kept first in {kept}.", file=out)
            typed = confirm(f"Type '{install_id}' to continue: ").strip()
            if typed != install_id:
                print("Not confirmed. Nothing was changed.", file=out)
                return
            try:
                _start_database()
                create_backup("pre-rollback", out=out, target=kept)
            except LocalError as exc:
                raise LocalError(
                    f"{exc}\nThe database as it is now could not be kept "
                    "first. Nothing was changed.") from exc
            restored = _restore_archive(Path(str(backup)), out)
            restored.pop("pending", None)
            restored["rolled_back_from"] = {
                "version": leaving.get("version"), "at": _now(),
                "kept": str(kept)}
            _save_pins(restored)
    print(f"Back on {going_to}. The engine is healthy.", file=out)


def _volume_exists(name: str) -> bool:
    try:
        return _run(["docker", "volume", "inspect", name]).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _purge_leftovers(confirm: Callable[[str], str], out) -> bool:
    """Remove the volumes of an install whose workspace is gone.

    A deleted workspace folder leaves the database and the signing keys in
    Docker, where the next install cannot open them. Returns ``False`` when
    there is nothing of that kind here.
    """
    volumes = [name for name in (_DB_VOLUME, _KEYS_VOLUME)
               if _volume_exists(name)]
    if not volumes:
        return False
    print(f"No workspace at {workspace_dir()}, but Docker still holds the "
          "data of an earlier install: " + ", ".join(volumes) + ".", file=out)
    print("--purge DESTROYS that database and its audit signing keys. "
          "Without the settings file of that install they cannot be opened; "
          "a backup archive, if you have one, can still be restored "
          "afterwards with `artzain local restore <archive>`.", file=out)
    expected = "destroy-cognexus"
    typed = confirm(f"Type '{expected}' to confirm: ").strip()
    if typed != expected:
        print("Not confirmed — nothing was destroyed.", file=out)
        return True
    try:
        # The containers first: a volume one of them holds stays.
        _run(["docker", "rm", "-f", *_CONTAINERS], timeout=120)
        proc = _run(["docker", "volume", "rm", *volumes], timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LocalError(f"Docker did not answer ({exc}). Run `artzain "
                         "local doctor` for the fix.") from exc
    if proc.returncode != 0:
        raise LocalError("The volumes could not be removed: "
                         f"{(proc.stderr or proc.stdout or '').strip()[-300:]}")
    print("Destroyed. `artzain local up` now installs from empty.", file=out)
    return True


def run_down(purge: bool, confirm: Callable[[str], str] = input,
             out=None, offer_backup: bool = True) -> None:
    out = out or sys.stdout
    if not _compose_path().is_file():
        if purge and _purge_leftovers(confirm, out):
            return
        print("Nothing installed — no workspace at "
              f"{workspace_dir()}.", file=out)
        return
    with _workspace_lock():
        if not purge:
            _compose(["down"])
            print("Stopped. Data volumes kept — `artzain local up` resumes "
                  "where you left off.", file=out)
            return

        # The install id was persisted at up-time precisely so this guard
        # still names THIS install when the stack is stopped.
        pins = applied_pins() or {}
        # Asked of the engine, not of Docker: nothing is run against the
        # stack before the confirmation.
        health = fetch_health()
        install_id = (str(pins.get("install_id") or "").strip()
                      or str((health or {}).get("install_id") or "").strip())
        expected = install_id or "destroy-cognexus"
        print("--purge DESTROYS the database volume AND the Ed25519 audit "
              "signing keys, which are unrecoverable (manual §2.7).", file=out)
        if not health:
            print("The engine is not answering, so no backup is offered "
                  "here. To take one first, answer no below, then run "
                  "`artzain local up` and `artzain local backup`.", file=out)
        elif offer_backup:
            answer = confirm("Take a backup first? [Y/n] ").strip().lower()
            if answer in ("", "y", "yes"):
                create_backup("backup", out=out)
        print("Export evidence first if you need it: artzain audit export.",
              file=out)
        typed = confirm(f"Type '{expected}' to confirm: ").strip()
        if typed != expected:
            print("Not confirmed — nothing was destroyed.", file=out)
            return
        if not _env_path().is_file():
            # Compose reads the file before it does anything. Its values
            # do not matter to a removal, and it goes with the rest below.
            _ensure_env()
        _compose(["down", "--volumes"])
        for stale in (_compose_path(), _pins_path(), _env_path()):
            try:
                stale.unlink()
            except OSError:
                pass
        print(f"Destroyed. Backups (if any) remain in {backups_dir()}.",
              file=out)


def run_create_admin(email: str, password: str, out=None) -> None:
    out = out or sys.stdout
    token = read_env().get("COGNEXUS_BOOTSTRAP_TOKEN")
    if not token:
        raise LocalError("No bootstrap token in the workspace .env — run "
                         "`artzain local up` first.")
    status, payload = _api_post("/api/auth/bootstrap-admin", {
        "token": token, "email": email, "password": password})
    if status == 200 and payload.get("ok"):
        print(f"Platform admin created: {email}. Sign in at "
              f"{base_url()}/login", file=out)
        return
    detail = payload.get("detail")
    code = detail.get("error") if isinstance(detail, dict) else detail
    if code == "already_bootstrapped":
        raise LocalError("This install already has an account — sign in at "
                         f"{base_url()}/login instead.")
    if code == "email_exists":
        raise LocalError("An account with that email already exists — use "
                         "another email, or sign in as that account.")
    raise LocalError(f"Bootstrap failed (HTTP {status}): {code}")
