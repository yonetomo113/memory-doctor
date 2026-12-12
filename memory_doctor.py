#!/usr/bin/env python3
"""memory-doctor: inspect and maintain file-based agent memory.

The tool has six narrow jobs:
  * check         -- compare configured files with byte budgets, report the
                     overflow (detail) directory usage, and verify the
                     integrity of moved items: references in the main file
                     must resolve to detail blocks whose full text matches
                     the recorded hashes (a block that matches only after
                     normalization is reported separately, as
                     NORMALIZED_ONLY), detail blocks that nothing
                     points to (orphans), blocks left behind by an
                     interrupted apply, full text kept in both places
                     (duplicates), and an unfinished repair journal are
                     all reported.  An interrupted apply
                     is only reported when the main file's actual state
                     agrees that the apply did not finish (a moves record
                     whose planned post-apply hash matches the current
                     file is treated as applied, not interrupted).
  * stale         -- list conservative stale candidates with reasons
  * overflow-plan -- write a JSON plan (memory file hash, configuration
                     hash, item IDs and per-item content hashes, the list
                     of protected sections that actually matched, and a
                     digest of the whole plan) for moving detail out of
                     the main memory file; the plan itself changes
                     nothing
  * apply         -- perform the moves named by a plan file.  Dry-run by
                     default; writing requires --yes.  Before writing,
                     apply re-validates every planned item against the
                     *current* protection settings and verifies the plan
                     digest.  A move replaces an item in the main file
                     with its title plus a fixed reference to the detail
                     file -- no machine-generated summary is ever written
                     into the main file.
  * restore       -- put the memory file back from a backup created by
                     apply.  Dry-run by default, like apply and repair;
                     writing requires --yes, and --force only takes
                     effect together with --yes.  Restore verifies the
                     current file against the hashes recorded by apply
                     (the post-apply hash, or the planned post-apply
                     hash / pre-apply hash when the final record is
                     missing).  When the state cannot be verified --
                     including a backup with no moves record at all --
                     restore stops with exit code 5 unless --force is
                     given; --force shows a summary of the differences
                     that will be overwritten.  By default restore only
                     rewrites the memory file; removing the moved
                     blocks from the detail file is a separate opt-in
                     (--clean-details).  Restore ends by re-running the
                     integrity check.
  * repair        -- clean up integrity leftovers reported by check:
                     moves records that can be completed from their
                     planned hash, detail copies of text that is
                     back in the main file, and the detail-side
                     appends of interrupted applies whose text never
                     left the main file.  Orphaned detail blocks are
                     *reported, never deleted* by default: an orphan
                     may be the only copy of its text.  Physical
                     deletion of an orphan requires the explicit
                     --purge-orphans flag, and even then only blocks
                     whose full text provably survives in another
                     *exact* copy (raw-hash equality; the main file,
                     another configured file, or another detail
                     block) are removed; --archive-orphans instead
                     moves orphans into an archive file in the backup
                     directory.  A dry run can pin its targets into a
                     repair plan (--output) that a later --yes run
                     re-verifies before changing anything (--plan),
                     and every --yes run keeps an operation journal
                     so an interrupted repair can be reconciled.
                     --rehash re-anchors references whose recorded
                     hashes no longer match their detail blocks.
                     Dry-run by default; writing requires --yes.
  * unlock        -- show the lock file's contents; with --yes,
                     delete it.  The explicit manual escape hatch
                     for locks that are never recovered automatically
                     (corrupt locks, locks from another host).

Only Python's standard library is used.  check, stale and overflow-plan
never modify source memory files.  apply, restore and repair are the
only commands that write, and all refuse to run without a successful
backup first.

An "item" (the unit that can be moved out) is a top-level list block: a
line starting with a list marker at column 0, plus every following line up
to the next top-level list item, a paragraph or table that starts at
column 0 after a blank line, or the end of the section.  Nested list
items, continuation lines, tables and fenced code blocks inside the block
are part of the item and are never split.  Code fences are analysed for
the whole file first (backtick fences of 3 or more, and tilde fences); a
file with an unclosed fence cannot be planned or applied.

An item's ID is derived from its section, its full text, and its
occurrence index among the items in the same section that share the
same text, so two items with identical text still get different IDs,
while inserting or editing a *different* item never changes an existing
item's ID.  (Among items with identical text in the same section,
inserting another identical item earlier does renumber the later
ones -- the guarantee covers edits to *different* items.)

Two hashes of the full text are kept (hash version 2): the raw
SHA-256 of the exact text, and the normalized SHA-256, computed over
a normalized form of the text (line endings unified to LF, Unicode
NFC, trailing whitespace removed per line).  The item ID material
uses the normalized form.  Verification is strict by default: a
reference verifies only when the detail block's raw hash matches.
A block that matches only after normalization (an editor rewrote
line endings, the Unicode form, or trailing whitespace) is reported
as NORMALIZED_ONLY -- an integrity finding, not an ok -- and
``repair --rehash`` is the explicit migration path that re-anchors
such references.  References written before hash versioning (hash
version 1, a bare ``sha256:`` field) are verified against the raw
hash, because versions up to v5 hashed the raw text.

Lines before the first heading belong to no section and are never
parsed as items, so they can never become move candidates.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import hashlib
import json
import os
import re
import secrets
import socket
import sys
import unicodedata
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable, Optional


EXIT_OK = 0
EXIT_WARNING = 1
EXIT_ERROR = 2
EXIT_ABORTED = 3
EXIT_PARTIAL_FAILURE = 4
EXIT_CONFLICT = 5
EXIT_INTEGRITY = 6

PLAN_VERSION = 8  # memory-doctor 8.3; plan JSON format unchanged
TOOL_VERSION = "1.2.0"

# Update checking.  ``update-check`` is the ONLY command in this tool
# that touches the network: it reads the latest GitHub release and
# compares version numbers.  What happens then is the owner's choice,
# recorded in the configuration as update.mode:
#   "off"    -- never check (update-check reports the setting and
#               stops; nothing is fetched)
#   "notify" -- report a newer release and stop (the default)
#   "auto"   -- download the new memory_doctor.py and replace this
#               file, after verification and a backup (see
#               run_update_check)
# No other command fetches anything, and no command ever updates
# silently: the default is "notify", and "auto" must be chosen
# explicitly in the configuration.
UPDATE_REPO = "yonetomo113/memory-doctor"
LATEST_RELEASE_API_URL = (
    f"https://api.github.com/repos/{UPDATE_REPO}/releases/latest"
)
UPDATE_MODES = ("off", "notify", "auto")
DEFAULT_UPDATE_MODE = "notify"
TOOL_VERSION_RE = re.compile(r'^TOOL_VERSION\s*=\s*"([^"]+)"', re.MULTILINE)
REF_MARKER = "memory-doctor-ref:"
ID_MARKER = "memory-doctor-id:"
# A reference comment carries the item ID plus hash fields.  The
# current form (hash version 2) is:
#   memory-doctor-ref: ovf-... hv:2 raw:<sha256> norm:<sha256>
# where "raw" is the SHA-256 of the block's exact text and "norm" is
# the SHA-256 of its normalized text (see normalize_text).  The legacy
# form written before hash versioning existed is:
#   memory-doctor-ref: ovf-... sha256:<sha256>
# References in that form do not all record the same kind of hash:
# versions up to v5 hashed the raw text, while v6 hashed the
# normalized text.  They are therefore *not* read as one fixed hash
# version: verification tries the raw hash first, then the
# normalized hash, and reports the reference as LEGACY (raw) or
# LEGACY (normalized).  A legacy reference that matches either way
# is not an integrity failure; ``repair --rehash`` migrates it to
# the hash-version-2 form.
REF_RE = re.compile(
    r"memory-doctor-ref: (ovf-[0-9a-f]{12})"
    r"((?:\s+(?:hv:\d+|raw:[0-9a-f]{64}|norm:[0-9a-f]{64}"
    r"|sha256:[0-9a-f]{64}))*)"
)
REF_TOKEN_RE = re.compile(r"(hv|raw|norm|sha256):([0-9a-f]+)")
ID_RE = re.compile(r"memory-doctor-id: (ovf-[0-9a-f]{12})")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
TOP_ITEM_RE = re.compile(r"^(?:[-*+]\s+|\d+[.)]\s+)")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
TITLE_MAX_CHARS = 80

DEFAULT_EXCLUDE_KEYWORDS = [
    "ない",
    "禁止",
    "不可",
    "しない",
    "ただし",
    "除く",
    "ません",
    "厳禁",
    "必ず",
    "必須",
    "のみ",
    "限る",
    "以外",
    "避ける",
    "must not",
    "never",
    "only if",
    "do not",
    "don't",
    "avoid",
    "required",
    "always",
]
DEFAULT_KEEP_MARKER = "<!-- memory-doctor:keep -->"
DEFAULT_ALLOW_MARKER = "<!-- memory-doctor:allow -->"

DEFAULT_CONFIG: dict[str, Any] = {
    "files": [
        {"name": "MEMORY.md", "path": "~/MEMORY.md", "budget_bytes": 12000},
        {
            "name": "people INDEX",
            "path": "~/memory/people/INDEX.md",
            "budget_bytes": 10000,
        },
        {
            "name": "groups INDEX",
            "path": "~/memory/groups/INDEX.md",
            "budget_bytes": 10000,
        },
    ],
    "daily_logs": {
        "directory": "~/memory",
        "glob": "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].md",
        "warning_bytes": 102400,
    },
    "memory_file": "~/MEMORY.md",
    "overflow_directory": "~/workspace/memory-overflow",
    # Directory for archived orphan blocks (repair
    # --archive-orphans).  Empty means: a "memory-doctor-archive"
    # directory next to the memory file.  Kept separate from the
    # backup directory on purpose: archived blocks may be the only
    # copy of their text, so they must never fall under the backup
    # rotation.
    "archive_directory": "",
    # Optional base directory: when set, relative paths in the
    # configuration resolve against this directory instead of the
    # configuration file's own directory.
    "base_dir": "",
    "stale": {
        "current_problems_heading": "現在の問題",
        "resolved_heading": "解決済み",
        "deadlines_heading": "期限",
        "section_max_age_days": 30,
        "item_max_age_days": 30,
        "similarity_threshold": 0.70,
    },
    "overflow_plan": {
        "output": "reports/overflow-plan-{date}.json",
        "target_file_pattern": "memory_detail_{date}.md",
        # The reference line that replaces a moved item (title, detail
        # path, item ID and two 64-character hashes) is roughly 300
        # bytes long -- 311 bytes in one measured layout -- so an item
        # at or below that size cannot shrink the memory file at all.
        # The default of 400 leaves a real margin over the reference
        # line, so every planned move actually saves space.
        "minimum_item_bytes": 400,
        "protected_sections": ["オーナー", "メモリ運用ルール", "絶対ルール"],
        "exclude_keywords": list(DEFAULT_EXCLUDE_KEYWORDS),
        "keep_marker": DEFAULT_KEEP_MARKER,
        "allowlist_mode": False,
        "allow_marker": DEFAULT_ALLOW_MARKER,
    },
    "apply": {
        # Directory for timestamped backups of the memory file.
        # Empty means: the same directory as the memory file itself.
        "backup_directory": "",
    },
    "update": {
        # How update-check reacts to a newer release (see the note
        # at UPDATE_MODES): "off" never checks, "notify" (default)
        # only reports, "auto" downloads and installs after
        # verification and a backup.  Nothing updates silently.
        "mode": DEFAULT_UPDATE_MODE,
    },
}


class AbortError(Exception):
    """The command stopped before changing anything (exit code 3)."""


class PartialApplyError(Exception):
    """apply changed the detail file but not the memory file (exit code 4).

    The moves sidecar has already been written at that point, so check
    can report the blocks that were appended but not yet referenced.
    How to recover depends on the cause: if the memory file itself was
    changed by someone else, create a new plan and re-run; if only the
    final replacement failed, re-running apply with the same plan is
    safe because detail appends are idempotent per item ID.

    ``phase`` says where the failure happened: "pre_replace" (the
    memory file was not replaced), "post_replace" (the memory file was
    replaced but the closing bookkeeping failed), or "verification"
    (the replaced file did not read back as planned).
    """

    def __init__(
        self, report: "ApplyReport", message: str, phase: str = "pre_replace"
    ) -> None:
        super().__init__(message)
        self.report = report
        self.phase = phase


class ProtectedSectionError(ValueError):
    """A configured protected section name matches no heading in the
    memory file (exit code 3: an abort, nothing was changed).
    Protection that silently matches nothing is worse than no
    protection, so planning and applying stop instead of continuing
    with a false sense of safety.  The message lists the headings
    that are actually present, so the name can be fixed quickly."""


class RestoreConflictError(Exception):
    """restore refused: the memory file was edited after the apply that
    the backup belongs to (exit code 5).  Re-run with --force to restore
    anyway."""


class PartialRestoreError(Exception):
    """restore replaced the memory file but a later step failed
    (exit code 4)."""

    def __init__(self, report: "RestoreReport", message: str) -> None:
        super().__init__(message)
        self.report = report


class PlanRequiredError(Exception):
    """A destructive repair was asked to run with --yes but without
    a --plan (exit code 2).  Removing blocks from detail files,
    purging or archiving orphans, and re-anchoring BROKEN references
    may only run against a plan written by a dry run, so the targets
    that were reviewed are the targets that are executed."""


class PartialRepairError(Exception):
    """repair finished some files and then failed (exit code 4).

    The report separates what was processed from what is still
    pending, so the caller can see exactly how far the cleanup got.
    Every file that was rewritten has a backup, and re-running repair
    is safe: already-cleaned blocks are simply no longer found.
    """

    def __init__(self, report: "RepairReport", message: str) -> None:
        super().__init__(message)
        self.report = report


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Merge dictionaries recursively; lists in override replace base lists."""
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def resolve_path(value: str | Path, config_dir: Path) -> Path:
    """Expand ~ and resolve relative paths against the configuration file."""
    path = Path(str(value)).expanduser()
    if not path.is_absolute():
        path = config_dir / path
    return path


def update_mode(config: dict[str, Any]) -> str:
    """The configured update mode ("off" / "notify" / "auto").

    An absent setting means the default ("notify").  Anything else
    -- a non-object "update" value or an unknown mode string -- is a
    configuration error: update behavior decides whether this program
    may replace itself, so an ambiguous value must never be guessed
    at."""
    update = config.get("update", {})
    if not isinstance(update, dict):
        raise ValueError(
            'configuration "update" must be an object like '
            '{"mode": "notify"}'
        )
    mode = update.get("mode", DEFAULT_UPDATE_MODE)
    if mode not in UPDATE_MODES:
        raise ValueError(
            f'configuration "update.mode" must be one of '
            f'{", ".join(UPDATE_MODES)}; got {mode!r}'
        )
    return str(mode)


def load_config(config_path: Optional[Path]) -> tuple[dict[str, Any], Path, Path]:
    script_dir = Path(__file__).resolve().parent
    actual_path = config_path or (script_dir / "config.json")
    actual_path = actual_path.expanduser().resolve()
    if not actual_path.exists():
        if config_path is not None:
            raise FileNotFoundError(f"configuration file not found: {actual_path}")
        return json.loads(json.dumps(DEFAULT_CONFIG)), script_dir, actual_path

    with actual_path.open("r", encoding="utf-8") as handle:
        user_config = json.load(handle)
    if not isinstance(user_config, dict):
        raise ValueError("configuration root must be a JSON object")
    merged = deep_merge(DEFAULT_CONFIG, user_config)
    update_mode(merged)  # reject an invalid update.mode as a config error
    config_dir = actual_path.parent
    base_value = str(merged.get("base_dir") or "")
    if base_value:
        # Relative paths resolve against base_dir when it is set.  The
        # base_dir value itself is resolved against the configuration
        # file's directory.
        config_dir = resolve_path(base_value, actual_path.parent)
    return merged, config_dir, actual_path


def byte_len(text: str) -> int:
    return len(text.encode("utf-8"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_text(text: str) -> str:
    """Canonical form of a text for content hashes and item IDs.

    Rules: CRLF and CR line endings become LF; the text is normalized
    to Unicode NFC; trailing whitespace is removed from each line.
    Editors and sync tools routinely change exactly these three
    things without intending to change the content.  The normalized
    form is what item IDs and the normalized content hash are
    computed over; the raw content hash (see raw_hash_for) is
    computed over the exact text, and strict verification uses the
    raw hash.  Note that this function does change some texts that
    are already LF-only: any line with trailing whitespace, and any
    non-NFC Unicode, is rewritten by it.
    """
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    normalized = unicodedata.normalize("NFC", unified)
    return "\n".join(line.rstrip() for line in normalized.split("\n"))


def item_id_for(section: str, occurrence: int, text: str) -> str:
    """Stable ID for an item, derived from its section, its full text,
    and its occurrence index among the items *with the same text* in
    the same section.  Two items with the same text therefore still get
    different IDs, but inserting or editing a different item earlier in
    the section never changes this item's ID.  The content hash
    (SHA-256 of the text alone) is tracked separately.  Both are
    computed over the normalized text (see normalize_text).

    ``section`` is the item's full heading path -- the ancestor
    headings plus the section's own title, joined with " / " -- not
    just the section title: two sections with the same title under
    different parents hold different items, and their IDs must not
    collide (v8.1)."""
    material = (
        f"{normalize_text(section)}\x00{normalize_text(text)}"
        f"\x00{occurrence}"
    )
    return "ovf-" + sha256_hex(material.encode("utf-8"))[:12]


def content_hash_for(text: str) -> str:
    """The normalized content hash: SHA-256 of the normalized text.
    Used for item IDs and as the tolerant comparison (two texts that
    differ only in line endings, Unicode normalization form, or
    trailing whitespace share this hash)."""
    return sha256_hex(normalize_text(text).encode("utf-8"))


def read_text_exact(path: Path, *, encoding: str = "utf-8", errors: str = "strict") -> str:
    """Read without universal-newline translation (critical for raw hashes)."""
    with path.open("r", encoding=encoding, errors=errors, newline="") as stream:
        return stream.read()


def raw_hash_for(text: str) -> str:
    """The raw hash (the hash of the item text): SHA-256 of the item
    text exactly as written, with no normalization.  What it proves
    is that the *item text* -- the defined cut-out range, i.e. the
    block body as parse_detail_blocks extracts it, or the item text
    as parse_items extracts it -- is unchanged.  Bytes outside that
    range (the blank lines around a block, a heading line a detail
    file adds, and so on) are not covered by this guarantee."""
    return sha256_hex(text.encode("utf-8"))


def display_path(path: Path) -> str:
    """Display paths under the home directory in the compact ~/ form."""
    try:
        relative = path.resolve().relative_to(Path.home().resolve())
    except ValueError:
        return str(path)
    return f"~/{relative.as_posix()}"


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomic, fsync'd, private (0600) write; never expose memory contents."""
    tmp_path = path.with_name(
        f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(6)}"
    )
    fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            pass
    finally:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass


def atomic_write_private(path: Path, data: bytes) -> None:
    """atomic_write_bytes, then restrict the file to owner-only
    permissions (0600).  Used for every generated file that carries
    memory contents or their hashes: backups, moves records, repair
    journals, archive files and their index, and plan files."""
    atomic_write_bytes(path, data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def fence_line_states(lines: list[str]) -> tuple[list[bool], list[bool]]:
    """Analyse code fences for a whole file.

    Returns (in_fence, open_after): in_fence[i] is True when line i is a
    fence delimiter or lies inside a fenced code block; open_after[i] is
    True when a fence is still open after line i.  A fence opens with 3
    or more backticks or tildes and closes with the same character and
    at least the same length.  Indented (4-space) code blocks are not
    recognised.
    """
    in_fence: list[bool] = []
    open_after: list[bool] = []
    fence_char: Optional[str] = None
    fence_len = 0
    for line in lines:
        match = FENCE_RE.match(line)
        if fence_char is None:
            if match:
                fence_char = match.group(1)[0]
                fence_len = len(match.group(1))
                in_fence.append(True)
            else:
                in_fence.append(False)
        else:
            in_fence.append(True)
            if (
                match
                and match.group(1)[0] == fence_char
                and len(match.group(1)) >= fence_len
            ):
                fence_char = None
                fence_len = 0
        open_after.append(fence_char is not None)
    return in_fence, open_after


def has_unbalanced_fence(text: str) -> bool:
    lines = text.split("\n")
    _states, open_after = fence_line_states(lines)
    return bool(open_after and open_after[-1])


def _is_wsl() -> bool:
    """Whether this process runs under WSL (Windows Subsystem for
    Linux).  WSL shares the Windows host name but has its own process
    ID space, so the host name alone cannot identify an environment."""
    if os.environ.get("WSL_DISTRO_NAME"):
        return True
    try:
        release = Path("/proc/sys/kernel/osrelease").read_text(
            encoding="utf-8", errors="replace"
        )
    except OSError:
        return False
    return "microsoft" in release.lower()


def pid_namespace_id() -> str:
    """The inode number of this process's PID namespace
    (/proc/self/ns/pid), or "" where it cannot be read.  Two
    environments can share a host name *and* a boot ID (containers,
    multiple WSL distributions) while having separate PID spaces, in
    which case a recorded PID cannot be verified across the boundary;
    the namespace keeps those environments distinct."""
    try:
        return str(os.stat("/proc/self/ns/pid").st_ino)
    except OSError:
        return ""


def _environment_kind_value() -> tuple[str, str]:
    """The (kind, value) pair at the core of the environment
    identifier.  The kind says *what kind* of identifier the value
    is: "boot_id" (the kernel boot ID, unique per boot and per
    environment) or "platform" (a fallback of platform, host name,
    and a WSL marker, used where no boot ID exists -- for example
    the Windows host itself).  Keeping the kind explicit matters:
    a WSL instance and its Windows host share a host name but their
    identifiers are of different kinds, so a lock held by one must
    never be mistaken for a leftover of the other."""
    try:
        boot_id = (
            Path("/proc/sys/kernel/random/boot_id")
            .read_text(encoding="ascii", errors="replace")
            .strip()
        )
    except OSError:
        boot_id = ""
    if boot_id:
        return ("boot_id", boot_id)
    parts = [sys.platform, socket.gethostname()]
    if _is_wsl():
        parts.append("wsl")
    return ("platform", "|".join(parts))


def environment_id() -> str:
    """Identifier of the current execution environment, recorded in
    every lock file: "<kind>:<value>", plus "|pidns:<inode>" when
    the PID namespace can be read.  Two processes are only ever
    considered to be in the same environment when their kind, value,
    and PID namespace all agree."""
    kind, value = _environment_kind_value()
    env = f"{kind}:{value}"
    namespace = pid_namespace_id()
    if namespace:
        env += f"|pidns:{namespace}"
    return env


def _parse_env(env: str) -> tuple[str, str, Optional[str]]:
    """Split an environment identifier into (kind, value, PID
    namespace).  Understands the current form
    ("boot_id:<uuid>|pidns:<inode>", "platform:<...>|pidns:<inode>")
    and the pre-v8 forms ("linux|boot:<uuid>", optionally with
    "|wsl"), whose boot token maps to kind "boot_id".  Anything else
    is treated as kind "platform" with the whole string as value."""
    namespace: Optional[str] = None
    parts = env.split("|")
    for part in parts:
        if part.startswith("pidns:"):
            namespace = part[len("pidns:"):]
    if env.startswith("boot_id:"):
        return ("boot_id", parts[0][len("boot_id:"):], namespace)
    for part in parts:
        if part.startswith("boot:"):
            return ("boot_id", part[len("boot:"):], namespace)
    if env.startswith("platform:"):
        return ("platform", parts[0][len("platform:"):], namespace)
    return ("platform", env, namespace)


def _pid_alive(pid: int) -> Optional[bool]:
    """Whether a process with this PID exists *in this PID
    namespace*: True, False, or None when it cannot be determined
    (a process owned by someone else counts as alive)."""
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists but owned by someone else
    except OSError:
        return None
    return True


class FileLock:
    """Exclusive lock via a lock file created with O_CREAT | O_EXCL.

    The lock file records the owner PID, host name, execution
    environment identifier (see environment_id), and creation time
    as JSON.  If the recorded process no longer exists *in this
    environment*, the lock is stale and is recovered automatically
    (with a warning): recovery first claims the stale file by
    atomically renaming it to a unique name, so when two processes
    race to recover the same stale lock only the one that wins the
    rename proceeds.

    Automatic recovery is deliberately narrow:

    * Same environment (kind, value, and PID namespace all agree):
      the recorded PID is checked in this PID space; a lock whose
      owner is gone is recovered.
    * Same host, same identifier *kind* ("boot_id"), different
      value: a leftover from a previous boot of this same host (a
      crash followed by a reboot, or a WSL instance that was shut
      down).  Its PID belongs to the previous boot's process space
      and cannot be verified from here, so it is recovered with a
      warning.
    * Everything else is never recovered automatically: a different
      host (process IDs are meaningless across machines), a
      different identifier *kind* (for example a lock written by
      the Windows host while this process runs under WSL -- the two
      share a host name, but the Windows process may well be alive),
      the same boot ID under a different PID namespace (containers
      and sibling WSL distributions share the boot ID while their
      PIDs are invisible to each other), and a lock file that
      cannot be read or parsed.  The ``unlock`` command is the
      explicit manual escape hatch for those.

    Locks written before environment identifiers existed carry
    none; those fall back to the host name plus PID check.  The
    lock is cooperative -- it only works between memory-doctor
    processes; other editors do not see it, and it does not
    guarantee exclusion between different hosts.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.acquired = False
        self.recovered_stale = False

    def _owner_info(self) -> Optional[dict[str, Any]]:
        """The lock file's JSON record, or None when it cannot be
        read or parsed.  An unreadable lock is treated as in use:
        nothing about its owner can be verified, so it is never
        recovered automatically."""
        try:
            content = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            return data
        return None

    def _owner_pid(self) -> Optional[int]:
        info = self._owner_info()
        if info is not None and isinstance(info.get("pid"), int):
            return int(info["pid"])
        return None

    def _claim_stale(self, pid: Any, reason: str) -> bool:
        """Claim a stale lock by renaming it to a unique name.  The
        rename is atomic: if another process claimed it first, this
        rename fails and the lock is treated as in use."""
        claimed = self.path.with_name(
            f"{self.path.name}.stale-{os.getpid()}-{secrets.token_hex(4)}"
        )
        try:
            os.rename(self.path, claimed)
        except OSError:
            return False
        try:
            claimed.unlink()
        except OSError:
            pass
        print(
            f"warning: removed stale lock file {self.path} ({reason})",
            file=sys.stderr,
        )
        return True

    def _remove_if_stale(self) -> bool:
        info = self._owner_info()
        if info is None:
            # Unreadable or corrupt lock file: the owner cannot be
            # verified, so the lock is treated as in use.
            return False
        pid = info.get("pid")
        if not isinstance(pid, int):
            return False
        recorded_host = info.get("hostname")
        if recorded_host and recorded_host != socket.gethostname():
            # A lock from another machine: its PID says nothing about
            # whether the owner is still running there.  Never recover.
            return False
        recorded_env = info.get("env")
        if recorded_env:
            r_kind, r_value, r_ns = _parse_env(str(recorded_env))
            c_kind, c_value, c_ns = _parse_env(environment_id())
            if (r_kind, r_value) != (c_kind, c_value):
                # A different environment identity.  Only one case
                # is a provable leftover: the same kind of
                # identifier ("boot_id") with a different value on
                # this same host -- a previous boot.  A different
                # *kind* (WSL versus its Windows host, which share
                # the host name) may belong to a process that is
                # alive right now in that other environment, so it
                # is never recovered.
                if r_kind == "boot_id" and c_kind == "boot_id":
                    return self._claim_stale(
                        pid,
                        "recorded under a previous boot of this host "
                        "(same host, different boot_id); the owner "
                        "process cannot be verified from this boot, "
                        "treating the lock as a leftover of the "
                        "previous boot",
                    )
                return False
            # Same kind and value: any remaining difference is the
            # PID namespace.  A lock from a different PID namespace
            # (a container, a sibling WSL distribution) names a PID
            # that cannot be verified from here -- never recover it
            # on the strength of a PID check.  A recorded namespace
            # that the current environment cannot read back is just
            # as unverifiable.
            if r_ns is not None and r_ns != c_ns:
                return False
        if _pid_alive(pid) is not False:
            return False
        return self._claim_stale(
            pid, f"owner pid {pid} is not running"
        )

    def acquire(self) -> None:
        for attempt in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                if attempt == 0 and self._remove_if_stale():
                    self.recovered_stale = True
                    continue
                raise AbortError(
                    f"lock file exists: {self.path} (another memory-doctor "
                    "process may be running; if you are sure none is, remove "
                    "the lock file manually)"
                )
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {
                            "pid": os.getpid(),
                            "hostname": socket.gethostname(),
                            "env": environment_id(),
                            "created_at": datetime.now().isoformat(),
                        }
                    )
                    + "\n"
                )
            self.acquired = True
            return

    def release(self) -> None:
        if self.acquired:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            self.acquired = False

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


@dataclass
class CheckResult:
    name: str
    path: str
    # OK, OVER, WARN, NOTICE, MISSING, BROKEN, NORMALIZED_ONLY,
    # LEGACY, LEGACY_AMBIGUOUS, ORPHAN, UNAPPLIED, DUPLICATE,
    # REPAIR_JOURNAL
    status: str
    size_bytes: Optional[int]
    budget_bytes: int
    difference_bytes: Optional[int]


@dataclass
class Section:
    title: str
    raw_title: str
    level: int
    line_number: int
    lines: list[str] = field(default_factory=list)
    line_states: list[bool] = field(default_factory=list)
    line_open_after: list[bool] = field(default_factory=list)
    ancestors: list[str] = field(default_factory=list)


@dataclass
class Item:
    section: str
    line_number: int
    text: str
    byte_length: int
    title: str
    item_id: str
    content_hash: str = ""
    raw_hash: str = ""
    section_path: list[str] = field(default_factory=list)
    parse_warning: bool = False


@dataclass
class StaleCandidate:
    section: str
    line_number: int
    item: str
    reason: str


@dataclass
class ExcludedItem:
    section: str
    line_number: int
    reason: str


@dataclass
class OverflowCandidate:
    section: str
    line_number: int
    item_id: str
    title: str
    original_bytes: int
    replacement_bytes: int
    estimated_saving_bytes: int
    replacement: str
    original: str
    content_hash: str = ""
    raw_hash: str = ""
    # Why this candidate was chosen, in words a reviewer can check:
    # filled in by compute_overflow for the selected candidates and
    # copied into the plan document.  Empty for unselected candidates.
    selection_reason: str = ""


@dataclass
class OverflowComputation:
    candidates: list[OverflowCandidate]
    selected: list[OverflowCandidate]
    excluded: list[ExcludedItem]
    warnings: list[str]
    current_size: int
    budget: int
    projected_size: int
    target_path: Path
    target_display: str
    fence_unbalanced: bool = False
    # Items that were not even candidates, counted by cause, so a
    # plan that selects nothing can explain why (see
    # no_selection_explanation).
    below_minimum_count: int = 0
    no_saving_count: int = 0


@dataclass
class AppliedMove:
    section: str
    line_number: int
    item_id: str
    original_bytes: int
    replacement_bytes: int


@dataclass
class SkippedMove:
    section: str
    line_number: int
    reason: str


@dataclass
class ApplyReport:
    memory_path: str
    detail_path: str
    backup_path: Optional[str]
    # dry-run, success, partial, nothing_to_do, no_candidates, partial_failure
    status: str
    planned: list[AppliedMove]
    applied: list[AppliedMove]
    skipped: list[SkippedMove]
    size_before: int
    size_after: Optional[int]
    budget: int
    check_results: list[CheckResult]
    # Independent outcome fields for JSON consumers: whether any
    # file was written at all (changed), whether the memory file's
    # replacement was committed (committed -- a partial failure can
    # have changed the detail file without committing), and the
    # post-apply check outcome (check_status: "ok",
    # "integrity_failure", or "not_run").
    changed: bool = False
    committed: bool = False
    check_status: str = "not_run"


@dataclass
class RestoreReport:
    memory_path: str
    restored_from: str
    pre_restore_backup_path: Optional[str]
    detail_path: Optional[str]
    removed_item_ids: list[str]
    warnings: list[str]
    status: str  # restored, dry-run
    forced: bool = False
    clean_details: bool = False
    # Summary of what a forced restore overwrote (only set with
    # --force when the current file differed from the backup).
    diff_summary: Optional[dict[str, Any]] = None
    # The full unified diff (only set with --show-diff when the
    # current file differs from the backup).
    diff_text: Optional[str] = None
    # The digest identifying the exact diff between the current
    # file and the backup (set whenever they differ).  A forced
    # restore with --yes must name this digest via --confirm-diff,
    # so the operator confirms the exact change they reviewed.
    diff_digest: Optional[str] = None
    # The integrity check run at the end of the restore.
    check_results: list[CheckResult] = field(default_factory=list)


def _parse_detail_blocks_lf(text: str) -> dict[str, str]:
    """Parse the moved blocks in a detail file: item ID -> full text.

    A block starts at a '### ' heading line carrying an item ID marker
    and runs until the next heading line ('## ' or '### ') outside a
    code fence.  The first block wins if an ID appears twice.
    """
    lines = text.split("\n")
    states, _open_after = fence_line_states(lines)
    blocks: dict[str, str] = {}
    current_id: Optional[str] = None
    buffer: list[str] = []

    def flush() -> None:
        if current_id is not None and current_id not in blocks:
            content = list(buffer)
            while content and not content[0].strip():
                content.pop(0)
            while content and not content[-1].strip():
                content.pop()
            blocks[current_id] = "\n".join(content)

    for index, line in enumerate(lines):
        if not states[index] and (
            line.startswith("### ") or line.startswith("## ")
        ):
            flush()
            current_id = None
            buffer = []
            if line.startswith("### "):
                match = ID_RE.search(line)
                if match:
                    current_id = match.group(1)
            continue
        if current_id is not None:
            buffer.append(line)
    flush()
    return blocks



def parse_detail_blocks(text: str) -> dict[str, str]:
    """Preserve CRLF occurring INSIDE an item, not in block separators."""
    if "\r" not in text:
        return _parse_detail_blocks_lf(text)
    chars = []
    offsets = [0]
    pos = 0
    while pos < len(text):
        if text.startswith("\r\n", pos):
            chars.append("\n")
            pos += 2
        elif text[pos] == "\r":
            chars.append("\n")
            pos += 1
        else:
            chars.append(text[pos])
            pos += 1
        offsets.append(pos)
    normalized = "".join(chars)
    parsed = _parse_detail_blocks_lf(normalized)
    if not parsed:
        return parsed
    import re as _detail_re
    pattern = _detail_re.compile(
        r"(?m)^#{3,}[^\n]*?<!-- memory-doctor-id:\s*(ovf-[0-9a-z]+)\s*-->[^\n]*$"
    )
    headings = list(pattern.finditer(normalized))
    for item_id, logical_body in parsed.items():
        matches = [(i, m) for i, m in enumerate(headings) if m.group(1) == item_id]
        if len(matches) != 1:
            raise ValueError(f"ambiguous detail header: {item_id}")
        index, marker = matches[0]
        boundary = (headings[index + 1].start()
                    if index + 1 < len(headings) else len(normalized))
        start = normalized.find(logical_body, marker.end(), boundary)
        if start < 0:
            raise ValueError(f"detail text cannot be located exactly: {item_id}")
        end = start + len(logical_body)
        raw_body = text[offsets[start]:offsets[end]]
        if raw_body.replace("\r\n", "\n").replace("\r", "\n") != logical_body:
            raise ValueError(f"detail text has inconsistent boundaries: {item_id}")
        parsed[item_id] = raw_body
    return parsed


def detail_block_spans(text: str) -> dict[str, tuple[int, int]]:
    """Line spans (start, end) of moved blocks in a detail file,
    including the heading line.  The first block wins per ID."""
    lines = text.split("\n")
    states, _open_after = fence_line_states(lines)
    spans: dict[str, tuple[int, int]] = {}
    current_id: Optional[str] = None
    current_start = 0
    for index, line in enumerate(lines):
        if not states[index] and (
            line.startswith("### ") or line.startswith("## ")
        ):
            if current_id is not None and current_id not in spans:
                spans[current_id] = (current_start, index)
            current_id = None
            if line.startswith("### "):
                match = ID_RE.search(line)
                if match:
                    current_id = match.group(1)
                    current_start = index
    if current_id is not None and current_id not in spans:
        spans[current_id] = (current_start, len(lines))
    return spans


def collect_sidecars(
    directories: Iterable[Path], exclude: Optional[Path] = None
) -> list[dict[str, Any]]:
    """Parse every moves sidecar in the given directories.  Each entry
    is the sidecar's JSON object plus a ``_path`` key with its file
    path."""
    entries: list[dict[str, Any]] = []
    seen_dirs: set[Path] = set()
    for directory in directories:
        if directory is None or not directory.is_dir():
            continue
        resolved = directory.resolve()
        if resolved in seen_dirs:
            continue
        seen_dirs.add(resolved)
        for path in sorted(directory.glob("*.moves.json")):
            if exclude is not None and path.resolve() == exclude.resolve():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            entry = dict(data)
            entry["_path"] = path
            entries.append(entry)
    return entries


def sidecar_item_ids(data: dict[str, Any]) -> set[str]:
    ids = {str(value) for value in data.get("item_ids", [])}
    for entry in data.get("items", []):
        if isinstance(entry, dict) and entry.get("id"):
            ids.add(str(entry["id"]))
    return ids


def sidecar_is_pending(
    data: dict[str, Any], memory_sha256: Optional[str] = None
) -> bool:
    """Whether a moves record shows an apply that never finished.

    A record with no post-apply hash is pending -- *unless* it carries
    the planned post-apply hash and the memory file's current hash
    matches it: then the replacement did happen and only the closing
    record is missing, so the apply counts as finished.  A record
    that repair explicitly resolved (``resolved_by`` is set) is
    never pending.
    """
    if data.get("resolved_by"):
        return False
    if data.get("memory_sha256_after"):
        return False
    planned = data.get("memory_sha256_after_planned")
    if planned and memory_sha256 and planned == memory_sha256:
        return False
    return True


def collect_sidecar_info(
    directories: Iterable[Path],
    exclude: Optional[Path] = None,
    memory_sha256: Optional[str] = None,
) -> tuple[set[str], set[str]]:
    """Collect item IDs recorded in moves sidecars.

    Returns (recorded, pending): every ID any sidecar knows about, and
    the IDs whose apply never finished replacing the memory file --
    those blocks sit in a detail file without being referenced from
    the memory file.  When ``memory_sha256`` (the current hash of the
    memory file) is given, a record whose planned post-apply hash
    matches it is not pending: the replacement happened even though
    the closing record was never written.
    """
    recorded: set[str] = set()
    pending: set[str] = set()
    for data in collect_sidecars(directories, exclude=exclude):
        ids = sidecar_item_ids(data)
        recorded |= ids
        if sidecar_is_pending(data, memory_sha256):
            pending |= ids
    return recorded, pending


def backup_directory(config: dict[str, Any], config_dir: Path) -> Optional[Path]:
    apply_config = config.get("apply", {})
    value = str(apply_config.get("backup_directory", "") or "")
    if value:
        return resolve_path(value, config_dir)
    return None


REPAIR_JOURNAL_NAME = ".repair-journal.json"


def repair_journal_path(
    config: dict[str, Any], config_dir: Path, memory_path: Path
) -> Path:
    """Where repair's operation journal lives: the configured
    backup directory, or the memory file's own directory when no
    backup directory is configured (the same rule make_backup
    uses)."""
    directory = backup_directory(config, config_dir)
    if directory is None:
        directory = memory_path.parent
    return directory / REPAIR_JOURNAL_NAME


def read_repair_journal(path: Path) -> Optional[dict[str, Any]]:
    """The repair journal at ``path``, or None when there is none.
    A journal that exists but cannot be parsed is returned as a
    minimal record with status "unreadable": it still counts as an
    unfinished repair that a human must look at."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"status": "unreadable"}
    if not isinstance(data, dict):
        return {"status": "unreadable"}
    return data


def write_repair_journal(path: Path, journal: dict[str, Any]) -> None:
    """Write the repair journal atomically, with owner-only
    permissions (it names memory contents by ID and hash)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_private(
        path,
        (json.dumps(journal, ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        ),
    )


JOURNAL_AUDIT_NAME = ".repair-journal-audit.json"


def repair_journal_audit_path(
    config: dict[str, Any], config_dir: Path, memory_path: Path
) -> Path:
    """Where the close-journal audit trail lives: next to the
    repair journal itself (the same directory rule)."""
    return (
        repair_journal_path(config, config_dir, memory_path).parent
        / JOURNAL_AUDIT_NAME
    )


def read_journal_audit(path: Path) -> list[dict[str, Any]]:
    """The audit entries recorded for journals closed by hand, or
    an empty list when there is no (readable) audit file.  The
    audit is append-only from the tool's side: entries are never
    removed or rewritten, so a CLOSED_UNRESOLVED acceptance stays
    on record even after the journal itself is finished."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    entries = data.get("entries")
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def append_journal_audit(path: Path, entry: dict[str, Any]) -> None:
    """Append one entry to the close-journal audit file, creating
    it if needed.  Written atomically with owner-only permissions,
    like the journal itself."""
    entries = read_journal_audit(path)
    entries.append(entry)
    document = {
        "tool": "memory-doctor",
        "kind": "repair-journal-audit",
        "version": PLAN_VERSION,
        "entries": entries,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_private(
        path,
        (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        ),
    )


def append_journal_audit_once(path: Path, entry: dict[str, Any]) -> bool:
    """Append a CLOSED_UNRESOLVED audit entry, unless the same
    acceptance is already on record.  Returns True when the entry
    was appended.

    close-journal appends the audit entry *before* it rewrites the
    journal as closed (see run_close_journal), so a process that
    stops in between leaves the acceptance on record with the
    journal still open; re-running close-journal then finishes the
    close, and this deduplication keeps the acceptance from being
    recorded twice.  Entries are deduplicated by journal ID (the
    journal's operation_id); an unreadable journal has no ID, so
    its entries are deduplicated by journal path and unknown-file
    list instead."""
    journal_id = entry.get("journal_id")
    unknown = [str(v) for v in entry.get("unknown_files", [])]
    for existing in read_journal_audit(path):
        if existing.get("status") != "CLOSED_UNRESOLVED":
            continue
        if journal_id is not None:
            if existing.get("journal_id") == journal_id:
                return False
        elif (
            existing.get("journal_id") is None
            and existing.get("journal_path") == entry.get("journal_path")
            and [str(v) for v in existing.get("unknown_files", [])]
            == unknown
        ):
            return False
    append_journal_audit(path, entry)
    return True


REHASH_HISTORY_NAME = ".memory-doctor-rehash-history.json"


def rehash_history_path(memory_path: Path) -> Path:
    """Where the rehash history for references that no moves
    record covers lives: next to the memory file.  A re-anchored
    reference whose item is in a moves record gets its history
    entry in that record; a reference with no record anywhere
    would otherwise leave no permanent trace of the re-anchor, so
    its entry goes to this dedicated history file instead."""
    return memory_path.parent / REHASH_HISTORY_NAME


def read_rehash_history(path: Path) -> list[dict[str, Any]]:
    """The rehash history entries recorded so far, or an empty
    list when there is no (readable) history file."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    entries = data.get("entries")
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def append_rehash_history(
    path: Path, new_entries: list[dict[str, Any]]
) -> None:
    """Append rehash history entries to the history file, creating
    it if needed.  Written atomically with owner-only permissions
    (0600).  An entry whose item ID and new hashes are already
    recorded is skipped, so resuming an interrupted rehash does
    not record the same re-anchor twice."""
    entries = read_rehash_history(path)
    recorded = {
        (
            str(entry.get("id")),
            entry.get("new_raw_sha256"),
            entry.get("new_normalized_sha256"),
        )
        for entry in entries
    }
    for entry in new_entries:
        key = (
            str(entry.get("id")),
            entry.get("new_raw_sha256"),
            entry.get("new_normalized_sha256"),
        )
        if key in recorded:
            continue
        entries.append(entry)
        recorded.add(key)
    document = {
        "tool": "memory-doctor",
        "kind": "rehash-history",
        "version": PLAN_VERSION,
        "entries": entries,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_private(
        path,
        (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        ),
    )


def journal_is_unfinished(journal: Optional[dict[str, Any]]) -> bool:
    """Whether a repair journal still needs reconciliation.  A
    journal closed by hand (``repair --close-journal``) counts as
    finished, exactly like a completed one."""
    return (
        journal is not None
        and journal.get("status") not in ("completed", "closed_manually")
    )


def reconcile_journal_entries(
    journal: dict[str, Any],
) -> tuple[list[str], list[str], list[str]]:
    """Classify an unfinished journal's file entries against the
    files' current hashes: (processed item IDs, pending item IDs,
    unknown file paths).  An entry counts as processed when it is
    marked done or the file now matches its planned after-hash, as
    pending when the file still matches its before-hash, and as
    unknown when it matches neither (or is gone)."""
    processed: list[str] = []
    pending: list[str] = []
    unknown: list[str] = []
    for entry in journal.get("files", []):
        if not isinstance(entry, dict):
            continue
        entry_path = Path(str(entry.get("path", "")))
        ids = [str(v) for v in entry.get("item_ids", [])]
        current_hash: Optional[str] = None
        if entry_path.is_file():
            current_hash = sha256_hex(entry_path.read_bytes())
        if (
            current_hash is not None
            and current_hash == entry.get("sha256_after_planned")
        ):
            processed.extend(ids)
        elif current_hash is None and entry.get("sha256_before") is None:
            # A file that did not exist before the operation (the
            # orphan archive file) and does not exist now: the
            # operation simply has not reached it yet -- pending,
            # not unknown.
            pending.extend(ids)
        elif current_hash is not None and current_hash == entry.get(
            "sha256_before"
        ):
            pending.extend(ids)
        else:
            unknown.append(str(entry_path))
    return (
        sorted(set(processed)),
        sorted(set(pending)),
        sorted(set(unknown)),
    )


def archive_directory(
    config: dict[str, Any], config_dir: Path, memory_path: Path
) -> Path:
    """Where archived orphan blocks live: the configured
    ``archive_directory``, or a "memory-doctor-archive" directory
    next to the memory file.  Deliberately separate from the backup
    directory: archived blocks may be the only copy of their text,
    so they are never part of the backup rotation."""
    value = str(config.get("archive_directory", "") or "")
    if value:
        return resolve_path(value, config_dir)
    return memory_path.parent / "memory-doctor-archive"


def _paths_overlap(first: Path, second: Path) -> bool:
    """Whether two directory paths are the same directory or one
    contains the other (compared after resolving symlinks)."""
    try:
        resolved_first = first.resolve()
        resolved_second = second.resolve()
    except OSError:
        return False
    return (
        resolved_first == resolved_second
        or resolved_first.is_relative_to(resolved_second)
        or resolved_second.is_relative_to(resolved_first)
    )


def validate_directory_layout(
    config: dict[str, Any], config_dir: Path, memory_path: Path
) -> None:
    """Refuse directory settings under which the tool's own
    dedicated folders can destroy each other (write commands call
    this before changing anything).

    The rules, over the three dedicated folders -- the overflow
    (detail) directory, the archive directory, and the backup
    directory *when one is configured*:
      * the archive directory and the backup directory must never
        overlap (same directory, or one inside the other);
      * the overflow directory must not overlap the archive
        directory, nor a configured backup directory.
    The default layout is untouched by these rules: with no backup
    directory configured, backups land in the memory file's own
    directory -- which is also where the default archive directory
    sits -- and that placement is not a dedicated-folder overlap,
    so it stays allowed.  What is refused is pointing two of the
    tool's own working folders at each other, where e.g. archived
    blocks (possibly the only copy of a text) would fall under the
    backup rotation, or detail files would be scanned as archive
    or backup files.
    """
    overflow_dir = resolve_path(config["overflow_directory"], config_dir)
    archive_dir = archive_directory(config, config_dir, memory_path)
    if _paths_overlap(overflow_dir, archive_dir):
        raise AbortError(
            "the overflow directory and the archive directory "
            f"overlap ({overflow_dir} / {archive_dir}); archived "
            "blocks must live outside the detail files they are "
            "scanned against. Fix the configuration; nothing was "
            "changed."
        )
    configured_backup = backup_directory(config, config_dir)
    if configured_backup is not None:
        if _paths_overlap(archive_dir, configured_backup):
            raise AbortError(
                "the archive directory and the configured backup "
                f"directory overlap ({archive_dir} / "
                f"{configured_backup}); archived blocks may be the "
                "only copy of their text and must never fall under "
                "the backup rotation. Fix the configuration; "
                "nothing was changed."
            )
        if _paths_overlap(overflow_dir, configured_backup):
            raise AbortError(
                "the overflow directory and the configured backup "
                f"directory overlap ({overflow_dir} / "
                f"{configured_backup}); detail files and backups "
                "must live in separate folders. Fix the "
                "configuration; nothing was changed."
            )


ARCHIVE_INDEX_NAME = "archived-orphans-index.json"


def archive_index_path(archive_dir: Path) -> Path:
    return archive_dir / ARCHIVE_INDEX_NAME


def read_archive_index(archive_dir: Path) -> dict[str, Any]:
    """The archive index: one entry per archived block, with its
    item ID, the detail file it came from, its raw hash, the
    archive file holding it, and when it was archived.  A missing
    or unreadable index reads as empty (the archive files
    themselves are still scanned for their blocks)."""
    path = archive_index_path(archive_dir)
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = None
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            return data
    return {"tool": "memory-doctor", "version": PLAN_VERSION, "entries": []}


def write_archive_index(archive_dir: Path, index: dict[str, Any]) -> None:
    archive_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_private(
        archive_index_path(archive_dir),
        (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        ),
    )


def archived_block_ids(archive_dir: Path) -> set[str]:
    """Item IDs already held in the archive: from the index and from
    the blocks physically present in the archive files.  Archiving
    is idempotent per item ID, so this set decides what must not be
    written twice."""
    ids: set[str] = set()
    index = read_archive_index(archive_dir)
    for entry in index.get("entries", []):
        if isinstance(entry, dict) and entry.get("id"):
            ids.add(str(entry["id"]))
    if archive_dir.is_dir():
        for path in sorted(archive_dir.glob("archived-orphans-*.md")):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            ids |= set(parse_detail_blocks(text))
    return ids


def archived_block_raw_hashes(archive_dir: Path) -> dict[str, set[str]]:
    """Item ID -> the set of raw hashes of the block texts
    physically present in the archive files.  The archive reuse
    decision is made against this, not against ID presence alone:
    a block counts as already archived only when a physically
    present copy's raw hash equals the block being archived.  An
    ID whose archived copy was edited afterwards (or whose index
    entry survives without any copy) does not count, and the block
    is archived again into a new archive file."""
    hashes: dict[str, set[str]] = {}
    if archive_dir.is_dir():
        for path in sorted(archive_dir.glob("archived-orphans-*.md")):
            if not path.is_file():
                continue
            try:
                text = read_text_exact(path, errors="replace")
            except OSError:
                continue
            for item_id, block_text in parse_detail_blocks(text).items():
                hashes.setdefault(item_id, set()).add(
                    raw_hash_for(block_text)
                )
    return hashes


def archive_file_holding(
    archive_dir: Path,
    item_id: str,
    raw_hash: Optional[str] = None,
    preferred: Optional[Path] = None,
    strict_preferred: bool = False,
) -> Optional[Path]:
    """Select only a physical archive copy matching its expected raw hash.

    In strict mode the index path is authoritative: no fall back to an old
    copy with the same ID, which could silently restore modified text.
    """
    def valid(path: Path) -> bool:
        if not path.is_file() or path.is_symlink():
            return False
        try:
            block = parse_detail_blocks(read_text_exact(path)).get(item_id)
        except OSError:
            return False
        return block is not None and (not raw_hash or raw_hash_for(block) == raw_hash)

    if preferred is not None:
        if valid(preferred):
            return preferred
        if strict_preferred:
            return None
    if not archive_dir.is_dir():
        return None
    for path in sorted(archive_dir.glob("archived-orphans-*.md")):
        if path == preferred:
            continue
        if valid(path):
            return path
    return None


def sidecar_entry_matches(
    entry: dict[str, Any], block_text: str, strict: bool = False
) -> bool:
    """Whether one moves-record item entry matches a detail block's
    text.  Current (hash version 2) entries carry both hashes and
    must match the raw hash.  Older entries carry only
    ``item_sha256`` -- and which kind of hash that is depends on the
    version that wrote the record (raw up to v5, normalized in
    v6) -- so they match on the raw hash first and then on the
    normalized hash (the legacy fallback).  An entry with no hash at
    all can only be checked for existence and counts as matching.

    With ``strict=True`` only a raw-hash match counts: a legacy
    single-hash entry must equal the block's raw hash (the
    normalized fallback is not accepted), and an entry with no hash
    at all does not match, because raw identity cannot be proven.
    Strict matching is for the decisions that can lose data -- the
    purge's spare-copy counting and the archive reuse decision --
    where "the same text survives elsewhere" must be exact.
    Ordinary reporting-side comparisons (record completion,
    duplicate detection) keep the tolerant default."""
    raw = entry.get("item_raw_sha256")
    if raw:
        return raw_hash_for(block_text) == raw
    recorded = entry.get("item_sha256")
    if recorded:
        if strict:
            return raw_hash_for(block_text) == recorded
        return (
            raw_hash_for(block_text) == recorded
            or content_hash_for(block_text) == recorded
        )
    return not strict


def resolve_reference_path(recorded: str, memory_path: Path) -> Path:
    """Resolve the file path written in a reference line.

    There is exactly one base: an absolute path (after ~ expansion)
    is used as-is; a relative path is resolved against the directory
    of the memory file, and nothing else.  References written by
    apply are relative to the memory file's directory, so this is
    the path the reference was written against.  (Older versions
    also fell back to the configuration file's directory; that
    fallback is gone, so a relative reference that does not resolve
    from the memory file's directory is simply broken.  When
    ``base_dir`` is configured, configuration paths -- including the
    memory file itself -- already resolve against it, so the memory
    file's directory is the base_dir-based directory.)"""
    expanded = Path(recorded).expanduser()
    if expanded.is_absolute():
        return expanded
    return memory_path.parent / expanded


_REFERENCE_PATH_RE = re.compile(r"（詳細:\s*(.+?)#(ovf-[0-9a-f]{12})）")


def parse_references(
    memory_text: str,
) -> dict[str, dict[str, Any]]:
    """References in the memory file: item ID -> a record with the
    keys ``hash_version`` (int), ``raw``, ``norm`` and ``sha256``
    (the recorded hashes, or None), and ``path``.

    A reference is a line carrying the memory-doctor-ref marker; the
    recorded file path is the one in the human-readable part of the
    same line (（詳細: <path>#<id>）).  A reference whose line carries
    no readable path gets path=None and is verified against the whole
    overflow directory instead (legacy form).  A reference with no
    ``hv:`` field is a pre-versioning (legacy) reference: its single
    ``sha256:`` value is *not* assumed to be one fixed kind of hash
    (see reference_block_status)."""
    references: dict[str, dict[str, Any]] = {}
    for line in memory_text.split("\n"):
        match = REF_RE.search(line)
        if not match:
            continue
        item_id = match.group(1)
        if item_id in references:
            continue
        fields: dict[str, str] = {}
        for token in REF_TOKEN_RE.finditer(match.group(2) or ""):
            fields[token.group(1)] = token.group(2)
        recorded_path: Optional[str] = None
        path_match = _REFERENCE_PATH_RE.search(line)
        if path_match and path_match.group(2) == item_id:
            recorded_path = path_match.group(1).strip()
        references[item_id] = {
            "hash_version": int(fields["hv"]) if "hv" in fields else 1,
            "raw": fields.get("raw"),
            "norm": fields.get("norm"),
            "sha256": fields.get("sha256"),
            "path": recorded_path,
        }
    return references


def legacy_hash_form(
    sidecars: list[dict[str, Any]],
    item_id: str,
    recorded: Optional[str],
) -> Optional[str]:
    """Which kind of hash a legacy (pre-versioning) reference's
    recorded value is, as proven by the moves records -- or None
    when the records cannot prove it.

    Returns "raw", "normalized", "both", "existence", or None:
      * a record entry carrying ``item_raw_sha256`` (hash version 2)
        proves both hashes: the recorded value is compared against
        each, and whichever it equals decides the form ("both" when
        it equals neither -- the form is known, the value is simply
        wrong, so the reference is broken either way).
      * an entry carrying only ``item_sha256`` recorded whichever
        hash its writing version used: the record's own top-level
        ``version`` decides -- 6 recorded the normalized hash, 5 and
        earlier recorded the raw hash.  Any other version leaves the
        form unproven (None).
      * an entry with no hash at all proves only existence.
    """
    for data in sidecars:
        items = data.get("items")
        if not isinstance(items, list):
            continue
        for entry in items:
            if not isinstance(entry, dict):
                continue
            if str(entry.get("id")) != item_id:
                continue
            raw = entry.get("item_raw_sha256")
            single = entry.get("item_sha256")
            if raw:
                if recorded is not None and recorded == raw:
                    return "raw"
                if recorded is not None and single and recorded == single:
                    return "normalized"
                return "both"
            if single:
                version = data.get("version")
                if version == 6:
                    return "normalized"
                if isinstance(version, int) and version <= 5:
                    return "raw"
                return None
            return "existence"
    return None


def reference_block_status(
    reference: dict[str, Any],
    block_text: Optional[str],
    legacy_form: Optional[str] = None,
) -> str:
    """Verify one reference against the text of its detail block.

    Returns "ok", "legacy_raw", "legacy_normalized",
    "legacy_ambiguous", "normalized_only", or "broken":
      * hash version 2 (current): the recorded raw hash must match
        the block's raw hash.  If only the normalized hash matches,
        the block's exact bytes differ from what was moved (line
        endings, Unicode form, or trailing whitespace changed) --
        that is reported as "normalized_only", not as ok.
      * legacy references (no ``hv:`` field) do not all record the
        same kind of hash: versions up to v5 recorded the raw hash,
        v6 recorded the normalized hash.  When the moves records
        prove which form this reference's value is (see
        legacy_hash_form), only that form is tried.  When they
        cannot, a raw match still verifies ("legacy_raw") -- the
        raw hash is the strict identity, so a raw match is
        unambiguous -- but a normalized-only match is reported as
        "legacy_ambiguous": it cannot be told apart from a v6
        record (where the normalized hash *was* the recorded form)
        or from bytes that changed in normalization-only ways, so
        it is a warning, not a verification.  Legacy matches are
        reported separately by check but are not integrity
        failures; ``repair --rehash`` migrates them to the
        hash-version-2 form.
      * a reference with no recorded hash at all can only be checked
        for the block's existence.
    """
    if block_text is None:
        return "broken"
    if reference["hash_version"] >= 2:
        recorded_raw = reference["raw"]
        recorded_norm = reference["norm"]
        if recorded_raw is None and recorded_norm is None:
            return "ok"
        if recorded_raw is not None:
            if raw_hash_for(block_text) == recorded_raw:
                return "ok"
            if (
                recorded_norm is not None
                and content_hash_for(block_text) == recorded_norm
            ):
                return "normalized_only"
            return "broken"
        return (
            "ok"
            if content_hash_for(block_text) == recorded_norm
            else "broken"
        )
    recorded = reference["sha256"]
    if recorded is None:
        return "ok"
    raw_match = raw_hash_for(block_text) == recorded
    norm_match = content_hash_for(block_text) == recorded
    if legacy_form == "raw":
        return "legacy_raw" if raw_match else "broken"
    if legacy_form == "normalized":
        return "legacy_normalized" if norm_match else "broken"
    if legacy_form == "both":
        if raw_match:
            return "legacy_raw"
        if norm_match:
            return "legacy_normalized"
        return "broken"
    if legacy_form == "existence":
        return "ok"
    # No provenance: see the docstring -- raw verifies, a
    # normalized-only match is ambiguous.
    if raw_match:
        return "legacy_raw"
    if norm_match:
        return "legacy_ambiguous"
    return "broken"


def lookup_reference_block(
    item_id: str,
    reference: dict[str, Any],
    memory_path: Path,
    detail_blocks: dict[str, str],
) -> Optional[str]:
    """The detail block text a reference points at: the file its own
    line names, opened directly.  Finding the same ID somewhere else
    does not count.  A legacy reference with no recorded path falls
    back to the directory-wide scan."""
    if reference["path"]:
        target = resolve_reference_path(reference["path"], memory_path)
        if target.is_file():
            named_blocks = parse_detail_blocks(
                read_text_exact(target, errors="replace")
            )
            return named_blocks.get(item_id)
        return None
    return detail_blocks.get(item_id)


def run_check(config: dict[str, Any], config_dir: Path) -> list[CheckResult]:
    results: list[CheckResult] = []

    for entry in config.get("files", []):
        path = resolve_path(entry["path"], config_dir)
        budget = int(entry["budget_bytes"])
        name = str(entry.get("name") or path.name)
        if not path.is_file():
            results.append(
                CheckResult(name, str(path), "MISSING", None, budget, None)
            )
            continue
        size = path.stat().st_size
        difference = size - budget
        results.append(
            CheckResult(
                name,
                str(path),
                "OVER" if difference > 0 else "OK",
                size,
                budget,
                difference,
            )
        )

    daily = config.get("daily_logs", {})
    directory_value = daily.get("directory")
    if directory_value:
        directory = resolve_path(directory_value, config_dir)
        warning = int(daily.get("warning_bytes", 102400))
        pattern = str(daily.get("glob", "*.md"))
        if not directory.is_dir():
            results.append(
                CheckResult(
                    "daily logs directory",
                    str(directory),
                    "MISSING",
                    None,
                    warning,
                    None,
                )
            )
        else:
            for path in sorted(directory.glob(pattern)):
                if not path.is_file():
                    continue
                size = path.stat().st_size
                difference = size - warning
                results.append(
                    CheckResult(
                        f"daily log {path.name}",
                        str(path),
                        "WARN" if difference > 0 else "OK",
                        size,
                        warning,
                        difference,
                    )
                )

    # Overflow (detail) directory: file count and total size.
    # Backup files are explicitly excluded (see is_backup_file).
    memory_path = resolve_path(config["memory_file"], config_dir)
    scan_backup_dir = effective_backup_dir(config, config_dir, memory_path)
    detail_files: list[Path] = []
    overflow_value = config.get("overflow_directory")
    if overflow_value:
        overflow_dir = resolve_path(overflow_value, config_dir)
        if overflow_dir.is_dir():
            detail_files = detail_file_paths(overflow_dir, scan_backup_dir)
            total = sum(path.stat().st_size for path in detail_files)
            results.append(
                CheckResult(
                    f"overflow detail files ({len(detail_files)} files)",
                    str(overflow_dir),
                    "OK",
                    total,
                    total,
                    0,
                )
            )

    # Integrity of moved items, in both directions:
    #  * every reference in the memory file is verified against the
    #    file its own line names: that file is opened directly and
    #    must contain the referenced block with a matching content
    #    hash.  Finding the same ID somewhere else in the overflow
    #    directory does *not* make the reference valid.
    #  * the directory-wide scan is used only for the other two
    #    directions: detail blocks that no reference and no moves
    #    sidecar accounts for are orphans; blocks from an interrupted
    #    apply are reported separately; a block whose full text also
    #    still sits in the memory file is a duplicate (kept in both
    #    places)
    if memory_path.is_file():
        memory_text = read_text_exact(memory_path)
        references = parse_references(memory_text)

        detail_blocks: dict[str, str] = {}
        for detail_file in detail_files:
            parsed = parse_detail_blocks(
                read_text_exact(detail_file, errors="replace")
            )
            for item_id, block_text in parsed.items():
                detail_blocks.setdefault(item_id, block_text)

        # The moves records are needed twice below: to decide the
        # hash form of legacy references (provenance), and to tell
        # recorded blocks from orphans.  Collect them once.
        sidecar_dirs: list[Path] = [memory_path.parent]
        configured_backup_dir = backup_directory(config, config_dir)
        if configured_backup_dir is not None:
            sidecar_dirs.append(configured_backup_dir)
        sidecars = collect_sidecars(sidecar_dirs)
        memory_hash = sha256_hex(memory_text.encode("utf-8"))
        recorded_ids: set[str] = set()
        pending_ids: set[str] = set()
        for data in sidecars:
            ids = sidecar_item_ids(data)
            recorded_ids |= ids
            if sidecar_is_pending(data, memory_hash):
                pending_ids |= ids

        if references:
            broken: list[str] = []
            normalized_only: list[str] = []
            legacy_ambiguous: list[str] = []
            legacy_raw = 0
            legacy_normalized = 0
            for item_id, reference in references.items():
                block_text = lookup_reference_block(
                    item_id, reference, memory_path, detail_blocks
                )
                form = None
                if reference["hash_version"] < 2:
                    form = legacy_hash_form(
                        sidecars, item_id, reference["sha256"]
                    )
                status = reference_block_status(
                    reference, block_text, legacy_form=form
                )
                if status == "broken":
                    broken.append(item_id)
                elif status == "normalized_only":
                    normalized_only.append(item_id)
                elif status == "legacy_raw":
                    legacy_raw += 1
                elif status == "legacy_normalized":
                    legacy_normalized += 1
                elif status == "legacy_ambiguous":
                    legacy_ambiguous.append(item_id)
            results.append(
                CheckResult(
                    f"references ({len(references)} referenced, "
                    f"{len(broken)} broken)",
                    str(memory_path),
                    "BROKEN" if broken else "OK",
                    None,
                    0,
                    None,
                )
            )
            if legacy_raw or legacy_normalized:
                # Pre-versioning references that still verify (raw
                # first, then normalized).  Not a failure -- the
                # count is reported so the migration to the current
                # form (repair --rehash) stays visible.
                results.append(
                    CheckResult(
                        f"legacy references "
                        f"({legacy_raw + legacy_normalized}: "
                        f"raw {legacy_raw}, "
                        f"normalized {legacy_normalized})",
                        str(memory_path),
                        "LEGACY",
                        None,
                        0,
                        None,
                    )
                )
            if normalized_only:
                # The block exists and its content matches after
                # normalization, but its exact bytes differ from
                # what was moved (line endings, Unicode form, or
                # trailing whitespace).  That is an integrity
                # finding of its own, not an ok.
                results.append(
                    CheckResult(
                        f"normalized-only references "
                        f"({len(normalized_only)})",
                        str(memory_path),
                        "NORMALIZED_ONLY",
                        None,
                        0,
                        None,
                    )
                )
            if legacy_ambiguous:
                # Legacy references whose recorded hash matches
                # only after normalization, with no moves record to
                # prove which hash form the value is.  Not counted
                # as verified (a v6-era normalized record and a
                # byte-level change look exactly alike here), but
                # not an integrity failure either: reported as its
                # own warning category.
                results.append(
                    CheckResult(
                        f"legacy references with ambiguous hash form "
                        f"({len(legacy_ambiguous)})",
                        str(memory_path),
                        "LEGACY_AMBIGUOUS",
                        None,
                        0,
                        None,
                    )
                )

        if detail_blocks:
            recorded, pending = recorded_ids, pending_ids
            referenced_ids = set(references)
            unapplied = sorted(
                item_id
                for item_id in pending
                if item_id in detail_blocks and item_id not in referenced_ids
            )
            if unapplied:
                results.append(
                    CheckResult(
                        f"interrupted apply blocks ({len(unapplied)})",
                        str(memory_path),
                        "UNAPPLIED",
                        None,
                        0,
                        None,
                    )
                )
            orphans = sorted(
                item_id
                for item_id in detail_blocks
                if item_id not in referenced_ids and item_id not in recorded
            )
            if orphans:
                results.append(
                    CheckResult(
                        f"orphaned detail blocks ({len(orphans)})",
                        str(memory_path),
                        "ORPHAN",
                        None,
                        0,
                        None,
                    )
                )
            duplicates = sorted(
                item_id
                for item_id, block_text in detail_blocks.items()
                if len(block_text) >= 50
                and block_text in memory_text
            )
            if duplicates:
                results.append(
                    CheckResult(
                        f"duplicated detail blocks ({len(duplicates)})",
                        str(memory_path),
                        "DUPLICATE",
                        None,
                        0,
                        None,
                    )
                )

        # An unfinished repair journal means a repair run stopped
        # partway; its recorded state has to be reconciled before
        # the files can be trusted (repair reports the details).
        # A journal closed by hand counts as finished.
        journal_path = repair_journal_path(config, config_dir, memory_path)
        journal = read_repair_journal(journal_path)
        if journal_is_unfinished(journal):
            results.append(
                CheckResult(
                    "interrupted repair journal",
                    str(journal_path),
                    "REPAIR_JOURNAL",
                    None,
                    0,
                    None,
                )
            )

        # Journals closed by hand over unknown file states leave a
        # permanent audit trail (see run_close_journal): the journal
        # itself is finished, but the fact that unresolved state was
        # accepted by hand must not disappear.  Reported as a
        # NOTICE -- visible, but never an integrity failure.
        audit_path = repair_journal_audit_path(
            config, config_dir, memory_path
        )
        audit_entries = read_journal_audit(audit_path)
        if audit_entries:
            results.append(
                CheckResult(
                    f"repair journals closed by hand over "
                    f"unresolved state ({len(audit_entries)} "
                    f"CLOSED_UNRESOLVED, manually accepted)",
                    str(audit_path),
                    "NOTICE",
                    None,
                    0,
                    None,
                )
            )

        # Advisory only: deeply indented lines outside items may be
        # indented code blocks, which this tool does not parse.  A
        # NOTICE never affects the exit code; in JSON output it is
        # reported in the "notices" array, not in "warnings".
        if indented_code_warnings(memory_text):
            results.append(
                CheckResult(
                    "indented lines outside items "
                    "(possible indented code blocks)",
                    str(memory_path),
                    "NOTICE",
                    None,
                    0,
                    None,
                )
            )
    return results


INTEGRITY_STATUSES = {
    "BROKEN",
    "ORPHAN",
    "UNAPPLIED",
    "DUPLICATE",
    "NORMALIZED_ONLY",
    "REPAIR_JOURNAL",
}

# Repair action kinds that remove blocks from detail files.  These
# may only run with --yes against a plan (see PlanRequiredError);
# completing interrupted records removes nothing and is exempt.
DESTRUCTIVE_REPAIR_KINDS = {
    "removed_duplicates",
    "removed_unapplied",
    "purged_orphans",
    "archived_orphans",
}


def check_exit_code(results: Iterable[CheckResult]) -> int:
    statuses = {result.status for result in results}
    if statuses & INTEGRITY_STATUSES:
        return EXIT_INTEGRITY
    if "MISSING" in statuses:
        return EXIT_ERROR
    # LEGACY (references in the old form that still verify) and
    # NOTICE (advisory findings) never raise the exit code.
    if statuses - {"OK", "LEGACY", "NOTICE"}:
        return EXIT_WARNING
    return EXIT_OK


_TRAILING_NOTE_RE = re.compile(r"\s*[（(][^（）()]*[）)]\s*$")


def normalize_section_title(raw_title: str) -> str:
    """The canonical form of a heading title: surrounding whitespace
    removed, and a trailing parenthetical note -- full-width （…） or
    half-width (...) -- removed (repeatedly, when several notes are
    stacked).  The same normalization is applied to heading titles in
    the file and to the names in ``protected_sections``, so writing
    "決定事項（変更禁止）" in the configuration matches the heading
    "## 決定事項（変更禁止）" exactly."""
    title = raw_title.strip()
    while True:
        stripped = _TRAILING_NOTE_RE.sub("", title).strip()
        if stripped == title or not stripped:
            return title
        title = stripped


def parse_sections(text: str) -> list[Section]:
    """Split into sections at heading lines.  Fences are analysed for
    the whole file first, so headings inside fenced code blocks do not
    start a section.  Each section records its ancestor headings (the
    enclosing higher-level sections) for protection checks.  Lines
    before the first heading belong to no section and are dropped:
    they are never parsed as items."""
    lines = text.splitlines()
    states, open_after = fence_line_states(lines)
    sections: list[Section] = []
    stack: list[Section] = []
    current: Optional[Section] = None
    for index, line in enumerate(lines):
        match = None if states[index] else HEADING_RE.match(line)
        if match:
            level = len(match.group(1))
            raw_title = match.group(2).strip()
            title = normalize_section_title(raw_title)
            while stack and stack[-1].level >= level:
                stack.pop()
            current = Section(
                title=title,
                raw_title=raw_title,
                level=level,
                line_number=index + 1,
                ancestors=[section.title for section in stack],
            )
            sections.append(current)
            stack.append(current)
        elif current is not None:
            current.lines.append(line)
            current.line_states.append(states[index])
            current.line_open_after.append(open_after[index])
    return sections


_DATE_ONLY_RE = re.compile(r"^[\d\s\-/.:：〜~年月日()（）]+$")
_SEPARATOR_RE = re.compile(r"[：:]")


def truncate_title(title: str) -> str:
    """Cap a title at TITLE_MAX_CHARS without breaking inline markup.

    When the title is cut, an unclosed backtick span or link bracket
    at the cut point is dropped (cutting back to just before it) so
    the reference line left in the main file never carries a dangling
    symbol, and an ellipsis marks the truncation.
    """
    if len(title) <= TITLE_MAX_CHARS:
        return title
    cut = title[: TITLE_MAX_CHARS - 1]
    if cut.count("`") % 2 == 1:
        cut = cut[: cut.rfind("`")]
    if cut.count("[") > cut.count("]"):
        cut = cut[: cut.rfind("[")]
    return cut.rstrip() + "…"


def item_title(text: str) -> str:
    """The item's own title, taken from its first line.  This is the
    item's own wording, never a generated summary.

    The title is the part before the first colon separator (full-width
    or half-width), unless that part is only a date/time or an extremely
    short label -- then the title extends to the next separator, or to
    the whole first line (capped) when there is no usable separator.
    Titles longer than the cap are truncated cleanly (see
    truncate_title).  This extraction is shared: apply leaves it in
    the main file, and stale uses it as the item's topic.
    """
    lines = text.splitlines()
    first_line = lines[0] if lines else ""
    first_line = re.sub(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)", "", first_line).strip()
    for match in _SEPARATOR_RE.finditer(first_line):
        head = first_line[: match.start()].strip()
        if len(head) >= 3 and not _DATE_ONLY_RE.match(head):
            return truncate_title(head)
    return truncate_title(first_line)


def parse_items(section: Section) -> list[Item]:
    """Parse the section body into top-level list blocks ("items").

    A block starts at a list marker in column 0 and runs until the next
    top-level list item, a paragraph or table starting at column 0
    after a blank line, or the end of the section.  Lines inside fenced
    code blocks are never item starts and never end a block, so tables
    and code blocks inside a block stay whole.  A block that ends while
    a code fence is still open is flagged with parse_warning and is
    never a move candidate.
    """
    lines = section.lines
    if len(section.line_states) == len(lines):
        states = section.line_states
        open_after = section.line_open_after
    else:
        states, open_after = fence_line_states(lines)

    starts = [
        index
        for index, line in enumerate(lines)
        if not states[index] and TOP_ITEM_RE.match(line)
    ]

    items: list[Item] = []
    same_text_counts: dict[str, int] = {}
    for position, start in enumerate(starts):
        limit = (
            starts[position + 1] if position + 1 < len(starts) else len(lines)
        )
        end = start + 1
        seen_blank = False
        while end < limit:
            line = lines[end]
            if states[end]:
                seen_blank = False
                end += 1
                continue
            if not line.strip():
                seen_blank = True
                end += 1
                continue
            if seen_blank and not line[0].isspace():
                break  # paragraph/table at column 0 ends the item
            seen_blank = False
            end += 1
        block_lines = lines[start:end]
        trimmed = list(block_lines)
        while trimmed and not trimmed[-1].strip():
            trimmed.pop()
        if not trimmed:
            continue
        block = "\n".join(trimmed)
        text = block.strip()
        last_index = start + len(trimmed) - 1
        # The ID's occurrence index counts only earlier items in this
        # section with the *same* text, so unrelated edits elsewhere
        # in the section never renumber this item.
        content_hash = content_hash_for(text)
        occurrence = same_text_counts.get(content_hash, 0)
        same_text_counts[content_hash] = occurrence + 1
        items.append(
            Item(
                section=section.title,
                line_number=section.line_number + start + 1,
                text=text,
                byte_length=byte_len(block + "\n"),
                title=item_title(text),
                item_id=item_id_for(
                    " / ".join(
                        list(section.ancestors) + [section.title]
                    ),
                    occurrence,
                    text,
                ),
                content_hash=content_hash,
                raw_hash=raw_hash_for(text),
                section_path=list(section.ancestors) + [section.title],
                parse_warning=bool(
                    last_index < len(open_after) and open_after[last_index]
                ),
            )
        )
    return items


def all_items(sections: Iterable[Section]) -> list[Item]:
    items: list[Item] = []
    for section in sections:
        items.extend(parse_items(section))
    return items


def indented_code_warnings(text: str) -> list[str]:
    """Warn when the file has lines indented by 4 or more spaces (or
    a tab) outside any item and outside fenced code blocks.

    Indented (4-space) code blocks are not parsed as code blocks by
    this tool, so such lines can hide structure the item parser does
    not see.  The warning is advisory only: the lines are never
    treated as items either way."""
    covered: set[int] = set()
    for section in parse_sections(text):
        for item in parse_items(section):
            line_count = item.text.count("\n") + 1
            for number in range(
                item.line_number, item.line_number + line_count
            ):
                covered.add(number)
    lines = text.split("\n")
    states, _open_after = fence_line_states(lines)
    count = 0
    for index, line in enumerate(lines):
        if states[index] or (index + 1) in covered:
            continue
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if stripped and (indent >= 4 or line.startswith("\t")):
            count += 1
    if not count:
        return []
    return [
        f"{count} line(s) are indented by 4 or more spaces outside "
        "any item; indented code blocks are not parsed by this tool, "
        "so structure inside them is invisible to the item parser"
    ]


def is_backup_file(path: Path, backup_dir: Optional[Path] = None) -> bool:
    """Whether a file is one of this tool's backups.  Two conditions
    must both hold: the name carries a backup marker (a timestamped
    ``.bak-`` name, or a ``-pre-repair`` / ``-pre-restore`` /
    ``-pre-clean`` / ``.pre-repair-`` / ``.pre-clean-`` /
    ``.pre-unarchive-`` snapshot), *and* the file actually sits in
    the backup directory.  The location condition matters: a name
    alone could occur by accident in ordinary data, and such a file
    must not silently drop out of every scan -- name-only exclusion
    applies only inside the backup directory itself.  Backups are
    excluded from every detail-file scan and from the spare-copy
    search used by repair's orphan purge: a backup must never count
    as "another copy" that lets the original be deleted, and must
    never be reported as an orphan or duplicate itself."""
    name = path.name
    marked = (
        ".bak-" in name
        or "-pre-repair" in name
        or "-pre-restore" in name
        or "-pre-clean" in name
        or ".pre-repair-" in name
        or ".pre-clean-" in name
        or ".pre-unarchive-" in name
        or ".pre-close-journal-" in name
    )
    if not marked or backup_dir is None:
        return False
    try:
        return path.resolve().parent == backup_dir.resolve()
    except OSError:
        return False


def effective_backup_dir(
    config: dict[str, Any], config_dir: Path, memory_path: Path
) -> Path:
    """The directory backups actually land in: the configured
    backup directory, or the memory file's own directory (the same
    rule make_backup uses)."""
    configured = backup_directory(config, config_dir)
    return configured if configured is not None else memory_path.parent


def detail_file_paths(
    overflow_dir: Path, backup_dir: Optional[Path] = None
) -> list[Path]:
    """The detail files in the overflow directory: every ``*.md``
    file that is not one of this tool's backups (see is_backup_file
    for the two conditions)."""
    if not overflow_dir.is_dir():
        return []
    return sorted(
        path
        for path in overflow_dir.glob("*.md")
        if path.is_file() and not is_backup_file(path, backup_dir)
    )


FULL_DATE_RE = re.compile(
    r"(?P<year>20\d{2})[-/](?P<month>0?[1-9]|1[0-2])[-/]"
    r"(?P<day>[12]\d|3[01]|0?[1-9])(?!\d)"
)
JP_DATE_RE = re.compile(
    r"(?P<year>20\d{2})年(?P<month>0?[1-9]|1[0-2])月"
    r"(?P<day>[12]\d|3[01]|0?[1-9])日"
)
DAY_ONLY_RANGE_RE = re.compile(
    r"(?P<year>20\d{2})[-/](?P<month>0?[1-9]|1[0-2])[-/]"
    r"(?P<start>0?[1-9]|[12]\d|3[01])\s*[〜~\-–]\s*"
    r"(?P<end>0?[1-9]|[12]\d|3[01])(?:日|(?=\D|$))"
)


def _safe_date(year: int, month: int, day: int) -> Optional[date]:
    try:
        return date(year, month, day)
    except ValueError:
        return None


def extract_dates(text: str) -> list[date]:
    """Extract explicit dates.  Recognized formats: YYYY-MM-DD,
    YYYY/MM/DD, YYYY年M月D日, and the end day of a same-month day range
    written as YYYY-MM-DD〜DD (or with - / ~ / – separators)."""
    found: list[date] = []

    for match in DAY_ONLY_RANGE_RE.finditer(text):
        end = _safe_date(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("end")),
        )
        if end:
            found.append(end)

    for pattern in (FULL_DATE_RE, JP_DATE_RE):
        for match in pattern.finditer(text):
            parsed = _safe_date(
                int(match.group("year")),
                int(match.group("month")),
                int(match.group("day")),
            )
            if parsed:
                found.append(parsed)
    return sorted(set(found))


def normalize_for_similarity(text: str) -> str:
    text = re.sub(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)", "", text)
    text = re.sub(r"[`*_#>\[\]()（）「」『』:：/／、。,。・\- ]", "", text)
    return text.lower()


def topic_for_similarity(text: str) -> str:
    """The item's topic for similarity comparison: exactly the title
    extraction apply uses (item_title), normalized.  Sharing the
    extraction means a date-only or short-label head is skipped the
    same way in both places, so two unrelated items that merely share
    a date prefix do not compare as identical topics."""
    return normalize_for_similarity(item_title(text))[:80]


def bigram_similarity(left: str, right: str) -> float:
    """Dice coefficient over character bigrams of the normalized topic
    strings (see normalize_for_similarity / topic_for_similarity)."""

    def bigrams(value: str) -> set[str]:
        if len(value) < 2:
            return {value} if value else set()
        return {value[index : index + 2] for index in range(len(value) - 1)}

    left_set = bigrams(left)
    right_set = bigrams(right)
    if not left_set or not right_set:
        return 0.0
    return 2 * len(left_set & right_set) / (len(left_set) + len(right_set))


def find_section(sections: list[Section], heading: str) -> Optional[Section]:
    for section in sections:
        if section.title == heading or section.title.startswith(heading):
            return section
    return None


# Heading fallbacks for known memory layouts, selected with the
# stale configuration's "preset" key.  The standard Muse memory
# layout (Facts / Preferences / Commitments) has no sections named
# 現在の問題 / 期限 / 解決済み, so with the built-in defaults alone
# stale silently checked nothing there -- it only printed "section
# not found" warnings.  A preset adds the layout's headings as
# fallbacks: the configured heading is tried first, then the preset's,
# and the first one present in the file wins.  An unknown preset name
# is a configuration error, not a silent no-op.
STALE_PRESETS: dict[str, dict[str, list[str]]] = {
    "muse": {
        "current_problems_heading": ["Facts"],
        "deadlines_heading": ["Commitments"],
        "resolved_heading": ["Resolved"],
    },
}


def stale_heading_candidates(
    value: Any, fallbacks: list[str]
) -> list[str]:
    """The heading names to try for one stale role, in order: the
    configured value (a single name, or a list of names), then any
    preset fallbacks not already listed.  An empty result disables
    that role's checks without a warning."""
    if value is None:
        names: list[str] = []
    elif isinstance(value, (list, tuple)):
        names = [str(entry) for entry in value]
    else:
        names = [str(value)]
    for name in fallbacks:
        if name not in names:
            names.append(name)
    return [name for name in names if name]


def find_section_any(
    sections: list[Section], headings: list[str]
) -> Optional[Section]:
    """The first section matching any of the candidate headings."""
    for heading in headings:
        section = find_section(sections, heading)
        if section is not None:
            return section
    return None


def run_stale(
    text: str, config: dict[str, Any], today: date
) -> tuple[list[StaleCandidate], list[str]]:
    """Return (candidates, warnings).  A configured section that is not
    found produces a warning instead of silently skipping its checks."""
    stale_config = config.get("stale", {})
    preset_name = stale_config.get("preset")
    if preset_name is None:
        preset: dict[str, list[str]] = {}
    elif isinstance(preset_name, str) and preset_name in STALE_PRESETS:
        preset = STALE_PRESETS[preset_name]
    else:
        raise ValueError(
            f"unknown stale preset: {preset_name!r} "
            f"(available presets: {', '.join(sorted(STALE_PRESETS))})"
        )
    current_headings = stale_heading_candidates(
        stale_config.get("current_problems_heading", "現在の問題"),
        preset.get("current_problems_heading", []),
    )
    resolved_headings = stale_heading_candidates(
        stale_config.get("resolved_heading", "解決済み"),
        preset.get("resolved_heading", []),
    )
    deadlines_headings = stale_heading_candidates(
        stale_config.get("deadlines_heading", "期限"),
        preset.get("deadlines_heading", []),
    )
    section_max_age = int(stale_config.get("section_max_age_days", 30))
    item_max_age = int(stale_config.get("item_max_age_days", 30))
    similarity_threshold = float(stale_config.get("similarity_threshold", 0.70))

    sections = parse_sections(text)
    candidates: list[StaleCandidate] = []
    warnings: list[str] = []
    seen: set[tuple[int, str]] = set()

    def add(item_text: str, section: str, line_number: int, reason: str) -> None:
        key = (line_number, reason)
        if key not in seen:
            seen.add(key)
            candidates.append(
                StaleCandidate(section, line_number, item_text, reason)
            )

    current_section = find_section_any(sections, current_headings)
    if current_section is None and current_headings:
        warnings.append(
            "no current-problems section found (looked for: "
            f"{', '.join(current_headings)}); current-problems "
            "checks were skipped"
        )
    elif current_section is not None:
        heading_dates = extract_dates(current_section.raw_title)
        if heading_dates:
            age = (today - max(heading_dates)).days
            if age > section_max_age:
                add(
                    current_section.raw_title,
                    current_section.title,
                    current_section.line_number,
                    (
                        "the current-problems section's reference "
                        f"date is {age} days old, over the configured "
                        f"limit of {section_max_age} days"
                    ),
                )

        for item in parse_items(current_section):
            dates = extract_dates(item.text)
            if dates:
                newest = max(dates)
                age = (today - newest).days
                if age > item_max_age:
                    add(
                        item.text,
                        item.section,
                        item.line_number,
                        (
                            "still listed under current problems, "
                            "but its newest explicit date is "
                            f"{age} days old (limit {item_max_age} days)"
                        ),
                    )

    deadlines_section = find_section_any(sections, deadlines_headings)
    if deadlines_section is None and deadlines_headings:
        warnings.append(
            "no deadlines section found (looked for: "
            f"{', '.join(deadlines_headings)}); deadline checks "
            "were skipped"
        )
    elif deadlines_section is not None:
        for item in parse_items(deadlines_section):
            dates = extract_dates(item.text)
            if dates and max(dates) < today:
                add(
                    item.text,
                    item.section,
                    item.line_number,
                    "the item's last date in the deadlines section, "
                    f"{max(dates).isoformat()}, has passed",
                )

    resolved_section = find_section_any(sections, resolved_headings)
    if resolved_section is None and resolved_headings:
        warnings.append(
            "no resolved section found (looked for: "
            f"{', '.join(resolved_headings)}); duplicate checks "
            "against resolved items were skipped"
        )
    if current_section is not None and resolved_section is not None:
        resolved_items = parse_items(resolved_section)
        resolved_topics = [
            (item, topic_for_similarity(item.text)) for item in resolved_items
        ]
        for item in parse_items(current_section):
            topic = topic_for_similarity(item.text)
            best_item: Optional[Item] = None
            best_score = 0.0
            for resolved_item, resolved_topic in resolved_topics:
                score = bigram_similarity(topic, resolved_topic)
                if score > best_score:
                    best_score = score
                    best_item = resolved_item
            if best_item is not None and best_score >= similarity_threshold:
                add(
                    item.text,
                    item.section,
                    item.line_number,
                    (
                        "a similar item appears in the resolved "
                        f"section (line {best_item.line_number}, "
                        f"subject similarity {best_score:.2f}); it "
                        "may already be resolved"
                    ),
                )

    return sorted(candidates, key=lambda candidate: candidate.line_number), warnings


def replacement_line(
    title: str,
    target_display: str,
    item_id: str,
    raw_hash: str,
    content_hash: str,
) -> str:
    """The fixed form left in the main file after a move: the item's own
    title plus a reference to the detail file, the item ID, and both
    content hashes of the full text (hash version 2: the raw hash of
    the exact text and the normalized hash).  The path is written
    relative to the memory file's own directory (see
    compute_overflow), so the reference resolves from exactly one
    base.  No generated summary text is ever written here."""
    return (
        f"- {title}（詳細: {target_display}#{item_id}）"
        f"<!-- {REF_MARKER} {item_id} hv:2 raw:{raw_hash} "
        f"norm:{content_hash} -->"
    )


def memory_budget(config: dict[str, Any], config_dir: Path) -> int:
    memory_path = resolve_path(config["memory_file"], config_dir)
    for entry in config.get("files", []):
        if resolve_path(entry["path"], config_dir) == memory_path:
            return int(entry["budget_bytes"])
    return 12000


@dataclass
class ProtectionContext:
    protected_sections: set[str]
    keywords: list[str]
    keep_marker: str
    allowlist_mode: bool
    allow_marker: str


def protection_context(config: dict[str, Any]) -> ProtectionContext:
    plan_config = config.get("overflow_plan", {})
    return ProtectionContext(
        protected_sections={
            normalize_section_title(str(section))
            for section in plan_config.get("protected_sections", [])
        },
        keywords=[
            str(keyword)
            for keyword in plan_config.get(
                "exclude_keywords", DEFAULT_EXCLUDE_KEYWORDS
            )
        ],
        keep_marker=str(plan_config.get("keep_marker", DEFAULT_KEEP_MARKER)),
        allowlist_mode=bool(plan_config.get("allowlist_mode", False)),
        allow_marker=str(
            plan_config.get("allow_marker", DEFAULT_ALLOW_MARKER)
        ),
    )


def exclusion_reason(item: Item, ctx: ProtectionContext) -> Optional[str]:
    """Why an item must not be moved, or None when it may be moved.

    Keyword matching is a case-insensitive substring match; it errs on
    the safe side (for example 「少ない」 also matches 「ない」).  Used
    both when a plan is built and when apply re-validates the plan
    against the current settings.
    """
    if any(name in ctx.protected_sections for name in item.section_path):
        return "protected section"
    if item.parse_warning:
        return "unparseable structure (unbalanced code fence)"
    if REF_MARKER in item.text:
        return "already moved (reference to the detail file)"
    if ctx.keep_marker and ctx.keep_marker in item.text:
        return "keep marker"
    lowered = item.text.lower()
    matched = next(
        (kw for kw in ctx.keywords if kw.lower() in lowered), None
    )
    if matched is not None:
        return f"contains excluded keyword: {matched}"
    if ctx.allowlist_mode and (
        not ctx.allow_marker or ctx.allow_marker not in item.text
    ):
        return "not allow-listed (allowlist mode)"
    return None


def protection_settings(
    config: dict[str, Any], config_dir: Path
) -> dict[str, Any]:
    """The protection-relevant part of the configuration, in canonical
    form.  Its hash is stored in every plan; apply refuses to run when
    the current settings hash differently."""
    plan_config = config.get("overflow_plan", {})
    return {
        "protected_sections": sorted(
            normalize_section_title(str(section))
            for section in plan_config.get("protected_sections", [])
        ),
        "exclude_keywords": sorted(
            str(keyword).lower()
            for keyword in plan_config.get(
                "exclude_keywords", DEFAULT_EXCLUDE_KEYWORDS
            )
        ),
        "keep_marker": str(
            plan_config.get("keep_marker", DEFAULT_KEEP_MARKER)
        ),
        "allowlist_mode": bool(plan_config.get("allowlist_mode", False)),
        "allow_marker": str(
            plan_config.get("allow_marker", DEFAULT_ALLOW_MARKER)
        ),
        "overflow_directory": str(
            resolve_path(config["overflow_directory"], config_dir)
        ),
        "target_file_pattern": str(
            plan_config.get("target_file_pattern", "memory_detail_{date}.md")
        ),
    }


def protection_config_hash(config: dict[str, Any], config_dir: Path) -> str:
    """The configuration hash recorded in every plan.  It is the
    hash of the *whole* configuration (the canonical JSON of the
    configuration merged over the built-in defaults, so the same
    effective configuration hashes the same whether or not the
    caller filled in every default), not just of the protection
    settings: any configuration change at all -- including
    ``base_dir`` -- invalidates a plan, so a plan is only ever
    applied under exactly the configuration it was reviewed under.
    (The protection-relevant subset is still stored in the plan
    itself, under "protection", for review.)"""
    effective = deep_merge(DEFAULT_CONFIG, config)
    canonical = json.dumps(effective, ensure_ascii=False, sort_keys=True)
    return sha256_hex(canonical.encode("utf-8"))


def section_titles_present(text: str) -> set[str]:
    """Every heading title an item can belong to: each section's own
    title plus its ancestors.  Section titles are the normalized
    titles (a trailing parenthetical note such as （2026-10-01 時点）
    is removed by parse_sections)."""
    titles: set[str] = set()
    for section in parse_sections(text):
        titles.add(section.title)
        titles.update(section.ancestors)
    return titles


def unmatched_protected_sections(
    text: str, config: dict[str, Any]
) -> list[str]:
    """Configured protected-section names that match no heading in the
    file.  Both sides are compared in normalized form (see
    normalize_section_title): the configured names get the same
    trailing-note removal as the headings.  Matching is exact
    equality against a section title or an ancestor title -- the same
    names protection itself checks item section paths against -- so
    a name listed here would silently protect nothing."""
    plan_config = config.get("overflow_plan", {})
    names = [
        normalize_section_title(str(section))
        for section in plan_config.get("protected_sections", [])
    ]
    present = section_titles_present(text)
    return [name for name in names if name not in present]


def require_protected_sections_present(
    text: str, config: dict[str, Any]
) -> list[str]:
    """Raise ProtectedSectionError when any configured protected
    section matches no heading; otherwise return the (normalized)
    names that did match.  Used by overflow-plan and apply."""
    unmatched = unmatched_protected_sections(text, config)
    if unmatched:
        present = sorted(section_titles_present(text))
        raise ProtectedSectionError(
            "protected_sections contains name(s) that match no heading "
            f"in the memory file: {unmatched}. Protection for those "
            "names would silently not apply, so the operation was "
            "stopped. Fix the names in the configuration (matching is "
            "exact, after the same trailing-parenthetical removal is "
            "applied to both the configuration values and the "
            f"headings) and try again. Headings present in the file: "
            f"{present}"
        )
    plan_config = config.get("overflow_plan", {})
    return sorted(
        {
            normalize_section_title(str(section))
            for section in plan_config.get("protected_sections", [])
        }
    )


def plan_digest_for(plan: dict[str, Any]) -> str:
    """Digest of the whole plan document (its canonical JSON, without
    the digest field itself).  apply recomputes it on load, so any
    hand edit to a plan file -- not just to a single item -- is
    detected."""
    material = {
        key: value for key, value in plan.items() if key != "plan_digest"
    }
    canonical = json.dumps(material, ensure_ascii=False, sort_keys=True)
    return sha256_hex(canonical.encode("utf-8"))


def compute_overflow(
    text: str,
    config: dict[str, Any],
    config_dir: Path,
    today: date,
) -> OverflowComputation:
    """Select the items that a plan would move out, and record why the
    others are excluded."""
    budget = memory_budget(config, config_dir)
    plan_config = config.get("overflow_plan", {})
    minimum_item_bytes = int(plan_config.get("minimum_item_bytes", 400))
    ctx = protection_context(config)
    target_pattern = str(
        plan_config.get("target_file_pattern", "memory_detail_{date}.md")
    )
    target_file = target_pattern.format(date=today.isoformat())
    if Path(target_file).name != target_file or target_file in {"", ".", ".."}:
        raise ValueError(
            "overflow_plan.target_file_pattern must render a plain file "
            f"name, got: {target_file!r}"
        )
    overflow_dir = resolve_path(config["overflow_directory"], config_dir)
    target_path = overflow_dir / target_file
    # The reference written into the memory file names the detail
    # file as a path relative to the memory file's own directory, so
    # check resolves it against exactly one base (the memory file's
    # directory).  An absolute path is used only when no relative
    # path exists (for example across drives).
    memory_file_path = resolve_path(config["memory_file"], config_dir)
    try:
        target_display = os.path.relpath(
            target_path, memory_file_path.parent
        )
    except ValueError:
        target_display = str(target_path)

    current_size = byte_len(text)
    sections = parse_sections(text)
    candidates: list[OverflowCandidate] = []
    excluded: list[ExcludedItem] = []
    warnings: list[str] = []
    warnings.extend(indented_code_warnings(text))
    below_minimum_count = 0
    no_saving_count = 0
    for item in all_items(sections):
        reason = exclusion_reason(item, ctx)
        if reason is not None:
            excluded.append(ExcludedItem(item.section, item.line_number, reason))
            if item.parse_warning:
                warnings.append(
                    f"line {item.line_number} [{item.section}]: excluded "
                    "from the move candidates because the item's code "
                    "fence is unbalanced"
                )
            continue
        if item.byte_length < minimum_item_bytes:
            # Too small to be worth listing as excluded, but counted:
            # a plan that ends up selecting nothing reports how many
            # items were skipped for this reason.
            below_minimum_count += 1
            continue
        replacement = replacement_line(
            item.title,
            target_display,
            item.item_id,
            item.raw_hash,
            item.content_hash,
        )
        replacement_bytes = byte_len(replacement + "\n")
        saving = item.byte_length - replacement_bytes
        if saving > 0:
            candidates.append(
                OverflowCandidate(
                    section=item.section,
                    line_number=item.line_number,
                    item_id=item.item_id,
                    title=item.title,
                    original_bytes=item.byte_length,
                    replacement_bytes=replacement_bytes,
                    estimated_saving_bytes=saving,
                    replacement=replacement,
                    original=item.text,
                    content_hash=item.content_hash,
                    raw_hash=item.raw_hash,
                )
            )
        else:
            # The reference line left behind would not be shorter
            # than the item itself, so moving it saves nothing.
            no_saving_count += 1
    candidates.sort(
        key=lambda candidate: (
            -candidate.estimated_saving_bytes,
            candidate.line_number,
        )
    )

    selected: list[OverflowCandidate] = []
    projected = current_size
    if current_size > budget:
        for candidate in candidates:
            if projected <= budget:
                break
            selected.append(candidate)
            projected -= candidate.estimated_saving_bytes
    for rank, candidate in enumerate(selected, start=1):
        candidate.selection_reason = (
            "selected in largest-saving order "
            f"(rank {rank} of {len(candidates)} movable "
            f"candidate(s)): moving it saves "
            f"{candidate.estimated_saving_bytes} bytes "
            f"({candidate.original_bytes} -> "
            f"{candidate.replacement_bytes} bytes), needed to bring "
            f"the projected size within the {budget}-byte budget"
        )

    return OverflowComputation(
        candidates=candidates,
        selected=selected,
        excluded=excluded,
        warnings=warnings,
        current_size=current_size,
        budget=budget,
        projected_size=projected,
        target_path=target_path,
        target_display=target_display,
        fence_unbalanced=has_unbalanced_fence(text),
        below_minimum_count=below_minimum_count,
        no_saving_count=no_saving_count,
    )


def no_selection_explanation(
    comp: OverflowComputation, minimum_item_bytes: int
) -> str:
    """Why a plan selected nothing although the file is over budget,
    as one warning line.  A bare exit code leaves the user guessing
    which knob to turn; this names the causes with counts, so the
    next step (lower minimum_item_bytes, raise the budget, or relax
    the protection settings) is visible."""
    causes: list[str] = []
    if comp.excluded:
        by_reason: dict[str, int] = {}
        for entry in comp.excluded:
            by_reason[entry.reason] = by_reason.get(entry.reason, 0) + 1
        breakdown = ", ".join(
            f"{reason}: {count}"
            for reason, count in sorted(by_reason.items())
        )
        causes.append(
            f"{len(comp.excluded)} item(s) are excluded by the "
            f"protection settings ({breakdown})"
        )
    if comp.below_minimum_count:
        causes.append(
            f"{comp.below_minimum_count} item(s) are below "
            f"minimum_item_bytes ({minimum_item_bytes} bytes)"
        )
    if comp.no_saving_count:
        causes.append(
            f"{comp.no_saving_count} item(s) would not shrink the "
            "file, because the reference line left behind is not "
            "shorter than the item itself"
        )
    if not causes:
        causes.append("the file contains no movable items")
    return (
        "no items were selected although the memory file is "
        f"{comp.current_size - comp.budget} bytes over its "
        f"{comp.budget}-byte budget: "
        + "; ".join(causes)
        + ". To make items movable, lower minimum_item_bytes, raise "
        "the budget, or relax the protection settings."
    )


def build_overflow_plan(
    text: str,
    config: dict[str, Any],
    config_dir: Path,
    today: date,
) -> tuple[str, dict[str, Any]]:
    """Build the JSON plan document that apply consumes.  Raises
    AbortError when the file has an unclosed code fence: item
    boundaries cannot be trusted in that case."""
    memory_path = resolve_path(config["memory_file"], config_dir)
    comp = compute_overflow(text, config, config_dir, today)
    if comp.fence_unbalanced:
        raise AbortError(
            "the memory file contains an unclosed code fence; item "
            "boundaries cannot be determined safely, so no plan was "
            "created. Fix the fence and try again."
        )
    if comp.current_size > comp.budget and not comp.selected:
        plan_config = config.get("overflow_plan", {})
        comp.warnings.append(
            no_selection_explanation(
                comp,
                int(plan_config.get("minimum_item_bytes", 400)),
            )
        )
    matched_protected = require_protected_sections_present(text, config)
    plan: dict[str, Any] = {
        "tool": "memory-doctor",
        "version": PLAN_VERSION,
        "plan_version": PLAN_VERSION,
        "tool_version": TOOL_VERSION,
        "created_date": today.isoformat(),
        "memory_file": str(memory_path),
        "memory_display": display_path(memory_path),
        "memory_sha256": sha256_hex(text.encode("utf-8")),
        "memory_size_bytes": comp.current_size,
        "budget_bytes": comp.budget,
        "projected_size_bytes": comp.projected_size,
        "detail_file": str(comp.target_path),
        "detail_display": comp.target_display,
        "config_sha256": protection_config_hash(config, config_dir),
        "protection": protection_settings(config, config_dir),
        "protected_sections_matched": matched_protected,
        "no_candidates": bool(
            comp.current_size > comp.budget and not comp.selected
        ),
        "items": [
            {
                "id": candidate.item_id,
                "section": candidate.section,
                "line_number": candidate.line_number,
                "title": candidate.title,
                "item_sha256": candidate.content_hash,
                "item_raw_sha256": candidate.raw_hash,
                "hash_version": 2,
                "original_bytes": candidate.original_bytes,
                "replacement_bytes": candidate.replacement_bytes,
                "estimated_saving_bytes": candidate.estimated_saving_bytes,
                "selection_reason": candidate.selection_reason,
            }
            for candidate in comp.selected
        ],
        "excluded": [asdict(entry) for entry in comp.excluded],
        "warnings": comp.warnings,
    }
    plan["plan_digest"] = plan_digest_for(plan)
    return json.dumps(plan, ensure_ascii=False, indent=2) + "\n", plan


def make_backup(
    memory_path: Path,
    data: bytes,
    config: dict[str, Any],
    config_dir: Path,
    now: datetime,
    suffix: str = "",
) -> Path:
    """Write a timestamped backup and verify it by reading it back.
    Name collisions get a numeric suffix instead of overwriting."""
    configured_dir = backup_directory(config, config_dir)
    backup_dir = configured_dir if configured_dir is not None else memory_path.parent
    if backup_dir.is_symlink():
        raise OSError(
            f"backup directory is a symbolic link; refusing: {backup_dir}"
        )
    backup_dir.mkdir(parents=True, exist_ok=True)
    timestamp = now.strftime("%Y%m%d-%H%M%S")
    stem = f"{memory_path.name}.bak-{timestamp}{suffix}"
    backup_path = backup_dir / stem
    counter = 1
    while backup_path.exists():
        backup_path = backup_dir / f"{stem}-{counter}"
        counter += 1
    atomic_write_private(backup_path, data)
    try:
        # Backups hold the memory's full text: keep them readable
        # only by the owner.
        os.chmod(backup_path, 0o600)
    except OSError:
        pass
    if backup_path.read_bytes() != data:
        raise OSError(f"backup verification failed: {backup_path}")
    return backup_path


def detail_block_chunk(item: Item) -> list[str]:
    """The lines of one moved block in a detail file."""
    return [
        f"### {item.section} — {item.title} "
        f"<!-- {ID_MARKER} {item.item_id} -->",
        "",
        *item.text.split("\n"),
        "",
    ]


def append_to_detail(
    detail_path: Path,
    memory_path: Path,
    targets: list[Item],
    today: date,
    now: datetime,
) -> list[str]:
    """Append the full text of the target items to the detail file.

    Idempotent per item ID, with verification: an ID that is already
    present only counts as moved when the existing block's *raw*
    hash matches the item's raw hash exactly.  A block that matches
    only after normalization (line-ending, Unicode-normalization or
    trailing-whitespace differences) is NOT treated as moved: apply
    stops before touching the memory file and points at
    ``repair --rehash`` or a manual resolution, because treating it
    as moved would re-anchor the reference on bytes that were never
    verified.  A block whose content differs outright is never
    overwritten either -- it may be a human edit rather than an
    interrupted write -- so apply stops and reports it as BROKEN.
    Returns the IDs that were newly appended.  Raises OSError if
    verification fails (the memory file has not been touched at that
    point).
    """
    detail_path.parent.mkdir(parents=True, exist_ok=True)
    existing = (
        read_text_exact(detail_path) if detail_path.is_file() else ""
    )
    blocks = parse_detail_blocks(existing) if existing else {}
    raw_mismatched = [
        item.item_id
        for item in targets
        if item.item_id in blocks
        and raw_hash_for(blocks[item.item_id]) != item.raw_hash
    ]
    normalized_only = [
        item.item_id
        for item in targets
        if item.item_id in raw_mismatched
        and content_hash_for(blocks[item.item_id]) == item.content_hash
    ]
    if normalized_only:
        raise OSError(
            "detail block(s) "
            f"{normalized_only} in {detail_path} already exist and "
            "match the planned item(s) only after normalization "
            "(their exact bytes differ); refusing to treat them as "
            "moved. The memory file was left unchanged. Re-anchor "
            "the reference with `repair --rehash` (which shows the "
            "difference and records the re-anchor), or resolve the "
            "difference by hand and create a new plan."
        )
    mismatched = [
        item_id for item_id in raw_mismatched if item_id not in normalized_only
    ]
    if mismatched:
        raise OSError(
            "BROKEN: detail block(s) "
            f"{mismatched} in {detail_path} already exist with "
            "different content than the planned item(s); refusing to "
            "overwrite them (a human edit and an interrupted write "
            "cannot be told apart). The memory file was left "
            "unchanged. Resolve the difference by hand and create a "
            "new plan."
        )
    new_items = [item for item in targets if item.item_id not in blocks]
    if new_items:
        parts: list[str] = []
        if not existing:
            parts.append("# memory detail — memory-doctor")
            parts.append("")
        parts.append(
            f"## memory-doctor apply — {today.isoformat()} "
            f"{now.strftime('%H:%M:%S')}"
        )
        parts.append("")
        parts.append(f"{display_path(memory_path)} から移出した項目の全文です。")
        parts.append("")
        for item in new_items:
            parts.extend(detail_block_chunk(item))
        chunk = "\n".join(parts).rstrip() + "\n"
        prefix = "\n" if existing else ""
        # Replace privately and atomically: no partially appended blocks.
        atomic_write_private(detail_path, (existing + prefix + chunk).encode("utf-8"))
    detail_blocks = parse_detail_blocks(read_text_exact(detail_path))
    mismatched = [
        item.item_id
        for item in targets
        if item.item_id not in detail_blocks
        or raw_hash_for(detail_blocks[item.item_id]) != item.raw_hash
    ]
    if mismatched:
        raise OSError(
            "detail file verification failed for item(s) "
            f"{mismatched}; memory file left unchanged"
        )
    return [item.item_id for item in new_items]


def _remove_blocks_from_text(
    text: str, item_ids: set[str]
) -> tuple[str, list[str]]:
    """The text with the given moved blocks removed, and the IDs
    that were actually present.  Pure: used both for the rewrite
    itself and for computing a file's planned post-repair hash."""
    spans = detail_block_spans(text)
    targets = [
        (spans[item_id], item_id) for item_id in item_ids if item_id in spans
    ]
    if not targets:
        return text, []
    lines = text.split("\n")
    for (start, end), _item_id in sorted(targets, reverse=True):
        del lines[start:end]
    return "\n".join(lines), sorted(item_id for _span, item_id in targets)


def remove_detail_blocks(detail_path: Path, item_ids: set[str]) -> list[str]:
    """Remove moved blocks (headed by their item ID) from a detail file
    in one atomic rewrite."""
    text = detail_path.read_text(encoding="utf-8")
    new_text, removed = _remove_blocks_from_text(text, item_ids)
    if removed:
        atomic_write_bytes(detail_path, new_text.encode("utf-8"))
    return removed


def write_moves_sidecar(
    backup_path: Path,
    memory_path: Path,
    detail_path: Path,
    items: list[Item],
    now: datetime,
    hash_before: str,
    hash_after: Optional[str],
    status: str,
    planned_hash_after: Optional[str] = None,
) -> Path:
    """Write the moves record next to the backup.  The record's file
    name is the backup's file name plus ".moves.json".

    apply writes this twice.  The first write (status "prepared")
    happens *before* the memory file is replaced and already carries
    the planned post-apply hash: the replacement content is computed
    deterministically before the write, so the expected hash is known
    in advance.  If the process dies between the replacement and the
    second write, check and restore can still tell from the planned
    hash that the apply did finish.  The second write (status
    "applied") records the actual post-apply hash that restore
    verifies against.  Both writes are atomic (temp file, fsync,
    os.replace), as is repair's completion of a prepared record.
    """
    sidecar = {
        "tool": "memory-doctor",
        "version": PLAN_VERSION,
        "hash_version": 2,
        "memory_file": str(memory_path),
        "detail_file": str(detail_path),
        "backup_file": str(backup_path),
        "item_ids": [item.item_id for item in items],
        "items": [
            {
                "id": item.item_id,
                "item_sha256": item.content_hash,
                "item_raw_sha256": item.raw_hash,
                "hash_version": 2,
            }
            for item in items
        ],
        "applied_at": now.isoformat(),
        "memory_sha256_before": hash_before,
        "memory_sha256_after": hash_after,
        "memory_sha256_after_planned": planned_hash_after,
        "status": status,
    }
    sidecar_path = Path(str(backup_path) + ".moves.json")
    atomic_write_private(
        sidecar_path,
        (json.dumps(sidecar, ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        ),
    )
    return sidecar_path


def make_detail_backup(
    detail_path: Path,
    data: bytes,
    config: dict[str, Any],
    config_dir: Path,
    now: datetime,
    kind: str,
) -> Path:
    """Write a snapshot of a detail file before repair or restore
    rewrites it, and verify it by reading it back.  The name is
    fixed by rule: "<detail file name>.<kind>-<timestamp>" (kind is
    "pre-repair", "pre-clean", or "pre-unarchive"), in the backup
    directory (or the memory file's directory when none is
    configured).  Name collisions get a numeric suffix instead of
    overwriting.  Snapshots are written with owner-only
    permissions: they hold memory text."""
    backup_dir = effective_backup_dir(
        config, config_dir, resolve_path(config["memory_file"], config_dir)
    )
    if backup_dir.is_symlink():
        raise OSError(
            f"backup directory is a symbolic link; refusing: {backup_dir}"
        )
    backup_dir.mkdir(parents=True, exist_ok=True)
    timestamp = now.strftime("%Y%m%d-%H%M%S")
    stem = f"{detail_path.name}.{kind}-{timestamp}"
    backup_path = backup_dir / stem
    counter = 1
    while backup_path.exists():
        backup_path = backup_dir / f"{stem}-{counter}"
        counter += 1
    atomic_write_private(backup_path, data)
    try:
        os.chmod(backup_path, 0o600)
    except OSError:
        pass
    if backup_path.read_bytes() != data:
        raise OSError(f"backup verification failed: {backup_path}")
    return backup_path


def run_apply(
    config: dict[str, Any],
    config_dir: Path,
    plan_path: Path,
    yes: bool,
    now: Optional[datetime] = None,
) -> ApplyReport:
    """Perform (or, without --yes, preview) the moves named by a plan.

    Safety order: verify plan version, plan digest and paths -> verify
    the file hash -> re-validate every planned item against the
    *current* protection settings (including the configuration hash
    recorded in the plan, and that every configured protected section
    actually exists) -> compute the replacement content (and with it
    the planned post-apply hash) -> back up -> append full text to the
    detail file (idempotent, verified) -> record the moves sidecar in
    its "prepared" state, carrying the planned post-apply hash ->
    re-verify the file hash -> replace the items via an atomic write
    -> verify by reading back -> record the sidecar in its "applied"
    state with the actual post-apply hash.
    """
    moment = now or datetime.now()
    today = moment.date()
    try:
        plan = json.loads(read_text_exact(plan_path))
    except json.JSONDecodeError as exc:
        raise ValueError(f"plan file is not valid JSON: {plan_path}: {exc}")
    if not isinstance(plan, dict) or plan.get("tool") != "memory-doctor":
        raise ValueError(f"not a memory-doctor plan file: {plan_path}")
    if plan.get("plan_version") != PLAN_VERSION:
        raise AbortError(
            f"plan version {plan.get('plan_version')!r} is not supported "
            f"(this tool uses version {PLAN_VERSION}); create a new plan"
        )
    recorded_digest = plan.get("plan_digest")
    if recorded_digest is None or recorded_digest != plan_digest_for(plan):
        raise AbortError(
            "the plan file's digest does not match its contents; the "
            "plan may have been edited by hand. Create a new plan and "
            "review it again."
        )

    memory_path = Path(str(plan["memory_file"])).expanduser()
    detail_path = Path(str(plan["detail_file"])).expanduser()
    config_memory = resolve_path(config["memory_file"], config_dir)
    if config_memory.resolve() != memory_path.resolve():
        raise AbortError(
            "the plan was made for a different memory file "
            f"({memory_path}) than the current configuration "
            f"({config_memory}); refusing to apply"
        )
    if not memory_path.is_file():
        raise FileNotFoundError(f"memory file not found: {memory_path}")
    if memory_path.is_symlink():
        raise AbortError(
            "the memory file is a symbolic link; apply refuses to write "
            "through a symlink (os.replace would replace the link itself)"
        )
    if detail_path.resolve() == memory_path.resolve():
        raise AbortError(
            "the detail file resolves to the memory file itself; "
            "refusing to apply"
        )
    if detail_path.is_symlink():
        raise AbortError(
            "the detail file is a symbolic link; apply refuses to write "
            f"through a symlink: {detail_path}"
        )
    overflow_dir = resolve_path(config["overflow_directory"], config_dir)
    try:
        detail_path.resolve().relative_to(overflow_dir.resolve())
    except ValueError:
        raise AbortError(
            "the detail file in the plan is outside the configured "
            f"overflow directory ({overflow_dir}); refusing to apply"
        )
    validate_directory_layout(config, config_dir, memory_path)

    budget = int(plan.get("budget_bytes", memory_budget(config, config_dir)))
    report = ApplyReport(
        memory_path=str(memory_path),
        detail_path=str(detail_path),
        backup_path=None,
        status="dry-run",
        planned=[],
        applied=[],
        skipped=[],
        size_before=0,
        size_after=None,
        budget=budget,
        check_results=[],
    )

    lock: Optional[FileLock] = None
    if yes:
        lock = FileLock(memory_path.parent / ".memory-doctor.lock")
        lock.acquire()
    try:
        current_bytes = memory_path.read_bytes()
        report.size_before = len(current_bytes)
        current_hash = sha256_hex(current_bytes)
        if current_hash != plan.get("memory_sha256"):
            raise AbortError(
                "the memory file changed after this plan was created "
                "(hash mismatch); create a new plan and review it again"
            )
        text = current_bytes.decode("utf-8")
        if has_unbalanced_fence(text):
            raise AbortError(
                "the memory file contains an unclosed code fence; item "
                "boundaries cannot be determined safely. Fix the fence "
                "and create a new plan."
            )

        ctx = protection_context(config)
        if not ctx.protected_sections:
            raise AbortError(
                "overflow_plan.protected_sections is empty; refusing to "
                "apply. Configure at least one protected section so the "
                "sections that must never be moved are explicit."
            )
        plan_config_hash = plan.get("config_sha256")
        if plan_config_hash is not None and (
            plan_config_hash != protection_config_hash(config, config_dir)
        ):
            raise AbortError(
                "the protection-relevant configuration changed after "
                "this plan was created; create a new plan and review "
                "it again"
            )
        require_protected_sections_present(text, config)

        items_by_id = {
            item.item_id: item for item in all_items(parse_sections(text))
        }
        targets: list[Item] = []
        for entry in plan.get("items", []):
            item = items_by_id.get(str(entry.get("id")))
            if item is None:
                raise AbortError(
                    f"planned item {entry.get('id')} was not found in the "
                    "memory file; refusing to apply"
                )
            if item.content_hash != entry.get("item_sha256"):
                raise AbortError(
                    f"planned item {entry.get('id')} no longer matches the "
                    "plan; refusing to apply"
                )
            recorded_raw = entry.get("item_raw_sha256")
            if recorded_raw is not None and item.raw_hash != recorded_raw:
                raise AbortError(
                    f"planned item {entry.get('id')} no longer matches "
                    "the plan (raw hash differs); refusing to apply"
                )
            reason = exclusion_reason(item, ctx)
            if reason is not None:
                raise AbortError(
                    f"planned item {entry.get('id')} is protected under "
                    f"the current settings ({reason}); refusing to apply"
                )
            targets.append(item)
        target_display = str(
            plan.get("detail_display", display_path(detail_path))
        )
        report.planned = [
            AppliedMove(
                section=item.section,
                line_number=item.line_number,
                item_id=item.item_id,
                original_bytes=item.byte_length,
                replacement_bytes=byte_len(
                    replacement_line(
                        item.title,
                        target_display,
                        item.item_id,
                        item.raw_hash,
                        item.content_hash,
                    )
                    + "\n"
                ),
            )
            for item in targets
        ]
        if not targets:
            report.status = (
                "no_candidates"
                if report.size_before > budget
                else "nothing_to_do"
            )
            report.size_after = len(current_bytes)
            report.check_results = run_check(config, config_dir)
            report.check_status = (
                "integrity_failure"
                if any(
                    result.status in INTEGRITY_STATUSES
                    for result in report.check_results
                )
                else "ok"
            )
            return report
        if not yes:
            savings = sum(
                move.original_bytes - move.replacement_bytes
                for move in report.planned
            )
            report.size_after = len(current_bytes) - savings
            return report

        # 0. Compute the replacement content first, in memory only.
        #    The new content -- and therefore the planned post-apply
        #    hash -- is fully determined before anything is written,
        #    which is what lets the prepared moves record carry the
        #    expected hash.  A block that does not match its parsed
        #    original aborts here, before any file changes.
        lines = text.split("\n")
        applied: list[AppliedMove] = []
        skipped: list[SkippedMove] = []
        for item in sorted(targets, key=lambda it: -it.line_number):
            replacement = replacement_line(
                item.title,
                target_display,
                item.item_id,
                item.raw_hash,
                item.content_hash,
            )
            line_count = item.text.count("\n") + 1
            start = item.line_number - 1
            segment = "\n".join(lines[start : start + line_count])
            if segment.replace("\r\n", "\n").replace("\r", "\n").strip() != item.text:
                skipped.append(
                    SkippedMove(
                        section=item.section,
                        line_number=item.line_number,
                        reason="line content did not match the parsed item; skipped",
                    )
                )
                continue
            lines[start : start + line_count] = [replacement + ("\r" if lines[start].endswith("\r") else "")]
            applied.append(
                AppliedMove(
                    section=item.section,
                    line_number=item.line_number,
                    item_id=item.item_id,
                    original_bytes=item.byte_length,
                    replacement_bytes=byte_len(replacement + "\n"),
                )
            )
        report.applied = applied
        report.skipped = skipped
        if skipped:
            raise AbortError(
                "some planned items did not match the memory file "
                "content; nothing was changed. Create a new plan."
            )
        new_bytes = "\n".join(lines).encode("utf-8")
        planned_hash_after = sha256_hex(new_bytes)

        # 1. Backup first. Any failure aborts before anything changes.
        backup_path = make_backup(memory_path, current_bytes, config, config_dir, moment)
        report.backup_path = str(backup_path)

        # 2. Append the full text to the detail file (idempotent and
        #    verified by content). The memory file is untouched here.
        append_to_detail(detail_path, memory_path, targets, today, moment)
        report.changed = True

        # 3. Record the moves in the "prepared" state, before the
        #    memory file is replaced, including the planned post-apply
        #    hash.  An interrupted apply still leaves a record of what
        #    was appended, and if the interruption happens after the
        #    replacement, check and restore can tell from the planned
        #    hash that the apply did finish.
        try:
            write_moves_sidecar(
                backup_path,
                memory_path,
                detail_path,
                targets,
                moment,
                current_hash,
                None,
                "prepared",
                planned_hash_after=planned_hash_after,
            )
        except OSError as exc:
            report.status = "partial_failure"
            raise PartialApplyError(
                report,
                f"failed to record the prepared moves ({exc}); the "
                "detail file holds the moved text but the memory file "
                "was not replaced, so re-running apply with the same "
                "plan is safe.",
                phase="pre_replace",
            )

        # 4. Re-verify the memory file right before replacing it. If it
        #    changed, the detail file has the text but the main file was
        #    not replaced: a partial failure the caller must look at.
        if sha256_hex(memory_path.read_bytes()) != current_hash:
            report.status = "partial_failure"
            raise PartialApplyError(
                report,
                "the memory file changed during apply; the detail file "
                "holds the moved text but the memory file was not "
                "replaced. Create a new plan and re-run.",
                phase="pre_replace",
            )

        # 5. Replace the memory file atomically, then verify by
        #    reading it back.
        try:
            atomic_write_bytes(memory_path, new_bytes)
        except OSError as exc:
            report.status = "partial_failure"
            raise PartialApplyError(
                report,
                f"failed to replace the memory file ({exc}); the detail "
                "file holds the moved text and the memory file was not "
                "changed, so re-running apply with the same plan is safe.",
                phase="pre_replace",
            )
        if sha256_hex(memory_path.read_bytes()) != planned_hash_after:
            report.status = "partial_failure"
            report.committed = True
            raise PartialApplyError(
                report,
                "the memory file was replaced but does not read back "
                "with the planned hash; review the file before doing "
                "anything else.",
                phase="verification",
            )
        report.committed = True
        report.size_after = len(new_bytes)
        report.status = (
            "success" if report.size_after <= budget else "partial"
        )

        # 6. Close the moves record with the actual post-apply hash.
        try:
            write_moves_sidecar(
                backup_path,
                memory_path,
                detail_path,
                targets,
                moment,
                current_hash,
                planned_hash_after,
                "applied",
                planned_hash_after=planned_hash_after,
            )
        except OSError as exc:
            report.status = "partial_failure"
            raise PartialApplyError(
                report,
                f"the memory file was replaced, but recording the "
                f"completed moves failed ({exc}); the prepared record "
                "with the planned hash remains, so check and restore "
                "can still verify the state, and repair can complete "
                "the record.",
                phase="post_replace",
            )
        report.check_results = run_check(config, config_dir)
        report.check_status = (
            "integrity_failure"
            if any(
                result.status in INTEGRITY_STATUSES
                for result in report.check_results
            )
            else "ok"
        )
        return report
    finally:
        if lock is not None:
            lock.release()


def referenced_item_ids(
    config: dict[str, Any], config_dir: Path, extra_texts: Iterable[str] = ()
) -> set[str]:
    """Item IDs referenced (memory-doctor-ref markers) from the memory
    file and every other configured check target, plus any extra texts
    given.  This scan of the actual files is the primary source for
    "something still points at this block"; moves records are only an
    auxiliary signal."""
    texts: list[str] = list(extra_texts)
    paths: list[Path] = []
    memory_value = config.get("memory_file")
    if memory_value:
        paths.append(resolve_path(memory_value, config_dir))
    for entry in config.get("files", []):
        paths.append(resolve_path(entry["path"], config_dir))
    seen: set[Path] = set()
    for path in paths:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        try:
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    referenced: set[str] = set()
    for text in texts:
        referenced.update(match.group(1) for match in REF_RE.finditer(text))
    return referenced


def clean_detail_blocks(
    detail_path: Path,
    item_ids: set[str],
    referenced_ids: set[str],
    sidecar_path: Path,
    config: dict[str, Any],
    config_dir: Path,
    now: datetime,
    warnings: list[str],
) -> list[str]:
    """Remove moved blocks from the detail file (restore --clean-details).

    An ID is only removed when nothing else points at it: the primary
    check is the reference scan of the memory file and all configured
    files (``referenced_ids``); other moves sidecars are consulted as
    an auxiliary check.  The detail file is backed up first and
    rewritten atomically.
    """
    referenced = set(referenced_ids)
    other_recorded, _pending = collect_sidecar_info(
        [sidecar_path.parent], exclude=sidecar_path
    )
    removable: list[str] = []
    for item_id in sorted(item_ids):
        if item_id in referenced:
            warnings.append(
                f"detail block {item_id} is still referenced from the "
                "memory file; left in place"
            )
            continue
        if item_id in other_recorded:
            warnings.append(
                f"detail block {item_id} is recorded by another moves "
                "record; left in place"
            )
            continue
        removable.append(item_id)
    if not removable:
        return []
    data = detail_path.read_bytes()
    make_detail_backup(detail_path, data, config, config_dir, now, "pre-clean")
    removed = remove_detail_blocks(detail_path, set(removable))
    remaining = set(ID_RE.findall(detail_path.read_text(encoding="utf-8")))
    leftover = [item_id for item_id in removed if item_id in remaining]
    if leftover:
        raise OSError(f"detail cleanup verification failed for {leftover}")
    return removed


def diff_summary(current: bytes, restored: bytes) -> dict[str, Any]:
    """A compact summary of what restoring ``restored`` over
    ``current`` would overwrite: line counts, how many lines exist on
    only one side, which sections exist on only one side, and how
    many top-level items exist on only one side (an edit that added
    or removed whole items shows up here even when it touched no
    section heading).  Shown before a forced restore proceeds."""
    try:
        current_text = current.decode("utf-8")
        restored_text = restored.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "lines_current": None,
            "lines_restored": None,
            "lines_only_in_current": None,
            "lines_only_in_restored": None,
            "sections_only_in_current": [],
            "sections_only_in_restored": [],
            "items_only_in_current": None,
            "items_only_in_restored": None,
        }
    current_lines = current_text.split("\n")
    restored_lines = restored_text.split("\n")
    restored_set = set(restored_lines)
    current_set = set(current_lines)
    current_sections = {
        section.title for section in parse_sections(current_text)
    }
    restored_sections = {
        section.title for section in parse_sections(restored_text)
    }
    current_items = Counter(
        item.text for item in all_items(parse_sections(current_text))
    )
    restored_items = Counter(
        item.text for item in all_items(parse_sections(restored_text))
    )
    return {
        "lines_current": len(current_lines),
        "lines_restored": len(restored_lines),
        "lines_only_in_current": sum(
            1 for line in current_lines if line not in restored_set
        ),
        "lines_only_in_restored": sum(
            1 for line in restored_lines if line not in current_set
        ),
        "sections_only_in_current": sorted(current_sections - restored_sections),
        "sections_only_in_restored": sorted(restored_sections - current_sections),
        "items_only_in_current": sum((current_items - restored_items).values()),
        "items_only_in_restored": sum((restored_items - current_items).values()),
    }


def unified_diff_text(current: bytes, restored: bytes) -> Optional[str]:
    """The full unified diff between the current memory file and the
    backup a restore would put back (current -> backup), or None
    when either side is not valid UTF-8."""
    try:
        current_text = current.decode("utf-8")
        restored_text = restored.decode("utf-8")
    except UnicodeDecodeError:
        return None
    diff = difflib.unified_diff(
        current_text.split("\n"),
        restored_text.split("\n"),
        fromfile="current memory file",
        tofile="backup (restored content)",
        lineterm="",
    )
    return "\n".join(diff)


def diff_digest_for(current: bytes, restored: bytes) -> str:
    """The digest identifying one exact restore diff: the SHA-256
    of the unified diff text, or -- when either side is not valid
    UTF-8 and no diff text exists -- of the canonical JSON of the
    diff summary.  ``restore --force --yes`` requires this digest
    via --confirm-diff, binding the execution to the exact change
    a dry run (or --show-diff) displayed."""
    text = unified_diff_text(current, restored)
    if text is not None:
        return sha256_hex(text.encode("utf-8"))
    summary = diff_summary(current, restored)
    return sha256_hex(
        json.dumps(summary, ensure_ascii=False, sort_keys=True).encode(
            "utf-8"
        )
    )


def run_restore(
    config: dict[str, Any],
    config_dir: Path,
    backup_path: Path,
    now: Optional[datetime] = None,
    force: bool = False,
    clean_details: bool = False,
    yes: bool = False,
    show_diff: bool = False,
    confirm_diff: Optional[str] = None,
) -> RestoreReport:
    """Restore the memory file from an apply backup.

    Procedure (also documented in the README):
      1. read the moves sidecar next to the backup, if any
      2. refuse when the memory file (or the detail file, when
         --clean-details is given) is a symbolic link
      3. verify the current memory file against the hashes the apply
         recorded: the post-apply hash, or -- when the closing record
         is missing -- the planned post-apply hash (a match means the
         apply did finish) or the pre-apply hash (a match means the
         replacement never took effect).  When the current state
         cannot be verified against any recorded hash -- including a
         backup with no moves record at all -- restore stops with
         RestoreConflictError (exit code 5); --force is the explicit
         rescue path and first produces a diff summary of what will
         be overwritten.  This verification runs the same way in a
         dry run: an unverifiable state is refused, never previewed
         as restorable without --force.
      4. without --yes, stop here: the report (status "dry-run")
         carries the verification result, the diff summary and the
         diff digest, and nothing is written.  --force has no
         effect without --yes.  A forced restore with --yes runs
         only when --confirm-diff names the exact digest the dry
         run displayed; a missing or different digest stops it
         with RestoreConflictError, so what executes is always the
         diff that was reviewed.
      5. take the lock, back up the current memory file
         (-pre-restore), replace it atomically, and verify by
         reading back
      6. only with clean_details=True: remove the moved blocks from
         the detail file (see clean_detail_blocks); failures here
         raise PartialRestoreError because the memory file is
         already back
      7. re-run the integrity check and attach the results; when
         leftovers (duplicates, orphans, interrupted records) remain,
         the warnings point at the repair command
    By default the detail file is left exactly as it is.
    """
    moment = now or datetime.now()
    if not backup_path.is_file():
        raise FileNotFoundError(f"backup file not found: {backup_path}")
    sidecar_path = Path(str(backup_path) + ".moves.json")
    sidecar: Optional[dict[str, Any]] = None
    if sidecar_path.is_file():
        sidecar = json.loads(read_text_exact(sidecar_path))

    warnings: list[str] = []
    if sidecar is not None:
        memory_path = Path(str(sidecar["memory_file"])).expanduser()
        detail_value = sidecar.get("detail_file")
        detail_path = Path(str(detail_value)).expanduser() if detail_value else None
        item_ids = {str(value) for value in sidecar.get("item_ids", [])}
    else:
        memory_path = resolve_path(config["memory_file"], config_dir)
        detail_path = None
        item_ids = set()
    if memory_path.is_symlink():
        raise AbortError(
            "the memory file is a symbolic link; restore refuses to "
            "write through a symlink"
        )
    if clean_details and detail_path is not None and detail_path.is_symlink():
        raise AbortError(
            "the detail file is a symbolic link; restore refuses to "
            f"clean through a symlink: {detail_path}"
        )

    backup_bytes = backup_path.read_bytes()
    report = RestoreReport(
        memory_path=str(memory_path),
        restored_from=str(backup_path),
        pre_restore_backup_path=None,
        detail_path=str(detail_path) if detail_path else None,
        removed_item_ids=[],
        warnings=warnings,
        status="restored",
        forced=force,
        clean_details=clean_details,
    )
    if yes:
        validate_directory_layout(config, config_dir, memory_path)
    lock = FileLock(memory_path.parent / ".memory-doctor.lock")
    # The lock is only taken when something will actually be
    # written; a dry run reads the current state without it.
    with lock if yes else contextlib.nullcontext():
        current = memory_path.read_bytes() if memory_path.is_file() else None
        current_hash = sha256_hex(current) if current is not None else None
        if current is not None and current != backup_bytes:
            report.diff_digest = diff_digest_for(current, backup_bytes)
        hash_after = sidecar.get("memory_sha256_after") if sidecar else None
        hash_planned = (
            sidecar.get("memory_sha256_after_planned") if sidecar else None
        )
        hash_before = sidecar.get("memory_sha256_before") if sidecar else None
        recorded_states = {
            value for value in (hash_after, hash_planned, hash_before) if value
        }
        verified = (
            sidecar is not None
            and current_hash is not None
            and current_hash in recorded_states
        )
        if verified and not hash_after and current_hash == hash_planned:
            warnings.append(
                "the moves record has no post-apply hash, but the "
                "planned post-apply hash recorded before the "
                "replacement matches the current memory file, so the "
                "apply is treated as completed and verified"
            )
        elif verified and hash_after and current_hash == hash_before:
            warnings.append(
                "the current memory file matches the pre-apply hash: "
                "the apply's replacement does not appear to have taken "
                "effect, so restoring changes nothing in content"
            )
        if not verified:
            if sidecar is None:
                reason = (
                    "there is no moves record (.moves.json) next to "
                    "this backup, so the current memory file cannot be "
                    "verified against the state the backup belongs to"
                )
            elif current is None:
                reason = "the memory file does not exist"
            else:
                reason = (
                    "the memory file was edited after the apply that "
                    "created this backup (its hash matches none of the "
                    "recorded states); restoring would silently undo "
                    "those edits"
                )
            if not force:
                raise RestoreConflictError(
                    f"restore refused: {reason}. Review the changes "
                    "first, or re-run restore with --force to restore "
                    "anyway (--force is the explicit rescue path and "
                    "shows a summary of what will be overwritten)."
                )
            warnings.append(
                f"restored without verification because --force was "
                f"given ({reason})"
            )
            if current is not None and current != backup_bytes:
                report.diff_summary = diff_summary(current, backup_bytes)
        if (
            show_diff
            and current is not None
            and current != backup_bytes
            and report.diff_text is None
        ):
            report.diff_text = unified_diff_text(current, backup_bytes)
        if not yes:
            # Dry run: the verification above ran in full (including
            # the conflict refusal), but nothing is written.  --force
            # alone does not change that.
            report.status = "dry-run"
            if force:
                warnings.append(
                    "--force was given without --yes, so this is a "
                    "dry run only: --force takes effect only together "
                    "with --yes"
                )
                if not verified and report.diff_digest:
                    warnings.append(
                        "to execute this forced restore, re-run "
                        "with --force --yes --confirm-diff "
                        f"{report.diff_digest}"
                    )
            if (
                current is not None
                and current != backup_bytes
                and report.diff_summary is None
            ):
                report.diff_summary = diff_summary(current, backup_bytes)
            warnings.append(
                "dry run: nothing was written. Re-run restore with "
                "--yes to actually restore."
            )
            report.check_results = run_check(config, config_dir)
            return report
        if not verified and force:
            # A forced restore executes only the exact diff that
            # was reviewed in a dry run: the operator must name its
            # digest.  (When the current file already equals the
            # backup there is no diff, the digest is None, and no
            # confirmation is needed.)
            if confirm_diff != report.diff_digest:
                raise RestoreConflictError(
                    "restore refused: --force --yes requires "
                    "--confirm-diff naming the digest of the exact "
                    "diff to execute. Run restore --force (dry run) "
                    "or restore --show-diff first, review the diff, "
                    "then re-run with --confirm-diff "
                    f"{report.diff_digest}. Nothing was changed."
                )
        if current is not None:
            pre_backup = make_backup(
                memory_path, current, config, config_dir, moment,
                suffix="-pre-restore",
            )
            report.pre_restore_backup_path = str(pre_backup)
        atomic_write_bytes(memory_path, backup_bytes)
        if memory_path.read_bytes() != backup_bytes:
            raise PartialRestoreError(
                report,
                "restore verification failed: memory file differs from "
                "the backup",
            )
        if clean_details and detail_path is not None and detail_path.is_file() and item_ids:
            try:
                referenced = referenced_item_ids(
                    config,
                    config_dir,
                    extra_texts=[backup_bytes.decode("utf-8")],
                )
                report.removed_item_ids = clean_detail_blocks(
                    detail_path,
                    item_ids,
                    referenced,
                    sidecar_path,
                    config,
                    config_dir,
                    moment,
                    warnings,
                )
            except OSError as exc:
                raise PartialRestoreError(
                    report,
                    f"the memory file was restored, but cleaning the "
                    f"detail file failed: {exc}",
                )
    report.check_results = run_check(config, config_dir)
    leftover = sorted(
        {
            result.status
            for result in report.check_results
            if result.status in INTEGRITY_STATUSES
        }
    )
    if leftover:
        warnings.append(
            "integrity leftovers remain after the restore ("
            + ", ".join(leftover)
            + "); the moved blocks are still in the detail file. Run "
            "`repair` (dry-run first, then `repair --yes`) to clean "
            "them up."
        )
    return report


@dataclass
class RepairReport:
    status: str  # dry-run, repaired, nothing_to_do, partial_failure
    resolved_unapplied: list[str]
    orphans: list[str]
    purged_orphans: list[str]
    kept_orphans: list[str]
    removed_duplicates: list[str]
    unresolved: list[str]
    processed: list[str]
    pending: list[str]
    detail_backups: list[str]
    sidecars_updated: list[str]
    check_results: list[CheckResult]
    archived_orphans: list[str] = field(default_factory=list)
    removed_unapplied: list[str] = field(default_factory=list)
    archived_file: Optional[str] = None
    journal_processed: list[str] = field(default_factory=list)
    journal_pending: list[str] = field(default_factory=list)
    journal_unknown: list[str] = field(default_factory=list)
    journal_path: Optional[str] = None
    plan_path: Optional[str] = None
    memory_backup_path: Optional[str] = None
    rehashed: list[str] = field(default_factory=list)
    rehash_unresolved: list[str] = field(default_factory=list)
    # References that are BROKEN and were left alone because
    # --accept-edits was not given (or were refused even with it);
    # rehash_diffs carries the pre-rehash diff for each BROKEN
    # reference that was re-anchored with --accept-edits.
    rehash_needs_accept: list[str] = field(default_factory=list)
    rehash_refused: list[str] = field(default_factory=list)
    rehash_diffs: dict[str, str] = field(default_factory=dict)
    # BROKEN references re-anchored with --accept-edits --force
    # although the original full text no longer exists anywhere:
    # the current text was taken as truth without anything to
    # compare it against (also recorded in the rehash history).
    rehash_unverifiable: list[str] = field(default_factory=list)
    # Where rehash history entries for references that no moves
    # record covers were appended (see rehash_history_path).
    rehash_history_path: Optional[str] = None
    # --close-journal outcome and the per-file summary lines shown
    # before a journal is closed by hand.
    journal_closed: bool = False
    journal_close_details: list[str] = field(default_factory=list)
    # Where the CLOSED_UNRESOLVED audit entry was appended.
    journal_audit_path: Optional[str] = None
    # --unarchive outcome.
    unarchived: list[str] = field(default_factory=list)


def _configured_source_texts(
    config: dict[str, Any], config_dir: Path
) -> list[str]:
    """Normalized texts of the memory file and every other
    configured check target, deduplicated by resolved path.  Used to
    decide whether a detail block's full text also survives outside
    the detail files."""
    paths: list[Path] = []
    memory_value = config.get("memory_file")
    if memory_value:
        paths.append(resolve_path(memory_value, config_dir))
    for entry in config.get("files", []):
        paths.append(resolve_path(entry["path"], config_dir))
    texts: list[str] = []
    seen: set[Path] = set()
    for path in paths:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        try:
            texts.append(
                normalize_text(
                    path.read_text(encoding="utf-8", errors="replace")
                )
            )
        except OSError:
            continue
    return texts


def _configured_source_raw_texts(
    config: dict[str, Any], config_dir: Path
) -> list[str]:
    """Raw (unnormalized) texts of the memory file and every other
    configured check target, deduplicated by resolved path.  Used
    for the orphan purge's spare-copy decision, which requires an
    exact (raw) copy -- a copy that matches only after
    normalization does not count."""
    paths: list[Path] = []
    memory_value = config.get("memory_file")
    if memory_value:
        paths.append(resolve_path(memory_value, config_dir))
    for entry in config.get("files", []):
        paths.append(resolve_path(entry["path"], config_dir))
    texts: list[str] = []
    seen: set[Path] = set()
    for path in paths:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        try:
            texts.append(read_text_exact(path))
        except OSError:
            continue
    return texts


def build_repair_plan_document(
    memory_path: Path,
    memory_hash: str,
    actions: dict[Path, list[dict[str, Any]]],
    sidecar_actions: list[dict[str, Any]],
    file_texts: dict[Path, str],
    moment: datetime,
    sidecar_hashes: Optional[dict[Path, str]] = None,
    mode: str = "repair",
) -> dict[str, Any]:
    """The repair plan document: the target files' current hashes,
    the blocks to process (with their raw hashes), the record
    completions, the current hash of *every* file the decision was
    based on (the memory file itself and every moves record, not
    just the ones being updated), and a digest of the whole
    document.  ``repair --yes --plan`` re-verifies every one of
    these before changing anything, so what was reviewed in the
    dry run is exactly what gets executed."""
    files: list[dict[str, Any]] = []
    for path in sorted(actions):
        text = file_texts[path]
        new_text, _removed = _remove_blocks_from_text(
            text, {action["id"] for action in actions[path]}
        )
        files.append(
            {
                "path": str(path),
                "sha256_before": sha256_hex(text.encode("utf-8")),
                "sha256_after_planned": sha256_hex(
                    new_text.encode("utf-8")
                ),
                "actions": [
                    {
                        "kind": action["kind"],
                        "id": action["id"],
                        "raw_sha256": action["raw_sha256"],
                    }
                    for action in actions[path]
                ],
            }
        )
    document: dict[str, Any] = {
        "tool": "memory-doctor",
        "kind": "repair-plan",
        "version": PLAN_VERSION,
        "mode": mode,
        "created_at": moment.isoformat(),
        "memory_file": str(memory_path),
        "memory_sha256": memory_hash,
        "files": files,
        "sidecar_actions": [
            {
                "path": str(action["data"]["_path"]),
                "ids": list(action["ids"]),
                "mode": action["mode"],
            }
            for action in sidecar_actions
        ],
        "sidecar_files": [
            {"path": str(path), "sha256": digest}
            for path, digest in sorted((sidecar_hashes or {}).items())
        ],
    }
    document["plan_digest"] = plan_digest_for(document)
    return document


def load_repair_plan(
    plan_path: Path,
    memory_hash: str,
    file_texts: dict[Path, str],
    blocks_by_file: dict[Path, dict[str, str]],
    expected_mode: str = "repair",
) -> tuple[dict[Path, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Load a repair plan and verify it against the current state:
    the plan digest, the memory file's hash, every target file's
    hash, and every target block's raw hash must all still match.
    Any difference aborts (AbortError) before anything changes."""
    try:
        document = json.loads(plan_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise AbortError(f"repair plan is not valid JSON: {plan_path}: {exc}")
    if (
        not isinstance(document, dict)
        or document.get("tool") != "memory-doctor"
        or document.get("kind") != "repair-plan"
    ):
        raise AbortError(f"not a memory-doctor repair plan: {plan_path}")
    if document.get("version") != PLAN_VERSION:
        raise AbortError(
            f"repair plan version {document.get('version')!r} is not "
            f"supported (this tool uses version {PLAN_VERSION}); "
            "create a new repair plan"
        )
    if document.get("plan_digest") != plan_digest_for(document):
        raise AbortError(
            "the repair plan's digest does not match its contents; "
            "the plan may have been edited by hand. Create a new "
            "repair plan and review it again."
        )
    if document.get("mode", "repair") != expected_mode:
        raise AbortError(
            f"repair plan mode {document.get('mode')!r} cannot run in "
            f"{expected_mode!r} mode; nothing was changed"
        )
    if document.get("memory_sha256") != memory_hash:
        raise AbortError(
            "the memory file changed after this repair plan was "
            "created; create a new repair plan and review it again"
        )
    for entry in document.get("sidecar_files", []):
        sidecar_file = Path(str(entry.get("path"))).expanduser()
        if not sidecar_file.is_file() or sha256_hex(
            sidecar_file.read_bytes()
        ) != entry.get("sha256"):
            raise AbortError(
                f"a moves record the repair plan was based on "
                f"changed after the plan was created: {sidecar_file}; "
                "create a new repair plan and review it again"
            )
    actions: dict[Path, list[dict[str, Any]]] = {}
    for entry in document.get("files", []):
        path = Path(str(entry.get("path"))).expanduser()
        if path not in file_texts:
            raise AbortError(
                f"a detail file named by the repair plan no longer "
                f"exists: {path}; create a new repair plan"
            )
        if sha256_hex(file_texts[path].encode("utf-8")) != entry.get(
            "sha256_before"
        ):
            raise AbortError(
                f"detail file {path} changed after this repair plan "
                "was created; create a new repair plan and review "
                "it again"
            )
        blocks = blocks_by_file[path]
        verified: list[dict[str, Any]] = []
        allowed_kinds = (
            {"rehashed", "rehashed_broken"}
            if expected_mode == "rehash" else
            {"purged_orphans", "archived_orphans", "removed_duplicates", "removed_unapplied"}
        )
        for action in entry.get("actions", []):
            if action.get("kind") not in allowed_kinds:
                raise AbortError(
                    f"invalid action {action.get('kind')!r} for "
                    f"repair plan mode {expected_mode!r}"
                )
            block = blocks.get(str(action.get("id")))
            if block is None or raw_hash_for(block) != action.get(
                "raw_sha256"
            ):
                raise AbortError(
                    f"repair target {action.get('id')} in {path} "
                    "changed after this repair plan was created; "
                    "create a new repair plan and review it again"
                )
            verified.append(
                {
                    "kind": str(action["kind"]),
                    "id": str(action["id"]),
                    "raw_sha256": str(action["raw_sha256"]),
                }
            )
        actions[path] = verified
    sidecar_actions: list[dict[str, Any]] = []
    for entry in document.get("sidecar_actions", []):
        sidecar_path = Path(str(entry.get("path"))).expanduser()
        try:
            data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AbortError(
                f"cannot read the moves record named by the repair "
                f"plan ({sidecar_path}): {exc}"
            )
        if not isinstance(data, dict):
            raise AbortError(
                f"the moves record named by the repair plan is not "
                f"an object: {sidecar_path}"
            )
        data["_path"] = sidecar_path
        if entry.get("mode") == "complete" and data.get(
            "memory_sha256_after_planned"
        ) != memory_hash:
            raise AbortError(
                "a moves record named by the repair plan no longer "
                "matches the memory file's state; create a new "
                "repair plan"
            )
        if expected_mode != "repair" or entry.get("mode") not in ("complete", "resolve"):
            raise AbortError("invalid moves-record operation in the repair plan")
        sidecar_actions.append(
            {
                "data": data,
                "ids": [str(value) for value in entry.get("ids", [])],
                "mode": str(entry.get("mode")),
            }
        )
    return actions, sidecar_actions


def _revalidate_purge_actions(
    config: dict[str, Any],
    config_dir: Path,
    actions: dict[Path, list[dict[str, Any]]],
    detail_files: list[Path],
    report: "RepairReport",
) -> list[str]:
    """Re-verify the purge decision against the state right
    before execution, narrowing ``actions`` in place if the world
    changed since the decision was made.

    The purge rule (keep one candidate of a raw-hash group whose
    exact text has no copy outside the candidate set) is first
    applied when the plan is made, from the scan taken at that
    moment.  The plan then pins the target files, the memory file
    and the moves records -- but the outside copies may live in a
    detail file that is not itself a target, and such a file is
    not pinned: if its copy of a group's text disappeared after
    the plan was made, executing the plan as-is would delete the
    text's last copy.  So the counting is repeated here on a fresh
    scan of every detail file plus the configured source files,
    with exactly the planning rule; a group that no longer has an
    outside copy keeps its last candidate (in (item ID, path)
    order), whose purge action is removed.  The kept IDs are
    merged into the report's ``kept_orphans`` and returned.  The
    purge can only ever narrow here, never widen: a group that
    gained an outside copy since planning is left as planned.
    """
    purge_actions = [
        (path, action)
        for path, action_list in actions.items()
        for action in action_list
        if action["kind"] == "purged_orphans"
    ]
    if not purge_actions:
        return []
    candidate_counts: Counter[str] = Counter(
        action["raw_sha256"] for _path, action in purge_actions
    )
    block_raw_counts: Counter[str] = Counter()
    representative_text: dict[str, str] = {}
    for detail_file in detail_files:
        try:
            text = read_text_exact(detail_file)
        except OSError:
            # An unreadable file's copies cannot be counted; the
            # group rule below then keeps a candidate, which is
            # the safe direction.
            continue
        for block_text in parse_detail_blocks(text).values():
            key = raw_hash_for(block_text)
            block_raw_counts[key] += 1
            representative_text.setdefault(key, block_text)
    raw_sources = _configured_source_raw_texts(config, config_dir)
    groups: dict[str, list[tuple[Path, dict[str, Any]]]] = {}
    for path, action in purge_actions:
        groups.setdefault(action["raw_sha256"], []).append((path, action))
    kept: list[str] = []
    for raw, members in groups.items():
        text = representative_text.get(raw, "")
        outside = block_raw_counts[raw] - candidate_counts[raw]
        outside += sum(
            1 for source in raw_sources if text and text in source
        )
        if outside > 0:
            continue
        ordered = sorted(
            members, key=lambda member: (member[1]["id"], str(member[0]))
        )
        keep_path, keep_action = ordered[-1]
        actions[keep_path] = [
            action
            for action in actions[keep_path]
            if action is not keep_action
        ]
        if not actions[keep_path]:
            del actions[keep_path]
        kept.append(keep_action["id"])
    if kept:
        report.kept_orphans = sorted(
            set(report.kept_orphans) | set(kept)
        )
    return kept


def run_repair(
    config: dict[str, Any],
    config_dir: Path,
    yes: bool,
    now: Optional[datetime] = None,
    purge_orphans: bool = False,
    archive_orphans: bool = False,
    plan_path: Optional[Path] = None,
    output_path: Optional[Path] = None,
) -> RepairReport:
    """Clean up the integrity leftovers that check reports.

    Targets:
      * UNAPPLIED records that can be resolved from the record
        itself: a moves record with no post-apply hash whose planned
        post-apply hash matches the current memory file is completed
        (the post-apply hash is filled in from the planned one, with
        an atomic rewrite of the record).
      * UNAPPLIED blocks whose full text is still in the memory
        file (the apply never replaced it): the detail-side append
        is a duplicate, so it is removed like a duplicate and the
        record is closed as resolved -- provided every item in the
        record is accounted for.
      * DUPLICATE detail blocks: blocks whose full text is back in
        the memory file and that nothing references.  The detail-side
        copy is removed (the text survives in the memory file).
      * ORPHAN detail blocks: blocks no reference and no moves record
        accounts for.  These are *kept* and only reported by
        default: an orphan may be the only surviving copy of its
        text.  Physical deletion happens only with
        ``purge_orphans``, and the decision is made on the state
        after the whole planned deletion: candidates are grouped
        by raw hash, and a group whose exact (raw-hash) text has
        no copy outside the candidate set keeps one candidate, so
        the last exact copy of a text is never deleted.
        ``archive_orphans`` instead moves orphans into the archive
        directory (see archive_directory) and removes them from the
        detail files; archiving is a hold, not a resolution -- the
        blocks are indexed and can be brought back with
        ``repair --unarchive``.
    Records that cannot be resolved are reported as unresolved and
    left alone.

    Operations that remove blocks from detail files (duplicate and
    unapplied-duplicate removal, orphan purge, orphan archive)
    require a plan when writing: with --yes but no ``plan_path``
    they raise PlanRequiredError (exit code 2) before anything
    changes.  Completing interrupted records on its own does not
    remove blocks and may still run without a plan.

    With ``output_path`` (dry run), a repair plan is written: the
    target files' hashes and the target blocks' raw hashes are
    pinned in it, together with the hashes of the memory file and
    of every moves record the decision was based on.  With
    ``plan_path`` (requires --yes), the plan is loaded and
    re-verified before anything changes; any difference aborts
    with exit code 3.

    Before the first change, a --yes run writes an operation
    journal (see repair_journal_path) recording every target file's
    before/after-planned hashes; each finished file is marked in
    the journal, and the journal is marked completed at the end.
    An unfinished journal left by an earlier run is reconciled at
    the start of the next run: files matching their planned
    after-hash count as processed, files matching their before-hash
    as pending, and a file matching neither stops a --yes run
    (reported as unknown) until a human reconciles it.

    Execution order with --yes: reconcile journal -> take the lock
    -> refuse a symlinked memory file (a symlinked detail file's
    blocks are reported as unresolved and left alone) ->
    re-verify the purge decision against a fresh scan (below) ->
    write the journal (which, when archiving, also records the
    archive file itself) -> complete/resolve the moves records ->
    write the orphan archive and verify it by reading it back ->
    for each detail file, re-check that it is not a symlink, write
    its archive index entries (when archiving), then back it up
    and rewrite it atomically, marking the journal -> mark the
    journal completed -> re-run check.  If a write fails partway,
    PartialRepairError is raised with the report's
    processed/pending lists showing how far the cleanup got (exit
    code 4).  Dry-run unless ``yes`` is true.

    The purge decision is re-verified immediately before
    execution: the plan pins the target files, the memory file and
    the moves records, but the spare-copy counting behind a purge
    also reads files that are not targets (a third detail file
    holding a group's last outside copy).  If such a copy
    disappeared after the plan was made, the group rule is applied
    again on the fresh state -- one candidate is kept instead of
    purged -- and the kept IDs are reported in ``kept_orphans``.
    """
    moment = now or datetime.now()
    if purge_orphans and archive_orphans:
        raise AbortError("--purge-orphans and --archive-orphans are mutually exclusive")
    if plan_path is not None and not yes:
        raise AbortError(
            "a repair plan can only be executed together with --yes; "
            "run repair without --plan for a dry run"
        )
    memory_path = resolve_path(config["memory_file"], config_dir)
    if not memory_path.is_file():
        raise FileNotFoundError(f"memory file not found: {memory_path}")
    overflow_dir = resolve_path(config["overflow_directory"], config_dir)
    detail_files = detail_file_paths(
        overflow_dir, effective_backup_dir(config, config_dir, memory_path)
    )

    report = RepairReport(
        status="dry-run" if not yes else "repaired",
        resolved_unapplied=[],
        orphans=[],
        purged_orphans=[],
        kept_orphans=[],
        removed_duplicates=[],
        unresolved=[],
        processed=[],
        pending=[],
        detail_backups=[],
        sidecars_updated=[],
        check_results=[],
    )

    lock: Optional[FileLock] = None
    if yes:
        if memory_path.is_symlink():
            raise AbortError(
                "the memory file is a symbolic link; repair refuses to "
                "work through a symlink"
            )
        validate_directory_layout(config, config_dir, memory_path)
        lock = FileLock(memory_path.parent / ".memory-doctor.lock")
        lock.acquire()
    try:
        memory_bytes = memory_path.read_bytes()
        memory_text = memory_bytes.decode("utf-8")
        memory_hash = sha256_hex(memory_bytes)
        # Exact copy, not normalization-equivalent, is required for deleting text.
        # The memory text came from memory_path.read_bytes(): CRLF is retained.
        normalized_memory = normalize_text(memory_text)

        file_texts: dict[Path, str] = {}
        blocks_by_file: dict[Path, dict[str, str]] = {}
        for detail_file in detail_files:
            text = read_text_exact(detail_file)
            file_texts[detail_file] = text
            blocks_by_file[detail_file] = parse_detail_blocks(text)

        # Reconcile an unfinished journal from an earlier run.
        journal_file = repair_journal_path(config, config_dir, memory_path)
        previous_journal = read_repair_journal(journal_file)
        if journal_is_unfinished(previous_journal):
            assert previous_journal is not None
            report.journal_path = str(journal_file)
            (
                report.journal_processed,
                report.journal_pending,
                report.journal_unknown,
            ) = reconcile_journal_entries(previous_journal)
            if report.journal_unknown and yes:
                raise AbortError(
                    "an interrupted repair journal exists, and these "
                    "files match neither the recorded before-hash nor "
                    f"the planned after-hash: {report.journal_unknown}. "
                    "Review them, then close the journal explicitly "
                    "with `repair --close-journal --yes` (see the "
                    f"journal at {journal_file}) before running "
                    "repair again."
                )

        referenced = referenced_item_ids(config, config_dir)
        sidecar_dirs: list[Path] = [memory_path.parent]
        configured_backup_dir = backup_directory(config, config_dir)
        if configured_backup_dir is not None:
            sidecar_dirs.append(configured_backup_dir)
        sidecars = collect_sidecars(sidecar_dirs)
        sidecar_hashes: dict[Path, str] = {}
        for data in sidecars:
            try:
                sidecar_hashes[data["_path"]] = sha256_hex(
                    data["_path"].read_bytes()
                )
            except OSError:
                continue
        recorded: set[str] = set()
        for data in sidecars:
            recorded |= sidecar_item_ids(data)
        # Item IDs belonging to a genuinely unfinished apply (the
        # record is pending *and* the memory file's actual state
        # agrees the replacement never finished).  A record whose
        # planned hash matches the current file is not unapplied --
        # it only lacks its closing entry, which is the "complete"
        # case below.
        pending_ids: set[str] = set()
        for data in sidecars:
            if sidecar_is_pending(data, memory_hash):
                pending_ids |= sidecar_item_ids(data)

        if plan_path is not None:
            # Execute exactly what the plan pinned down; the loader
            # has already re-verified every hash.
            actions, sidecar_actions = load_repair_plan(
                plan_path, memory_hash, file_texts, blocks_by_file,
                expected_mode="repair",
            )
            planned_kinds_in_plan = {
                action["kind"] for values in actions.values() for action in values
            }
            if "purged_orphans" in planned_kinds_in_plan and not purge_orphans:
                raise AbortError("this plan purges orphans: --purge-orphans must be explicit")
            if "archived_orphans" in planned_kinds_in_plan and not archive_orphans:
                raise AbortError("this plan archives orphans: --archive-orphans must be explicit")
            for action_list in actions.values():
                for action in action_list:
                    if action["kind"] in (
                        "purged_orphans",
                        "archived_orphans",
                    ):
                        report.orphans.append(action["id"])
            for action in sidecar_actions:
                report.resolved_unapplied.extend(action["ids"])
        else:
            # Plan everything before writing anything.
            #
            # 1. Interrupted records whose planned hash proves the
            #    apply finished can be completed right away.  The
            #    rest are decided after block classification (an
            #    unapplied record whose blocks turn out to be
            #    duplicates can be resolved; anything else stays
            #    unresolved).
            sidecar_actions = []
            pending_sidecars: list[dict[str, Any]] = []
            all_blocks: dict[str, str] = {}
            for blocks in blocks_by_file.values():
                for item_id, block_text in blocks.items():
                    all_blocks.setdefault(item_id, block_text)
            for data in sidecars:
                if not sidecar_is_pending(data):
                    continue
                ids = sorted(sidecar_item_ids(data))
                planned = data.get("memory_sha256_after_planned")
                if planned and planned == memory_hash:
                    # Before the record is completed, its items are
                    # verified against the detail blocks they name.
                    # Records written by older versions carry only
                    # one hash per item, of a kind that depends on
                    # the writing version, so the comparison accepts
                    # the raw hash first and the normalized hash as
                    # the legacy fallback (sidecar_entry_matches).
                    verified = True
                    entries = data.get("items")
                    if isinstance(entries, list):
                        for entry in entries:
                            if not isinstance(entry, dict) or not entry.get("id"):
                                continue
                            block_text = all_blocks.get(str(entry["id"]))
                            if block_text is not None and not (
                                sidecar_entry_matches(entry, block_text)
                            ):
                                verified = False
                                break
                    if verified:
                        sidecar_actions.append(
                            {"data": data, "ids": ids, "mode": "complete"}
                        )
                        report.resolved_unapplied.extend(ids)
                    else:
                        pending_sidecars.append(data)
                else:
                    pending_sidecars.append(data)

            # 2. Classify detail blocks.  Referenced blocks are
            #    never touched.  The purge decision is made on the
            #    state *after* the whole planned deletion, not on
            #    the state before it: purge candidates are grouped
            #    by raw hash, the copies outside the candidate set
            #    are counted (detail-file instances that are not
            #    candidates, plus the configured source files that
            #    contain the exact text), and a group with no copy
            #    outside the set keeps one of its candidates -- the
            #    last one in (item ID, path) order -- so a purge can
            #    never delete the last exact copy of a text.  A copy
            #    that matches only after normalization does not
            #    count.
            block_raw_counts: Counter[str] = Counter()
            representative_text: dict[str, str] = {}
            for blocks in blocks_by_file.values():
                for block_text in blocks.values():
                    key = raw_hash_for(block_text)
                    block_raw_counts[key] += 1
                    representative_text.setdefault(key, block_text)
            raw_sources = _configured_source_raw_texts(config, config_dir)

            orphan_ids: set[str] = set()
            kept_orphan_ids: set[str] = set()
            actions = {}
            purge_candidates: list[tuple[Path, str, str]] = []
            for detail_file, blocks in blocks_by_file.items():
                for item_id, block_text in blocks.items():
                    if item_id in referenced:
                        continue
                    normalized_block = normalize_text(block_text)
                    if item_id not in recorded:
                        # No reference and no moves record accounts
                        # for this block at all: an orphan.  Orphans
                        # are kept unless archiving was requested, or
                        # purging was requested *and* the group rule
                        # below lets this copy go.
                        orphan_ids.add(item_id)
                        if archive_orphans:
                            actions.setdefault(detail_file, []).append(
                                {
                                    "kind": "archived_orphans",
                                    "id": item_id,
                                    "raw_sha256": raw_hash_for(block_text),
                                }
                            )
                        elif purge_orphans:
                            if detail_file.is_symlink():
                                # A symlinked detail file is never
                                # rewritten (see the filter below);
                                # its blocks stay in place, are
                                # reported as unresolved, and count
                                # as copies outside the candidate
                                # set.
                                report.unresolved.append(item_id)
                                kept_orphan_ids.add(item_id)
                            else:
                                purge_candidates.append(
                                    (
                                        detail_file,
                                        item_id,
                                        raw_hash_for(block_text),
                                    )
                                )
                        else:
                            kept_orphan_ids.add(item_id)
                    elif (
                        len(block_text) >= 50
                        and block_text in memory_text
                    ):
                        # A duplicate: the full text is back in the
                        # memory file, so removing the detail-side
                        # copy loses nothing.  Blocks belonging to an
                        # unfinished (pending) record are the
                        # interrupted-apply case of the same thing.
                        kind = (
                            "removed_unapplied"
                            if item_id in pending_ids
                            else "removed_duplicates"
                        )
                        actions.setdefault(detail_file, []).append(
                            {
                                "kind": kind,
                                "id": item_id,
                                "raw_sha256": raw_hash_for(block_text),
                            }
                        )

            # Decide the purge on the post-deletion state: for
            # each raw-hash group, count the exact copies outside
            # the candidate set; a group with none keeps its last
            # candidate (in (item ID, path) order) instead of
            # losing its final copy.
            if purge_candidates:
                candidate_counts: Counter[str] = Counter(
                    raw for _path, _item_id, raw in purge_candidates
                )
                purge_groups: dict[str, list[tuple[Path, str]]] = {}
                for path, item_id, raw in purge_candidates:
                    purge_groups.setdefault(raw, []).append((path, item_id))
                for raw, members in purge_groups.items():
                    text = representative_text[raw]
                    outside = (
                        block_raw_counts[raw] - candidate_counts[raw]
                    )
                    outside += sum(
                        1
                        for source in raw_sources
                        if text and text in source
                    )
                    ordered = sorted(
                        members, key=lambda member: (member[1], str(member[0]))
                    )
                    if outside <= 0:
                        kept_orphan_ids.add(ordered[-1][1])
                        ordered = ordered[:-1]
                    for path, item_id in ordered:
                        actions.setdefault(path, []).append(
                            {
                                "kind": "purged_orphans",
                                "id": item_id,
                                "raw_sha256": raw,
                            }
                        )

            # A symlinked detail file is never rewritten; its
            # candidate blocks are reported as unresolved instead.
            for detail_file in list(actions):
                if detail_file.is_symlink():
                    for action in actions.pop(detail_file):
                        report.unresolved.append(action["id"])
                        if action["kind"] in (
                            "purged_orphans",
                            "archived_orphans",
                        ):
                            kept_orphan_ids.add(action["id"])

            # 3. An unfinished record can be closed as resolved
            #    when every one of its items is accounted for --
            #    referenced, blockless, or having its detail-side
            #    append removed above as an unapplied duplicate --
            #    and at least one item is actually removed that way.
            removed_unapplied_ids = {
                action["id"]
                for action_list in actions.values()
                for action in action_list
                if action["kind"] == "removed_unapplied"
            }
            all_block_ids: set[str] = set()
            for blocks in blocks_by_file.values():
                all_block_ids |= set(blocks)
            for data in pending_sidecars:
                ids = sorted(sidecar_item_ids(data))
                accounted = all(
                    item_id in referenced
                    or item_id in removed_unapplied_ids
                    or item_id not in all_block_ids
                    for item_id in ids
                )
                if accounted and removed_unapplied_ids & set(ids):
                    sidecar_actions.append(
                        {"data": data, "ids": ids, "mode": "resolve"}
                    )
                    report.resolved_unapplied.extend(ids)
                else:
                    report.unresolved.extend(ids)

            report.orphans = sorted(orphan_ids)
            report.kept_orphans = sorted(kept_orphan_ids)

        report.resolved_unapplied = sorted(set(report.resolved_unapplied))

        planned_ids: list[str] = []
        for action in sidecar_actions:
            planned_ids.extend(action["ids"])
        for action_list in actions.values():
            for action in action_list:
                planned_ids.append(action["id"])

        if yes and plan_path is None:
            destructive = sorted(
                {
                    action["id"]
                    for action_list in actions.values()
                    for action in action_list
                    if action["kind"] in DESTRUCTIVE_REPAIR_KINDS
                }
            )
            if destructive:
                raise PlanRequiredError(
                    "this repair would remove detail blocks "
                    f"({', '.join(destructive)}), which requires a "
                    "plan: first run `repair --output <plan.json>` "
                    "as a dry run and review it, then run "
                    "`repair --yes --plan <plan.json>`. Nothing was "
                    "changed. Note: completing interrupted records "
                    "on its own does not require a plan -- this run "
                    "stopped only because it also includes block "
                    "removals. In the plan flow, the record "
                    "completions are performed first, before any "
                    "block is removed."
                )

        if not yes:
            for action_list in actions.values():
                for action in action_list:
                    getattr(report, action["kind"]).append(action["id"])
            for kind in (
                "purged_orphans",
                "removed_duplicates",
                "archived_orphans",
                "removed_unapplied",
            ):
                setattr(report, kind, sorted(set(getattr(report, kind))))
            report.unresolved = sorted(set(report.unresolved))
            report.processed = sorted(set(planned_ids))
            if (
                not report.resolved_unapplied
                and not report.orphans
                and not actions
                and not report.unresolved
            ):
                report.status = "nothing_to_do"
            if output_path is not None:
                document = build_repair_plan_document(
                    memory_path,
                    memory_hash,
                    actions,
                    sidecar_actions,
                    file_texts,
                    moment,
                    sidecar_hashes=sidecar_hashes,
                )
                output_path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_private(
                    output_path,
                    (
                        json.dumps(document, ensure_ascii=False, indent=2)
                        + "\n"
                    ).encode("utf-8"),
                )
                report.plan_path = str(output_path)
            report.check_results = run_check(config, config_dir)
            return report

        # Re-verify the purge decision against the state right
        # now, before anything is written or journaled: files
        # that are not purge targets are not pinned by the plan,
        # so an outside copy counted at plan time may have
        # disappeared since (see _revalidate_purge_actions).
        _revalidate_purge_actions(
            config, config_dir, actions, detail_files, report
        )
        # The revalidation may have narrowed the actions; the
        # processed/pending bookkeeping below follows the actions
        # as narrowed.
        planned_ids = []
        for action in sidecar_actions:
            planned_ids.extend(action["ids"])
        for action_list in actions.values():
            for action in action_list:
                planned_ids.append(action["id"])

        # Prepare the orphan archive before the journal is
        # written: the archive file's path and full content are
        # fixed here, so the journal can record the archive file
        # itself (with its planned hash) as one of the operation's
        # targets, and an interrupted run can later be reconciled
        # as "archived but not yet removed" versus "not archived".
        archive_ids = {
            action["id"]
            for action_list in actions.values()
            for action in action_list
            if action["kind"] == "archived_orphans"
        }
        archive_prepared: Optional[
            tuple[Path, Path, str, list[str]]
        ] = None
        if archive_ids:
            prepared_dir = archive_directory(
                config, config_dir, memory_path
            )
            # A block counts as already archived only when a copy
            # physically present in the archive matches its raw
            # hash exactly.  An archived copy that was edited
            # afterwards (or an index entry with no copy behind it)
            # does not count: the block is archived again into the
            # new archive file, and the index entry is repointed at
            # the fresh copy when the removal runs.
            planned_raw = {
                action["id"]: action["raw_sha256"]
                for action_list in actions.values()
                for action in action_list
                if action["kind"] == "archived_orphans"
            }
            held_raw = archived_block_raw_hashes(prepared_dir)
            prepared_new_ids = sorted(
                item_id
                for item_id in archive_ids
                if planned_raw[item_id]
                not in held_raw.get(item_id, set())
            )
            if prepared_new_ids:
                archive_lines: list[str] = []
                for detail_file in sorted(actions):
                    spans = detail_block_spans(file_texts[detail_file])
                    lines = file_texts[detail_file].split("\n")
                    file_archive = sorted(
                        (
                            action["id"]
                            for action in actions[detail_file]
                            if action["kind"] == "archived_orphans"
                            and action["id"] in prepared_new_ids
                        ),
                        key=lambda item_id: spans[item_id][0],
                    )
                    for item_id in file_archive:
                        start, end = spans[item_id]
                        archive_lines.extend(lines[start:end])
                        archive_lines.append("")
                prepared_dir.mkdir(parents=True, exist_ok=True)
                prepared_path = prepared_dir / (
                    "archived-orphans-"
                    f"{moment.strftime('%Y%m%d-%H%M%S')}.md"
                )
                counter = 1
                base_prepared_path = prepared_path
                while prepared_path.exists() or prepared_path.is_symlink():
                    prepared_path = base_prepared_path.with_name(
                        f"{base_prepared_path.stem}-{counter}.md"
                    )
                    counter += 1
                prepared_content = (
                    "# archived orphans — memory-doctor repair "
                    f"{moment.isoformat()}\n\n"
                    "孤立した詳細ブロックの退避先です。"
                    "移出先フォルダとバックアップフォルダの外にあるため、"
                    "走査と間引きの対象にはなりません。\n\n"
                    + "\n".join(archive_lines).rstrip()
                    + "\n"
                )
                archive_prepared = (
                    prepared_dir,
                    prepared_path,
                    prepared_content,
                    prepared_new_ids,
                )

        # Execute.  First the journal: it is written before anything
        # changes and updated as each file finishes, so even a power
        # loss leaves a record the next run (and check) can
        # reconcile.
        journal: Optional[dict[str, Any]] = None
        journal_entries: dict[str, dict[str, Any]] = {}
        if actions or sidecar_actions:
            journal = {
                "tool": "memory-doctor",
                "kind": "repair-journal",
                "version": PLAN_VERSION,
                "operation": "repair",
                "operation_id": (
                    f"{moment.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-"
                    f"{secrets.token_hex(3)}"
                ),
                "started_at": moment.isoformat(),
                "status": "in_progress",
                "memory_file": str(memory_path),
                "files": [],
                "sidecars": [
                    {
                        "path": str(action["data"]["_path"]),
                        "ids": list(action["ids"]),
                        "mode": action["mode"],
                    }
                    for action in sidecar_actions
                ],
                "completed_at": None,
            }
            for detail_file in sorted(actions):
                text = file_texts[detail_file]
                new_text, _removed = _remove_blocks_from_text(
                    text, {a["id"] for a in actions[detail_file]}
                )
                entry = {
                    "path": str(detail_file),
                    "sha256_before": sha256_hex(text.encode("utf-8")),
                    "sha256_after_planned": sha256_hex(
                        new_text.encode("utf-8")
                    ),
                    "item_ids": sorted(
                        a["id"] for a in actions[detail_file]
                    ),
                    "status": "pending",
                }
                journal["files"].append(entry)
                journal_entries[str(detail_file)] = entry
            if archive_prepared is not None:
                _pdir, prepared_path, prepared_content, prepared_ids = (
                    archive_prepared
                )
                entry = {
                    "path": str(prepared_path),
                    "sha256_before": None,
                    "sha256_after_planned": sha256_hex(
                        prepared_content.encode("utf-8")
                    ),
                    "item_ids": list(prepared_ids),
                    "status": "pending",
                    "role": "archive_file",
                }
                journal["files"].append(entry)
                journal_entries[str(prepared_path)] = entry
            write_repair_journal(journal_file, journal)
            report.journal_path = str(journal_file)

        done: list[str] = []
        try:
            for action in sidecar_actions:
                data = action["data"]
                updated = {
                    key: value for key, value in data.items() if key != "_path"
                }
                if action["mode"] == "complete":
                    updated["memory_sha256_after"] = data.get(
                        "memory_sha256_after_planned"
                    )
                    updated["status"] = "applied"
                else:  # resolve: the apply never replaced the memory
                    updated["status"] = "resolved_by_repair"
                    updated["resolution"] = (
                        "unapplied duplicate blocks removed by repair; "
                        "the full text remains in the memory file"
                    )
                updated["resolved_by"] = "repair"
                updated["recovered_by"] = "repair"
                updated["recovered_at"] = moment.isoformat()
                sidecar_path = data["_path"]
                sidecar_backup = make_detail_backup(
                    sidecar_path, sidecar_path.read_bytes(),
                    config, config_dir, moment, "pre-repair",
                )
                report.detail_backups.append(str(sidecar_backup))
                atomic_write_private(
                    sidecar_path,
                    (
                        json.dumps(updated, ensure_ascii=False, indent=2)
                        + "\n"
                    ).encode("utf-8"),
                )
                report.sidecars_updated.append(str(sidecar_path))
                done.extend(action["ids"])

            # Archiving, in a fixed order: the archive file (its
            # path and content were fixed before the journal was
            # written, and the journal records it) is written
            # first, then read back and verified block by block
            # against the planned raw hashes; a failed read-back
            # leaves every detail file untouched.  After that, the
            # per-detail-file loop below writes each file's archive
            # index entries *before* removing that file's blocks:
            # a failed index write stops the run with the detail
            # file still holding every block, and a failed removal
            # leaves the blocks in place with their archive copies
            # already indexed -- never the reverse state (blocks
            # gone, no index entry), which would orphan the archive
            # copies from --list-archived and --unarchive.
            # The archive directory is separate from both the
            # overflow directory (so the archive is never scanned
            # as detail) and the backup directory (so archived
            # blocks never fall under the backup rotation; an
            # archived block may be the only copy of its text).
            # Archiving is idempotent per item ID: a block already
            # in the archive with a matching raw hash (an earlier
            # run stopped after writing it) is not written twice;
            # only its removal from the detail file remains to be
            # done.  A block whose archived copy no longer matches
            # its raw hash is archived again and its index entry is
            # repointed at the fresh copy.
            archive_dir: Optional[Path] = None
            archive_index: Optional[dict[str, Any]] = None
            new_archive_path: Optional[Path] = None
            rearchived_ids: set[str] = set()
            if archive_prepared is not None:
                (
                    archive_dir,
                    archive_path,
                    archive_content,
                    new_archive_ids,
                ) = archive_prepared
                if archive_path.is_symlink():
                    for kind in (
                        "purged_orphans",
                        "removed_duplicates",
                        "archived_orphans",
                        "removed_unapplied",
                    ):
                        setattr(
                            report,
                            kind,
                            sorted(set(getattr(report, kind))),
                        )
                    report.unresolved = sorted(set(report.unresolved))
                    report.processed = sorted(set(done))
                    report.pending = sorted(
                        set(planned_ids) - set(done)
                    )
                    report.status = "partial_failure"
                    raise PartialRepairError(
                        report,
                        "archiving stopped before any detail file "
                        f"was changed: the archive file path "
                        f"{archive_path} is a symbolic link. The "
                        "detail files still hold every block; "
                        "remove the link and re-run repair.",
                    )
                atomic_write_private(
                    archive_path, archive_content.encode("utf-8")
                )
                new_archive_path = archive_path
                rearchived_ids = set(new_archive_ids)
                written_blocks = parse_detail_blocks(
                    read_text_exact(archive_path, errors="replace")
                )
                planned_raw = {
                    action["id"]: action["raw_sha256"]
                    for action_list in actions.values()
                    for action in action_list
                    if action["kind"] == "archived_orphans"
                }
                mismatched = [
                    item_id
                    for item_id in new_archive_ids
                    if item_id not in written_blocks
                    or raw_hash_for(written_blocks[item_id])
                    != planned_raw.get(item_id)
                ]
                if mismatched:
                    for kind in (
                        "purged_orphans",
                        "removed_duplicates",
                        "archived_orphans",
                        "removed_unapplied",
                    ):
                        setattr(
                            report,
                            kind,
                            sorted(set(getattr(report, kind))),
                        )
                    report.unresolved = sorted(set(report.unresolved))
                    report.processed = sorted(set(done))
                    report.pending = sorted(
                        set(planned_ids) - set(done)
                    )
                    report.status = "partial_failure"
                    raise PartialRepairError(
                        report,
                        "archiving stopped before any detail file "
                        f"was changed: the archive file at "
                        f"{archive_path} does not read back with "
                        "the planned blocks "
                        f"({', '.join(mismatched)}). The detail "
                        "files still hold every block; the repair "
                        f"journal at {journal_file} records the "
                        "planned archive file.",
                    )
                report.archived_file = str(archive_path)
                if journal is not None:
                    journal_entries[str(archive_path)]["status"] = "done"
                    write_repair_journal(journal_file, journal)
                archive_index = read_archive_index(archive_dir)
            elif archive_ids:
                # Everything to archive is already held in the
                # archive; only the removals (and their index
                # entries) remain.
                archive_dir = archive_directory(
                    config, config_dir, memory_path
                )
                archive_index = read_archive_index(archive_dir)

            for detail_file in sorted(actions):
                action_list = actions[detail_file]
                ids = sorted(a["id"] for a in action_list)
                if detail_file.is_symlink():
                    # Re-checked here, at the moment of writing: a
                    # detail file swapped for a symlink after the
                    # plan (or the scan) was made is never written
                    # through.  The run stops like any other partial
                    # failure, with this file left untouched.
                    for kind in (
                        "purged_orphans",
                        "removed_duplicates",
                        "archived_orphans",
                        "removed_unapplied",
                    ):
                        setattr(
                            report,
                            kind,
                            sorted(set(getattr(report, kind))),
                        )
                    report.unresolved = sorted(set(report.unresolved))
                    report.processed = sorted(set(done))
                    report.pending = sorted(
                        set(planned_ids) - set(done)
                    )
                    report.status = "partial_failure"
                    raise PartialRepairError(
                        report,
                        "repair stopped before writing to "
                        f"{detail_file}: it is a symbolic link now, "
                        "although it was not one when this run was "
                        "planned. The file was left untouched. "
                        "Replace the link with the real file and "
                        "re-run repair.",
                    )
                backup = make_detail_backup(
                    detail_file,
                    detail_file.read_bytes(),
                    config,
                    config_dir,
                    moment,
                    "pre-repair",
                )
                report.detail_backups.append(str(backup))
                # Index before removal (see the archiving comment
                # above): this file's index entries are written
                # first, so a failed index write leaves this detail
                # file completely untouched.
                archived_here = [
                    action
                    for action in action_list
                    if action["kind"] == "archived_orphans"
                ]
                if archived_here and archive_dir is not None:
                    if archive_index is None:
                        archive_index = read_archive_index(archive_dir)
                    entries_by_id = {
                        str(entry.get("id")): entry
                        for entry in archive_index["entries"]
                        if isinstance(entry, dict)
                    }
                    changed_index = False
                    for action in archived_here:
                        if action["id"] in rearchived_ids:
                            # This block was written into this run's
                            # new archive file: that file is its
                            # holder, even if an older archive file
                            # also carries the ID (with a stale,
                            # edited text).
                            holder = new_archive_path
                        else:
                            indexed_entry = entries_by_id.get(action["id"])
                            preferred_file = (
                                Path(str(indexed_entry["archive_file"]))
                                if indexed_entry and indexed_entry.get("archive_file") else None
                            )
                            holder = archive_file_holding(
                                archive_dir, action["id"],
                                raw_hash=action["raw_sha256"],
                                preferred=preferred_file,
                            )
                            if holder is None:
                                raise OSError(
                                    f"no exact archived copy for {action['id']}; "
                                    "refusing to remove the detail block"
                                )
                        holder_value = (
                            str(holder) if holder is not None else None
                        )
                        existing_entry = entries_by_id.get(action["id"])
                        if existing_entry is not None:
                            if (
                                action["id"] not in rearchived_ids
                                and existing_entry.get("archive_file")
                                == holder_value
                                and existing_entry.get("raw_sha256")
                                == action["raw_sha256"]
                            ):
                                continue
                            # Repoint the entry at the copy that
                            # actually holds the verified text.
                            existing_entry["source_file"] = str(
                                detail_file
                            )
                            existing_entry["raw_sha256"] = action[
                                "raw_sha256"
                            ]
                            existing_entry["archive_file"] = holder_value
                            existing_entry["archived_at"] = (
                                moment.isoformat()
                            )
                            changed_index = True
                            continue
                        new_entry = {
                            "id": action["id"],
                            "source_file": str(detail_file),
                            "raw_sha256": action["raw_sha256"],
                            "archive_file": holder_value,
                            "archived_at": moment.isoformat(),
                        }
                        archive_index["entries"].append(new_entry)
                        entries_by_id[action["id"]] = new_entry
                        changed_index = True
                    if changed_index:
                        write_archive_index(archive_dir, archive_index)
                removed_here = remove_detail_blocks(detail_file, set(ids))
                for action in action_list:
                    getattr(report, action["kind"]).append(action["id"])
                done.extend(ids)
                if journal is not None:
                    journal_entries[str(detail_file)]["status"] = "done"
                    write_repair_journal(journal_file, journal)
        except OSError as exc:
            for kind in (
                "purged_orphans",
                "removed_duplicates",
                "archived_orphans",
                "removed_unapplied",
            ):
                setattr(report, kind, sorted(set(getattr(report, kind))))
            report.unresolved = sorted(set(report.unresolved))
            report.processed = sorted(set(done))
            report.pending = sorted(set(planned_ids) - set(done))
            report.status = "partial_failure"
            raise PartialRepairError(
                report,
                f"repair stopped partway ({exc}); the files listed "
                "as processed were cleaned (each has a backup) and "
                "the rest are still pending. The repair journal at "
                f"{journal_file} records how far it got. Re-running "
                "repair is safe.",
            )
        for kind in (
            "purged_orphans",
            "removed_duplicates",
            "archived_orphans",
            "removed_unapplied",
        ):
            setattr(report, kind, sorted(set(getattr(report, kind))))
        report.unresolved = sorted(set(report.unresolved))
        report.processed = sorted(set(done))
        if journal is not None:
            journal["status"] = "completed"
            journal["completed_at"] = moment.isoformat()
            write_repair_journal(journal_file, journal)
        if (
            not report.resolved_unapplied
            and not report.orphans
            and not actions
            and not report.unresolved
        ):
            report.status = "nothing_to_do"
        report.check_results = run_check(config, config_dir)
        return report
    finally:
        if lock is not None:
            lock.release()


def run_close_journal(
    config: dict[str, Any],
    config_dir: Path,
    yes: bool,
    now: Optional[datetime] = None,
) -> RepairReport:
    """Close an unfinished repair journal by hand
    (``repair --close-journal``).

    This is the explicit exit for a journal whose files are in an
    "unknown" state (matching neither the recorded before-hash nor
    the planned after-hash): plain repair refuses to proceed past
    such a journal, and check keeps reporting it, so without an
    exit the finding would mask real failures forever.  The
    command first shows a summary of every unknown file (its
    current state against what the journal recorded, and which of
    the journal's blocks are still present), and only with --yes
    does it act: each unknown file is backed up first, then the
    journal is marked "closed_manually", which check and repair
    treat as finished.  Nothing else is modified -- closing the
    journal accepts the files as they are; it does not clean
    anything up.

    The acceptance itself is permanent: every close appends a
    CLOSED_UNRESOLVED entry (journal ID, closing time, the unknown
    files and their summary) to the audit file next to the journal
    (see repair_journal_audit_path), and check reports the audit
    entries as a NOTICE for as long as they exist.  The journal
    can be closed, but the fact that unresolved state was accepted
    by hand cannot be erased by closing it.  The audit entry is
    written *before* the journal is rewritten as closed: if the
    audit append fails, the journal is not closed, and if the
    process stops between the two writes, the acceptance is on
    record and re-running the command finishes the close without
    recording the acceptance twice (the append is deduplicated by
    journal ID; see append_journal_audit_once).
    """
    moment = now or datetime.now()
    memory_path = resolve_path(config["memory_file"], config_dir)
    journal_file = repair_journal_path(config, config_dir, memory_path)
    report = RepairReport(
        status="dry-run" if not yes else "repaired",
        resolved_unapplied=[],
        orphans=[],
        purged_orphans=[],
        kept_orphans=[],
        removed_duplicates=[],
        unresolved=[],
        processed=[],
        pending=[],
        detail_backups=[],
        sidecars_updated=[],
        check_results=[],
        journal_path=str(journal_file),
    )
    journal = read_repair_journal(journal_file)
    if not journal_is_unfinished(journal):
        report.status = "nothing_to_do"
        report.check_results = run_check(config, config_dir)
        return report
    assert journal is not None
    if yes and memory_path.is_symlink():
        raise AbortError(
            "the memory file is a symbolic link; close-journal "
            "refuses to work through a symlink"
        )
    if yes:
        validate_directory_layout(config, config_dir, memory_path)
    audit_file = repair_journal_audit_path(config, config_dir, memory_path)
    if journal.get("status") == "unreadable":
        report.journal_close_details.append(
            f"{journal_file}: the journal file cannot be parsed; "
            "its contents cannot be reconciled at all"
        )
        report.journal_unknown.append(str(journal_file))
        if not yes:
            report.check_results = run_check(config, config_dir)
            return report
        preserved = journal_file.with_name(
            f"{journal_file.name}.bak-{moment.strftime('%Y%m%d-%H%M%S')}"
        )
        counter = 1
        base_preserved = preserved
        while preserved.exists():
            preserved = base_preserved.with_name(
                f"{base_preserved.name}-{counter}"
            )
            counter += 1
        atomic_write_private(preserved, journal_file.read_bytes())
        try:
            os.chmod(preserved, 0o600)
        except OSError:
            pass
        report.detail_backups.append(str(preserved))
        # The audit entry comes first, before the journal is
        # rewritten as closed (see append_journal_audit_once): if
        # the append fails, the journal stays unreadable and
        # unclosed, and nothing has been accepted silently.
        append_journal_audit_once(
            audit_file,
            {
                "status": "CLOSED_UNRESOLVED",
                "journal_id": None,
                "closed_at": moment.isoformat(),
                "closed_by": "repair --close-journal",
                "journal_path": str(journal_file),
                "unknown_files": list(report.journal_unknown),
                "details": list(report.journal_close_details),
            },
        )
        report.journal_audit_path = str(audit_file)
        write_repair_journal(
            journal_file,
            {
                "tool": "memory-doctor",
                "kind": "repair-journal",
                "version": PLAN_VERSION,
                "status": "closed_manually",
                "closed_at": moment.isoformat(),
                "closed_by": "repair --close-journal",
                "note": (
                    "the previous journal was unreadable; its bytes "
                    f"were preserved at {preserved}"
                ),
                "files": [],
                "sidecars": [],
            },
        )
        report.journal_closed = True
        report.check_results = run_check(config, config_dir)
        return report

    (
        report.journal_processed,
        report.journal_pending,
        report.journal_unknown,
    ) = reconcile_journal_entries(journal)
    entries_by_path = {
        str(entry.get("path")): entry
        for entry in journal.get("files", [])
        if isinstance(entry, dict)
    }
    unknown_paths = [Path(path) for path in report.journal_unknown]
    for path in unknown_paths:
        entry = entries_by_path.get(str(path), {})
        ids = [str(v) for v in entry.get("item_ids", [])]
        if path.is_file():
            current_hash = sha256_hex(path.read_bytes())
            present = sorted(
                set(parse_detail_blocks(
                    read_text_exact(path, errors="replace")
                )) & set(ids)
            )
            report.journal_close_details.append(
                f"{path}: current sha256 {current_hash} matches "
                f"neither the recorded before-hash "
                f"({entry.get('sha256_before')}) nor the planned "
                f"after-hash ({entry.get('sha256_after_planned')}); "
                f"{len(present)} of {len(ids)} journal block(s) "
                "still present"
            )
        else:
            report.journal_close_details.append(
                f"{path}: the file no longer exists; the journal "
                f"recorded {len(ids)} block(s) for it"
            )
    if not yes:
        report.check_results = run_check(config, config_dir)
        return report
    lock: Optional[FileLock] = None
    if memory_path.is_file() and not memory_path.is_symlink():
        lock = FileLock(memory_path.parent / ".memory-doctor.lock")
        lock.acquire()
    try:
        for path in unknown_paths:
            if path.is_file():
                backup = make_detail_backup(
                    path,
                    path.read_bytes(),
                    config,
                    config_dir,
                    moment,
                    "pre-close-journal",
                )
                report.detail_backups.append(str(backup))
        # The audit entry is appended *before* the journal is
        # rewritten as closed: if the process stops in between,
        # the acceptance is already on record and the still-open
        # journal can be closed by simply re-running this command
        # (the append is deduplicated by journal ID, so the
        # acceptance is not recorded twice).  If the append itself
        # fails, the journal is not closed at all.
        append_journal_audit_once(
            audit_file,
            {
                "status": "CLOSED_UNRESOLVED",
                "journal_id": journal.get("operation_id"),
                "closed_at": moment.isoformat(),
                "closed_by": "repair --close-journal",
                "journal_path": str(journal_file),
                "unknown_files": list(report.journal_unknown),
                "details": list(report.journal_close_details),
            },
        )
        report.journal_audit_path = str(audit_file)
        closed = dict(journal)
        closed["status"] = "closed_manually"
        closed["closed_at"] = moment.isoformat()
        closed["closed_by"] = "repair --close-journal"
        write_repair_journal(journal_file, closed)
        report.journal_closed = True
    finally:
        if lock is not None:
            lock.release()
    report.check_results = run_check(config, config_dir)
    return report


def run_list_archived(
    config: dict[str, Any], config_dir: Path
) -> list[dict[str, Any]]:
    """The archived orphan blocks, from the archive index,
    enriched with whether each block is still physically present
    in its archive file."""
    memory_path = resolve_path(config["memory_file"], config_dir)
    archive_dir = archive_directory(config, config_dir, memory_path)
    index = read_archive_index(archive_dir)
    entries: list[dict[str, Any]] = []
    for entry in index.get("entries", []):
        if not isinstance(entry, dict) or not entry.get("id"):
            continue
        indexed_path = (
            Path(str(entry["archive_file"])) if entry.get("archive_file") else None
        )
        holder = archive_file_holding(
            archive_dir, str(entry["id"]),
            raw_hash=entry.get("raw_sha256"),
            preferred=indexed_path,
            strict_preferred=(indexed_path is not None),
        )
        record = dict(entry)
        record["archive_dir"] = str(archive_dir)
        record["present"] = holder is not None
        if holder is not None:
            record["archive_file"] = str(holder)
        entries.append(record)
    return entries


def run_unarchive(
    config: dict[str, Any],
    config_dir: Path,
    item_id: str,
    yes: bool,
    now: Optional[datetime] = None,
) -> RepairReport:
    """Bring one archived orphan block back into the detail file
    it originally came from (``repair --unarchive <item ID>``).

    The archive index names the source detail file; the block's
    exact lines are taken from the archive file that holds it.
    Before anything is restored, the archived block is verified
    against the raw hash the index recorded for it: a block whose
    text no longer matches the index is not restored (the archive
    may have been edited by hand).  Index entries from before the
    raw hash was recorded carry none, and skip the comparison.
    If the detail file already contains a block with the same ID,
    the operation stops and changes nothing.

    With --yes the order is fixed: take the lock -> refuse a
    symlinked memory file -> record the operation in the repair
    journal (the detail file, the archive file and the index,
    with before/planned-after hashes) -> back up the detail file
    -> append the block to the detail file atomically and verify
    by reading back -> remove the block from the archive file ->
    update the index atomically -> mark the journal completed.
    Dry-run unless ``yes`` is true.
    """
    moment = now or datetime.now()
    memory_path = resolve_path(config["memory_file"], config_dir)
    archive_dir = archive_directory(config, config_dir, memory_path)
    report = RepairReport(
        status="dry-run" if not yes else "repaired",
        resolved_unapplied=[],
        orphans=[],
        purged_orphans=[],
        kept_orphans=[],
        removed_duplicates=[],
        unresolved=[],
        processed=[],
        pending=[],
        detail_backups=[],
        sidecars_updated=[],
        check_results=[],
    )
    index = read_archive_index(archive_dir)
    entry = next(
        (
            candidate
            for candidate in index.get("entries", [])
            if isinstance(candidate, dict)
            and str(candidate.get("id")) == item_id
        ),
        None,
    )
    indexed_path = (
        Path(str(entry["archive_file"])).expanduser()
        if entry is not None and entry.get("archive_file") else None
    )
    holder = archive_file_holding(
        archive_dir, item_id,
        raw_hash=entry.get("raw_sha256") if entry is not None else None,
        preferred=indexed_path,
        strict_preferred=(indexed_path is not None),
    )
    if entry is None or holder is None:
        report.unresolved.append(item_id)
        report.status = "nothing_to_do"
        return report
    if holder.is_symlink():
        report.unresolved.append(item_id)
        return report
    source_value = entry.get("source_file")
    if not source_value:
        report.unresolved.append(item_id)
        report.status = "nothing_to_do"
        return report
    detail_path = Path(str(source_value)).expanduser()
    if detail_path.is_symlink():
        report.unresolved.append(item_id)
        return report
    archive_text = read_text_exact(holder)
    archived_blocks = parse_detail_blocks(archive_text)
    block_text = archived_blocks.get(item_id)
    recorded_raw = entry.get("raw_sha256")
    if (
        recorded_raw
        and block_text is not None
        and raw_hash_for(block_text) != recorded_raw
    ):
        # The archived text no longer matches the raw hash the
        # index recorded when it was archived: restoring it would
        # bring back something other than what was put away.
        report.unresolved.append(item_id)
        return report
    existing_blocks = (
        parse_detail_blocks(read_text_exact(detail_path))
        if detail_path.is_file()
        else {}
    )
    if item_id in existing_blocks:
        # A block with this ID is already back in the detail file;
        # adding another would corrupt the ID's meaning.
        report.unresolved.append(item_id)
        return report
    if not yes:
        report.unarchived.append(item_id)
        return report
    if memory_path.is_symlink():
        raise AbortError(
            "the memory file is a symbolic link; unarchive refuses "
            "to work through a symlink"
        )
    validate_directory_layout(config, config_dir, memory_path)
    journal_file = repair_journal_path(config, config_dir, memory_path)
    previous_journal = read_repair_journal(journal_file)
    if journal_is_unfinished(previous_journal):
        raise AbortError(
            "an unfinished repair journal exists; reconcile it "
            "first (run repair, or close it with "
            f"`repair --close-journal --yes`): {journal_file}"
        )
    lock: Optional[FileLock] = None
    if memory_path.is_file():
        lock = FileLock(memory_path.parent / ".memory-doctor.lock")
        lock.acquire()
    try:
        spans = detail_block_spans(archive_text)
        if item_id not in spans:
            report.unresolved.append(item_id)
            return report
        start, end = spans[item_id]
        block_lines = archive_text.split("\n")[start:end]
        detail_bytes_before: Optional[bytes] = None
        if detail_path.is_file():
            detail_bytes_before = detail_path.read_bytes()
            detail_text = detail_bytes_before.decode("utf-8")
        else:
            detail_text = "# memory detail — memory-doctor\n"
        new_detail = (
            detail_text.rstrip("\n")
            + "\n\n"
            + "\n".join(block_lines).rstrip("\n")
            + "\n"
        )
        new_holder_text, removed_from_holder = _remove_blocks_from_text(
            archive_text, {item_id}
        )
        if not removed_from_holder:
            report.unresolved.append(item_id)
            return report
        new_index = dict(index)
        new_index["entries"] = [
            candidate
            for candidate in index.get("entries", [])
            if not (
                isinstance(candidate, dict)
                and str(candidate.get("id")) == item_id
            )
        ]
        index_path = archive_index_path(archive_dir)
        index_bytes_before = (
            index_path.read_bytes() if index_path.is_file() else None
        )
        new_index_bytes = (
            json.dumps(new_index, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")
        # The journal comes before any write: it records the
        # detail file, the archive file and the index with their
        # before-hashes and planned after-hashes, so an interrupted
        # unarchive reconciles like any other repair.
        journal_entries: dict[str, dict[str, Any]] = {}
        journal_files: list[dict[str, Any]] = []
        for path, before, after in (
            (
                detail_path,
                detail_bytes_before,
                new_detail.encode("utf-8"),
            ),
            (
                holder,
                archive_text.encode("utf-8"),
                new_holder_text.encode("utf-8"),
            ),
            (index_path, index_bytes_before, new_index_bytes),
        ):
            entry_record = {
                "path": str(path),
                "sha256_before": (
                    sha256_hex(before) if before is not None else None
                ),
                "sha256_after_planned": sha256_hex(after),
                "item_ids": [item_id],
                "status": "pending",
            }
            journal_entries[str(path)] = entry_record
            journal_files.append(entry_record)
        journal: dict[str, Any] = {
            "tool": "memory-doctor",
            "kind": "repair-journal",
            "version": PLAN_VERSION,
            "operation": "unarchive",
            "operation_id": (
                f"{moment.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-"
                f"{secrets.token_hex(3)}"
            ),
            "started_at": moment.isoformat(),
            "status": "in_progress",
            "memory_file": str(memory_path),
            "files": journal_files,
            "sidecars": [],
            "completed_at": None,
        }
        write_repair_journal(journal_file, journal)
        report.journal_path = str(journal_file)
        try:
            if detail_bytes_before is not None:
                backup = make_detail_backup(
                    detail_path,
                    detail_bytes_before,
                    config,
                    config_dir,
                    moment,
                    "pre-unarchive",
                )
                report.detail_backups.append(str(backup))
            detail_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(
                detail_path, new_detail.encode("utf-8")
            )
            readback = parse_detail_blocks(read_text_exact(detail_path))
            if (item_id not in readback or
                    raw_hash_for(readback[item_id]) != raw_hash_for(block_text)):
                raise PartialRepairError(
                    report,
                    "unarchive verification failed: the block does "
                    "not read back from the detail file; the "
                    "archive copy was left in place.",
                )
            journal_entries[str(detail_path)]["status"] = "done"
            write_repair_journal(journal_file, journal)
            atomic_write_private(
                holder, new_holder_text.encode("utf-8")
            )
            journal_entries[str(holder)]["status"] = "done"
            write_repair_journal(journal_file, journal)
            atomic_write_private(index_path, new_index_bytes)
            journal_entries[str(index_path)]["status"] = "done"
            write_repair_journal(journal_file, journal)
        except OSError as exc:
            report.status = "partial_failure"
            raise PartialRepairError(
                report,
                f"unarchive stopped partway ({exc}); the repair "
                f"journal at {journal_file} records how far it "
                "got.",
            )
        journal["status"] = "completed"
        journal["completed_at"] = moment.isoformat()
        write_repair_journal(journal_file, journal)
        report.unarchived.append(item_id)
        report.processed.append(item_id)
    finally:
        if lock is not None:
            lock.release()
    report.check_results = run_check(config, config_dir)
    return report


_REF_COMMENT_RE = re.compile(r"<!--\s*memory-doctor-ref:.*?-->")


def _find_original_item_text(
    memory_path: Path,
    config: dict[str, Any],
    config_dir: Path,
    item_id: str,
) -> Optional[str]:
    """An item's full text as it was before it was moved: the
    pre-apply memory content survives in the apply backups, so the
    backups (and the backups named by the moves records) are
    searched for an item with this ID.  Returns None when no backup
    holds it -- in that case a BROKEN reference cannot be
    re-anchored, because there is nothing trustworthy left to
    compare the current detail text against."""
    directories: list[Path] = [memory_path.parent]
    configured = backup_directory(config, config_dir)
    if configured is not None and configured not in directories:
        directories.append(configured)
    candidates: list[Path] = []
    for directory in directories:
        if directory.is_dir():
            candidates.extend(
                sorted(directory.glob(f"{memory_path.name}.bak-*"))
            )
    for data in collect_sidecars(directories):
        backup_value = data.get("backup_file")
        if backup_value:
            candidates.append(Path(str(backup_value)).expanduser())
    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for item in all_items(parse_sections(text)):
            if item.item_id == item_id:
                return item.text
    return None


def build_rehash_plan_document(
    memory_path: Path,
    memory_hash: str,
    targets: dict[str, dict[str, Any]],
    file_texts: dict[Path, str],
    moment: datetime,
    sidecar_hashes: Optional[dict[Path, str]] = None,
) -> dict[str, Any]:
    """The repair plan for a rehash run: the same document shape
    as a repair plan (kind "repair-plan", mode "rehash"), pinning
    the memory file's hash, every target detail file's hash, each
    target block's raw hash and operation kind ("rehashed" or
    "rehashed_broken"), and the hash of every moves record.
    Rehashing does not change the detail files, so each file's
    planned after-hash equals its before-hash."""
    by_file: dict[Path, list[dict[str, Any]]] = {}
    for item_id, target in targets.items():
        by_file.setdefault(target["detail_path"], []).append(
            {
                "kind": target["kind"],
                "id": item_id,
                "raw_sha256": target["raw_sha256"],
            }
        )
    files: list[dict[str, Any]] = []
    for path in sorted(by_file):
        digest = sha256_hex(file_texts[path].encode("utf-8"))
        files.append(
            {
                "path": str(path),
                "sha256_before": digest,
                "sha256_after_planned": digest,
                "actions": sorted(
                    by_file[path], key=lambda action: action["id"]
                ),
            }
        )
    document: dict[str, Any] = {
        "tool": "memory-doctor",
        "kind": "repair-plan",
        "version": PLAN_VERSION,
        "mode": "rehash",
        "created_at": moment.isoformat(),
        "memory_file": str(memory_path),
        "memory_sha256": memory_hash,
        "files": files,
        "sidecar_actions": [],
        "sidecar_files": [
            {"path": str(path), "sha256": digest}
            for path, digest in sorted((sidecar_hashes or {}).items())
        ],
    }
    document["plan_digest"] = plan_digest_for(document)
    return document


def run_rehash(
    config: dict[str, Any],
    config_dir: Path,
    yes: bool,
    now: Optional[datetime] = None,
    accept_edits: bool = False,
    force: bool = False,
    plan_path: Optional[Path] = None,
    output_path: Optional[Path] = None,
) -> RepairReport:
    """Re-anchor references whose recorded hashes no longer match
    their detail blocks (repair --rehash).

    This is an exclusive mode: no other repair work (record
    completion, duplicate removal, orphan handling) runs alongside
    it.  Targets are decided by the reference's state:

      * LEGACY references (the pre-versioning form) whose hash
        form is proven by the moves records, and LEGACY_RAW
        references, are re-anchored in the hash-version-2 form
        with the block's current raw and normalized hashes.  For
        these this is a format migration, not an acceptance of
        edited content: the block still verifies under the
        recorded hash's proven meaning, and no plan is required.
      * NORMALIZED_ONLY and LEGACY_AMBIGUOUS references are also
        re-anchored, but only against a reviewed plan
        (``--output`` in a dry run, then ``--yes --plan``): their
        exact bytes differ from what was moved, or the recorded
        form cannot be proven, so the current bytes are being
        taken as truth.  The diff against the original full text
        is shown whenever the original still exists.
      * BROKEN references (the block matches neither hash) are
        only re-anchored with ``accept_edits``: taking the current
        detail text as truth for a block that provably differs from
        what was moved is exactly how a truncated or wrongly
        edited block would be laundered into a "correct" one.
        Even then, the original full text (from the moves record's
        backup) is looked up first and the diff against the
        current text is shown; a current text that is *shorter*
        than the original (the signature of a truncated write) is
        refused unless ``force`` is also given.  A reference whose
        original text no longer exists anywhere is refused too --
        unless ``force`` is given together with ``accept_edits``,
        in which case the current text is taken as truth with
        nothing to compare it against, and the report and the
        rehash history both record that the re-anchor was
        unverifiable.  Re-anchoring a BROKEN reference with --yes
        additionally requires a plan (``--output`` in a dry run,
        then ``--yes --plan``), like every other destructive
        repair.

    Moves records that carry a re-anchored item are updated to
    match, and every re-anchor appends a history entry to the
    record (previous and new hashes, when, and the reason
    category) instead of silently overwriting the old hashes.  A
    re-anchored item that no moves record covers gets its history
    entry in the dedicated history file next to the memory file
    (.memory-doctor-rehash-history.json, owner-only permissions)
    instead, so its re-anchor is on record too.
    The whole multi-file update (memory file + moves
    records) is journaled before anything is written: an
    interrupted rehash is reconciled by the next run against the
    recorded before/after hashes, and a state that matches neither
    stops the run instead of being guessed at.  Dry-run by
    default; with --yes the memory file is backed up first and
    replaced atomically, under the lock -- the same safety
    conditions as apply.
    """
    moment = now or datetime.now()
    if plan_path is not None and not yes:
        raise AbortError(
            "a repair plan can only be executed together with --yes; "
            "run repair --rehash without --plan for a dry run"
        )
    memory_path = resolve_path(config["memory_file"], config_dir)
    if not memory_path.is_file():
        raise FileNotFoundError(f"memory file not found: {memory_path}")
    report = RepairReport(
        status="dry-run" if not yes else "repaired",
        resolved_unapplied=[],
        orphans=[],
        purged_orphans=[],
        kept_orphans=[],
        removed_duplicates=[],
        unresolved=[],
        processed=[],
        pending=[],
        detail_backups=[],
        sidecars_updated=[],
        check_results=[],
    )
    lock: Optional[FileLock] = None
    if yes:
        if memory_path.is_symlink():
            raise AbortError(
                "the memory file is a symbolic link; rehash refuses "
                "to work through a symlink"
            )
        validate_directory_layout(config, config_dir, memory_path)
        lock = FileLock(memory_path.parent / ".memory-doctor.lock")
        lock.acquire()
    try:
        memory_bytes = memory_path.read_bytes()
        memory_text = memory_bytes.decode("utf-8")
        memory_hash = sha256_hex(memory_bytes)
        references = parse_references(memory_text)

        overflow_dir = resolve_path(config["overflow_directory"], config_dir)
        detail_files = detail_file_paths(
            overflow_dir,
            effective_backup_dir(config, config_dir, memory_path),
        )
        file_texts: dict[Path, str] = {}
        blocks_by_file: dict[Path, dict[str, str]] = {}
        for detail_file in detail_files:
            text = read_text_exact(detail_file, errors="strict")
            file_texts[detail_file] = text
            blocks_by_file[detail_file] = parse_detail_blocks(text)
        detail_blocks: dict[str, str] = {}
        for blocks in blocks_by_file.values():
            for item_id, block_text in blocks.items():
                detail_blocks.setdefault(item_id, block_text)

        sidecar_dirs: list[Path] = [memory_path.parent]
        configured_backup_dir = backup_directory(config, config_dir)
        if configured_backup_dir is not None:
            sidecar_dirs.append(configured_backup_dir)
        sidecars = collect_sidecars(sidecar_dirs)
        sidecar_hashes: dict[Path, str] = {}
        for data in sidecars:
            try:
                sidecar_hashes[data["_path"]] = sha256_hex(
                    data["_path"].read_bytes()
                )
            except OSError:
                continue

        journal_file = repair_journal_path(config, config_dir, memory_path)

        # A plan, when given, pins the targets: load and verify it
        # before classifying anything.
        planned_kinds: Optional[dict[str, str]] = None
        if plan_path is not None:
            actions, _sidecar_actions = load_repair_plan(
                plan_path, memory_hash, file_texts, blocks_by_file, expected_mode="rehash"
            )
            planned_kinds = {
                action["id"]: action["kind"]
                for action_list in actions.values()
                for action in action_list
            }
            if (
                any(
                    kind == "rehashed_broken"
                    for kind in planned_kinds.values()
                )
                and not accept_edits
            ):
                raise AbortError(
                    "the repair plan includes BROKEN references; "
                    "re-run with --accept-edits to execute it"
                )

        # Reconcile an unfinished rehash journal from an earlier
        # run.  If its memory entry already reached the planned
        # after-hash, the references are re-anchored and only the
        # moves-record updates remain; those are resumed from the
        # hashes the journal recorded.
        resume_hashes: dict[str, tuple[str, str]] = {}
        previous_journal = read_repair_journal(journal_file)
        if (
            journal_is_unfinished(previous_journal)
            and previous_journal is not None
            and previous_journal.get("operation") == "rehash"
        ):
            report.journal_path = str(journal_file)
            (
                report.journal_processed,
                report.journal_pending,
                report.journal_unknown,
            ) = reconcile_journal_entries(previous_journal)
            if report.journal_unknown and yes:
                raise AbortError(
                    "an interrupted rehash journal exists, and these "
                    "files match neither the recorded before-hash "
                    f"nor the planned after-hash: "
                    f"{report.journal_unknown}. Review them, then "
                    "close the journal explicitly with "
                    "`repair --close-journal --yes` before running "
                    "rehash again."
                )
            memory_entry = next(
                (
                    entry
                    for entry in previous_journal.get("files", [])
                    if isinstance(entry, dict)
                    and entry.get("path") == str(memory_path)
                ),
                None,
            )
            memory_done = memory_entry is not None and (
                memory_entry.get("status") == "done"
                or memory_hash == memory_entry.get("sha256_after_planned")
            )
            if memory_done:
                recorded = previous_journal.get("rehash_hashes") or {}
                for item_id, pair in recorded.items():
                    if isinstance(pair, list) and len(pair) == 2:
                        resume_hashes[str(item_id)] = (
                            str(pair[0]),
                            str(pair[1]),
                        )

        # Classify every reference.
        updates: dict[str, tuple[str, str]] = {}
        kinds: dict[str, str] = {}
        statuses: dict[str, str] = {}
        strict_ids: set[str] = set()
        detail_of: dict[str, Path] = {}
        for item_id, reference in references.items():
            block_text = lookup_reference_block(
                item_id, reference, memory_path, detail_blocks
            )
            form = None
            if reference["hash_version"] < 2:
                form = legacy_hash_form(
                    sidecars, item_id, reference["sha256"]
                )
            status = reference_block_status(
                reference, block_text, legacy_form=form
            )
            if status == "ok":
                continue
            if block_text is None:
                report.rehash_unresolved.append(item_id)
                continue
            statuses[item_id] = status
            if reference["path"]:
                detail_of[item_id] = resolve_reference_path(
                    reference["path"], memory_path
                )
            else:
                for path, blocks in blocks_by_file.items():
                    if item_id in blocks:
                        detail_of[item_id] = path
                        break
            if detail_of[item_id].is_symlink():
                # The same path safety as apply: a detail file
                # reached through a symlink is never a rehash
                # target.
                report.rehash_unresolved.append(item_id)
                continue
            if status in (
                "legacy_raw",
                "legacy_normalized",
                "normalized_only",
                "legacy_ambiguous",
            ):
                updates[item_id] = (
                    raw_hash_for(block_text),
                    content_hash_for(block_text),
                )
                kinds[item_id] = "rehashed"
                if status in ("normalized_only", "legacy_ambiguous"):
                    # The block's exact bytes differ from what was
                    # moved (or, for legacy_ambiguous, the recorded
                    # form cannot be proven): re-anchoring takes the
                    # current bytes as truth, so it requires a
                    # reviewed plan (below), and the diff against
                    # the original is shown whenever the original
                    # still exists.
                    strict_ids.add(item_id)
                    original = _find_original_item_text(
                        memory_path, config, config_dir, item_id
                    )
                    if original is not None:
                        report.rehash_diffs[item_id] = "\n".join(
                            difflib.unified_diff(
                                original.split("\n"),
                                block_text.split("\n"),
                                fromfile=(
                                    "original full text "
                                    "(from the apply backup)"
                                ),
                                tofile="current detail block",
                                lineterm="",
                            )
                        )
                continue
            # status == "broken": the block provably differs from
            # what was moved.  Re-anchoring it takes the current
            # text as truth, so it needs the explicit flag, the
            # original text to compare against, and (below) a plan.
            if not accept_edits:
                report.rehash_needs_accept.append(item_id)
                continue
            original = _find_original_item_text(
                memory_path, config, config_dir, item_id
            )
            if original is None:
                # No original text survives anywhere.  The only
                # exit is --accept-edits --force together, which
                # takes the current text as truth with nothing to
                # compare it against; the report and the rehash
                # history both record that the re-anchor was
                # unverifiable.
                if force:
                    updates[item_id] = (
                        raw_hash_for(block_text),
                        content_hash_for(block_text),
                    )
                    kinds[item_id] = "rehashed_broken"
                    report.rehash_unverifiable.append(item_id)
                else:
                    report.rehash_refused.append(item_id)
                continue
            report.rehash_diffs[item_id] = "\n".join(
                difflib.unified_diff(
                    original.split("\n"),
                    block_text.split("\n"),
                    fromfile="original full text (from the apply backup)",
                    tofile="current detail block",
                    lineterm="",
                )
            )
            if len(block_text) < len(original) and not force:
                # Shorter than the original: the signature of a
                # write that stopped partway.  Refused by default;
                # --force is the explicit override.
                report.rehash_refused.append(item_id)
                continue
            updates[item_id] = (
                raw_hash_for(block_text),
                content_hash_for(block_text),
            )
            kinds[item_id] = "rehashed_broken"

        if planned_kinds is not None:
            updates = {
                item_id: value
                for item_id, value in updates.items()
                if item_id in planned_kinds
            }
            kinds = {
                item_id: planned_kinds[item_id]
                for item_id in updates
            }

        if planned_kinds is not None and set(planned_kinds) != set(updates):
            raise AbortError(
                "rehash plan targets are not all eligible under current flags; "
                "create a new plan or supply the reviewed --accept-edits/--force flags"
            )
        report.rehashed = sorted(updates)
        report.rehash_unresolved = sorted(report.rehash_unresolved)
        report.rehash_needs_accept = sorted(report.rehash_needs_accept)
        report.rehash_refused = sorted(report.rehash_refused)
        report.rehash_unverifiable = sorted(report.rehash_unverifiable)

        if not yes:
            if (
                not updates
                and not report.rehash_unresolved
                and not report.rehash_needs_accept
                and not report.rehash_refused
                and not resume_hashes
            ):
                report.status = "nothing_to_do"
            if output_path is not None and updates:
                targets: dict[str, dict[str, Any]] = {}
                for item_id in updates:
                    path = detail_of[item_id]
                    if path not in file_texts:
                        file_texts[path] = read_text_exact(path, errors="strict")
                    targets[item_id] = {
                        "kind": kinds[item_id],
                        "detail_path": path,
                        "raw_sha256": updates[item_id][0],
                    }
                document = build_rehash_plan_document(
                    memory_path,
                    memory_hash,
                    targets,
                    file_texts,
                    moment,
                    sidecar_hashes=sidecar_hashes,
                )
                output_path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_private(
                    output_path,
                    (
                        json.dumps(document, ensure_ascii=False, indent=2)
                        + "\n"
                    ).encode("utf-8"),
                )
                report.plan_path = str(output_path)
            report.check_results = run_check(config, config_dir)
            return report

        if (
            accept_edits
            and plan_path is None
            and any(
                kind == "rehashed_broken" for kind in kinds.values()
            )
        ):
            raise PlanRequiredError(
                "re-anchoring BROKEN references "
                "(--rehash --accept-edits) requires a plan: first "
                "run `repair --rehash --accept-edits "
                "--output <plan.json>` as a dry run and review it "
                "(including the diffs), then run `repair --rehash "
                "--accept-edits --yes --plan <plan.json>`. Nothing "
                "was changed."
            )

        if plan_path is None:
            strict = sorted(
                item_id for item_id in updates if item_id in strict_ids
            )
            if strict:
                raise PlanRequiredError(
                    "re-anchoring references that match only after "
                    f"normalization ({', '.join(strict)}) requires "
                    "a plan: first run `repair --rehash --output "
                    "<plan.json>` as a dry run and review it "
                    "(including the diffs), then run `repair "
                    "--rehash --yes --plan <plan.json>`. Nothing "
                    "was changed."
                )

        # Compute the moves-record updates up front, so the journal
        # can record every file's before/after hashes before
        # anything is written.
        effective_updates = dict(updates)
        if resume_hashes and not updates:
            effective_updates = dict(resume_hashes)
        sidecar_payloads: list[tuple[Path, bytes, list[str]]] = []
        if effective_updates:
            for data in collect_sidecars(sidecar_dirs):
                items = data.get("items")
                if not isinstance(items, list):
                    continue
                changed_ids: list[str] = []
                for entry in items:
                    if (
                        isinstance(entry, dict)
                        and entry.get("id") in effective_updates
                    ):
                        raw, norm = effective_updates[
                            str(entry["id"])
                        ]
                        if (
                            entry.get("item_raw_sha256") == raw
                            and entry.get("item_sha256") == norm
                            and entry.get("hash_version") == 2
                        ):
                            # An interrupted rehash may have already updated
                            # this record. Do not append history twice.
                            continue
                        # The previous hashes are not overwritten
                        # silently: every re-anchor appends a
                        # history entry (previous raw/normalized,
                        # new raw/normalized, when, and the reason
                        # category) before the current fields move
                        # to the new values.
                        history = entry.get("rehash_history")
                        if not isinstance(history, list):
                            history = []
                        entry_id = str(entry["id"])
                        history.append(
                            {
                                "previous_raw_sha256": entry.get(
                                    "item_raw_sha256"
                                ),
                                "previous_normalized_sha256": entry.get(
                                    "item_sha256"
                                ),
                                "new_raw_sha256": raw,
                                "new_normalized_sha256": norm,
                                "at": moment.isoformat(),
                                "reason": statuses.get(
                                    entry_id,
                                    "resume"
                                    if entry_id in resume_hashes
                                    else "rehash",
                                ),
                                "original_unavailable": (
                                    entry_id in report.rehash_unverifiable
                                ),
                            }
                        )
                        entry["rehash_history"] = history
                        entry["item_sha256"] = norm
                        entry["item_raw_sha256"] = raw
                        entry["hash_version"] = 2
                        changed_ids.append(entry_id)
                if changed_ids:
                    updated = {
                        key: value
                        for key, value in data.items()
                        if key != "_path"
                    }
                    updated["hash_version"] = 2
                    payload = (
                        json.dumps(
                            updated, ensure_ascii=False, indent=2
                        )
                        + "\n"
                    ).encode("utf-8")
                    sidecar_payloads.append(
                        (data["_path"], payload, changed_ids)
                    )

        # Re-anchored items that no moves record covers get no
        # history entry in a record; their re-anchors are recorded
        # in the dedicated history file next to the memory file
        # (see rehash_history_path), so no re-anchor is silent.
        covered_ids = {
            changed_id
            for _path, _payload, changed in sidecar_payloads
            for changed_id in changed
        }
        uncovered_ids = [
            item_id
            for item_id in effective_updates
            if item_id not in covered_ids
        ]

        if not updates and not sidecar_payloads and not uncovered_ids:
            if (
                not report.rehash_unresolved
                and not report.rehash_needs_accept
                and not report.rehash_refused
            ):
                report.status = "nothing_to_do"
            report.check_results = run_check(config, config_dir)
            return report

        # The journal comes first: it records the memory file and
        # every moves record that will change, with before-hashes
        # and planned after-hashes, plus the re-anchored hashes
        # themselves (so a later run can finish the record updates
        # even if this one stops after the memory replacement).
        journal_entries: dict[str, dict[str, Any]] = {}
        journal: Optional[dict[str, Any]] = None
        new_memory_bytes: Optional[bytes] = None
        if updates:
            lines = memory_text.split("\n")
            for index, line in enumerate(lines):
                match = REF_RE.search(line)
                if not match or match.group(1) not in updates:
                    continue
                raw, norm = updates[match.group(1)]
                comment = (
                    f"<!-- {REF_MARKER} {match.group(1)} hv:2 "
                    f"raw:{raw} norm:{norm} -->"
                )
                lines[index] = _REF_COMMENT_RE.sub(
                    comment, line, count=1
                )
            new_memory_bytes = "\n".join(lines).encode("utf-8")
            memory_entry = {
                "path": str(memory_path),
                "sha256_before": memory_hash,
                "sha256_after_planned": sha256_hex(new_memory_bytes),
                "item_ids": sorted(updates),
                "status": "pending",
            }
            journal_entries[str(memory_path)] = memory_entry
            journal_files = [memory_entry]
        else:
            journal_files = []
        for path, payload, changed_ids in sidecar_payloads:
            entry = {
                "path": str(path),
                "sha256_before": sha256_hex(path.read_bytes()),
                "sha256_after_planned": sha256_hex(payload),
                "item_ids": sorted(changed_ids),
                "status": "pending",
            }
            journal_entries[str(path)] = entry
            journal_files.append(entry)
        journal = {
            "tool": "memory-doctor",
            "kind": "repair-journal",
            "version": PLAN_VERSION,
            "operation": "rehash",
            "operation_id": (
                f"{moment.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-"
                f"{secrets.token_hex(3)}"
            ),
            "started_at": moment.isoformat(),
            "status": "in_progress",
            "memory_file": str(memory_path),
            "files": journal_files,
            "sidecars": [],
            "rehash_hashes": {
                item_id: [raw, norm]
                for item_id, (raw, norm) in effective_updates.items()
            },
            "completed_at": None,
        }
        write_repair_journal(journal_file, journal)
        report.journal_path = str(journal_file)

        done: list[str] = []
        try:
            if updates and new_memory_bytes is not None:
                backup_path = make_backup(
                    memory_path, memory_bytes, config, config_dir, moment
                )
                report.memory_backup_path = str(backup_path)
                atomic_write_bytes(memory_path, new_memory_bytes)
                if memory_path.read_bytes() != new_memory_bytes:
                    raise PartialRepairError(
                        report,
                        "rehash verification failed: the memory "
                        "file does not read back as written; review "
                        "it before doing anything else. The repair "
                        f"journal at {journal_file} records the "
                        "planned state.",
                    )
                journal_entries[str(memory_path)]["status"] = "done"
                write_repair_journal(journal_file, journal)
                done.extend(sorted(updates))
            for path, payload, changed_ids in sidecar_payloads:
                sidecar_backup = make_detail_backup(
                    path, path.read_bytes(), config, config_dir, moment, "pre-repair"
                )
                report.detail_backups.append(str(sidecar_backup))
                atomic_write_private(path, payload)
                report.sidecars_updated.append(str(path))
                journal_entries[str(path)]["status"] = "done"
                write_repair_journal(journal_file, journal)
                done.extend(changed_ids)
            if uncovered_ids:
                reference_lines: dict[str, str] = {}
                for line in memory_text.split("\n"):
                    match = REF_RE.search(line)
                    if match:
                        reference_lines.setdefault(
                            match.group(1), line
                        )
                history_entries = []
                for item_id in uncovered_ids:
                    raw, norm = effective_updates[item_id]
                    reference = references.get(item_id, {})
                    history_entries.append(
                        {
                            "id": item_id,
                            "reference_line": reference_lines.get(
                                item_id
                            ),
                            "previous_raw_sha256": reference.get(
                                "raw"
                            ),
                            "previous_normalized_sha256": reference.get(
                                "norm"
                            ),
                            "previous_sha256": reference.get(
                                "sha256"
                            ),
                            "new_raw_sha256": raw,
                            "new_normalized_sha256": norm,
                            "at": moment.isoformat(),
                            "reason": statuses.get(
                                item_id,
                                "resume"
                                if item_id in resume_hashes
                                else "rehash",
                            ),
                            "original_unavailable": (
                                item_id in report.rehash_unverifiable
                            ),
                        }
                    )
                history_file = rehash_history_path(memory_path)
                append_rehash_history(history_file, history_entries)
                report.rehash_history_path = str(history_file)
                done.extend(uncovered_ids)
        except OSError as exc:
            report.processed = sorted(set(done))
            report.status = "partial_failure"
            raise PartialRepairError(
                report,
                f"rehash stopped partway ({exc}); the repair "
                f"journal at {journal_file} records how far it "
                "got, and re-running repair --rehash reconciles "
                "and finishes the record updates.",
            )
        journal["status"] = "completed"
        journal["completed_at"] = moment.isoformat()
        write_repair_journal(journal_file, journal)
        report.processed = sorted(set(done))
        report.check_results = run_check(config, config_dir)
        return report
    finally:
        if lock is not None:
            lock.release()

def run_unlock(
    config: dict[str, Any],
    config_dir: Path,
    yes: bool,
    force: bool = False,
) -> dict[str, Any]:
    """Show the memory-doctor lock file's contents, and delete it
    with ``yes`` (the unlock command).  This is the explicit manual
    escape hatch for locks that are never recovered automatically
    (a corrupt lock, or one from another host): the operator sees
    exactly what the lock claims before removing it.

    One guard applies even to this manual path: a lock that this
    environment can positively identify as *held by a process that
    is alive right now* -- same host, same environment identifier
    (kind and value), same PID namespace, and the recorded PID
    exists -- is refused with --yes alone (``refused`` in the
    result; the CLI exits with code 3).  The same refusal applies
    when the lock matches this host and environment but its
    owner's state cannot be verified at all (no usable PID, or a
    PID namespace that cannot be compared).  Deleting a live lock
    would silently void the exclusion it exists to provide, so
    that case needs the explicit ``force``: ``unlock --force
    --yes`` is the only way to remove a lock this environment
    believes is held.  Returns a record with the lock's state;
    ``removed`` says whether this call deleted it."""
    memory_path = resolve_path(config["memory_file"], config_dir)
    lock_path = memory_path.parent / ".memory-doctor.lock"
    result: dict[str, Any] = {
        "lock_path": str(lock_path),
        "exists": lock_path.is_file(),
        "removed": False,
        "refused": None,
        "info": None,
        "raw": None,
    }
    if not lock_path.is_file():
        return result
    try:
        content = lock_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        content = ""
    result["raw"] = content
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        result["info"] = {
            "pid": parsed.get("pid"),
            "hostname": parsed.get("hostname"),
            "env": parsed.get("env"),
            "created_at": parsed.get("created_at"),
        }
    if yes and not force:
        refusal = _unlock_refusal(parsed)
        if refusal is not None:
            result["refused"] = refusal
            return result
    if yes:
        try:
            lock_path.unlink()
            result["removed"] = True
        except FileNotFoundError:
            result["exists"] = False
    return result


def _unlock_refusal(parsed: Optional[dict[str, Any]]) -> Optional[str]:
    """Why ``unlock --yes`` must refuse this lock, or None when it
    may be removed.  Only locks that belong to *this* environment
    can be positively identified as live; locks from another host
    or another environment kind, and unreadable locks, name no
    owner this environment could verify, and remain removable
    (their contents are shown before the operator decides)."""
    if not isinstance(parsed, dict):
        return None
    if parsed.get("hostname") != socket.gethostname():
        return None
    recorded_env = parsed.get("env")
    if not recorded_env:
        return (
            "the lock names this host but carries no environment "
            "identifier, so its owner's state cannot be verified"
        )
    r_kind, r_value, r_ns = _parse_env(str(recorded_env))
    c_kind, c_value, c_ns = _parse_env(environment_id())
    if (r_kind, r_value) != (c_kind, c_value):
        return None
    pid = parsed.get("pid")
    if not isinstance(pid, int):
        return (
            "the lock belongs to this environment but records no "
            "usable process ID, so its owner's state cannot be "
            "verified"
        )
    if r_ns is None or c_ns is None or r_ns != c_ns:
        return (
            "the lock belongs to this host and environment, but "
            "its PID namespace cannot be verified from here, so "
            "its owner's state cannot be confirmed"
        )
    alive = _pid_alive(pid)
    if alive is True:
        return (
            f"the lock is held by a running process (pid {pid}) "
            "in this environment"
        )
    if alive is None:
        return (
            f"whether the lock's owner (pid {pid}) is still "
            "running cannot be determined"
        )
    return None


def print_check(results: list[CheckResult]) -> None:
    print(f"Memory Doctor — check (memory-doctor {TOOL_VERSION})")
    for result in results:
        if result.status == "MISSING":
            print(f"{result.status:9} {result.name}: {result.path} (missing)")
        elif result.size_bytes is None:
            print(f"{result.status:9} {result.name} — {result.path}")
        else:
            print(
                f"{result.status:9} {result.name}: {result.size_bytes} bytes "
                f"(budget {result.budget_bytes}, difference "
                f"{result.difference_bytes:+d}) — {result.path}"
            )
    flagged = sum(1 for result in results if result.status != "OK")
    print(f"Summary: {len(results)} checked, {flagged} flagged")


def print_stale(
    candidates: list[StaleCandidate], warnings: list[str]
) -> None:
    print("Memory Doctor — stale candidates")
    for warning in warnings:
        print(f"Warning: {warning}")
    if not candidates:
        print("No conservative stale candidates found.")
        return
    for candidate in candidates:
        preview = re.sub(r"\s+", " ", candidate.item).strip()
        if len(preview) > 180:
            preview = preview[:177] + "…"
        print(
            f"- line {candidate.line_number} [{candidate.section}] {preview}\n"
            f"  Reason: {candidate.reason}"
        )
    print(f"Summary: {len(candidates)} candidate(s); nothing was modified")


def print_apply(report: ApplyReport) -> None:
    print(f"Memory Doctor — apply (status: {report.status})")
    if report.status == "nothing_to_do":
        print(
            f"Within budget ({report.size_before} / {report.budget} bytes); "
            "nothing to apply."
        )
        return
    if report.status == "no_candidates":
        print(
            f"Over budget ({report.size_before} / {report.budget} bytes) "
            "but no movable items remain (everything is protected or "
            "already moved); nothing was applied."
        )
        return
    moves = report.applied if report.applied else report.planned
    if report.status == "dry-run":
        print("Dry run: nothing was written. Planned moves:")
    if report.backup_path:
        print(f"Backup: {report.backup_path}")
    print(f"Detail file: {report.detail_path}")
    for move in moves:
        print(
            f"- move [{move.section}] line {move.line_number} "
            f"({move.item_id}): {move.original_bytes} -> "
            f"{move.replacement_bytes} bytes"
        )
    for skip in report.skipped:
        print(
            f"- skipped [{skip.section}] line {skip.line_number}: {skip.reason}"
        )
    saved = (report.size_before or 0) - (report.size_after or 0)
    print(
        f"Size: {report.size_before} -> {report.size_after} bytes "
        f"(saved {saved}, budget {report.budget})"
    )


def print_restore(report: RestoreReport) -> None:
    print("Memory Doctor — restore")
    if report.status == "dry-run":
        print("Dry run: nothing was written.")
    for warning in report.warnings:
        print(f"Warning: {warning}")
    if report.diff_summary is not None:
        summary = report.diff_summary
        if report.status == "dry-run":
            print("Would be overwritten by this restore:")
        else:
            print("Overwritten by this forced restore:")
        print(
            f"  lines: {summary['lines_current']} -> "
            f"{summary['lines_restored']} "
            f"({summary['lines_only_in_current']} line(s) only in the "
            f"current file, {summary['lines_only_in_restored']} only "
            "in the backup)"
        )
        for title in summary["sections_only_in_current"]:
            print(f"  section only in the current file: {title}")
        for title in summary["sections_only_in_restored"]:
            print(f"  section only in the backup: {title}")
        if summary.get("items_only_in_current") is not None:
            print(
                f"  items only in the current file: "
                f"{summary['items_only_in_current']}; only in the "
                f"backup: {summary['items_only_in_restored']}"
            )
    if report.diff_text:
        print("Diff (current -> backup):")
        print(report.diff_text)
    if report.diff_digest:
        print(f"Diff digest: {report.diff_digest}")
        if report.status == "dry-run" and report.forced:
            print(
                "To execute this forced restore, re-run with "
                f"--force --yes --confirm-diff {report.diff_digest}"
            )
    print(
        f"{'Would restore' if report.status == 'dry-run' else 'Restored'}: "
        f"{report.memory_path}"
    )
    print(f"From backup: {report.restored_from}")
    if report.pre_restore_backup_path:
        print(f"Pre-restore backup: {report.pre_restore_backup_path}")
    if report.detail_path:
        if report.clean_details:
            print(
                f"Detail file: {report.detail_path} "
                f"(removed {len(report.removed_item_ids)} moved block(s))"
            )
        else:
            print(
                f"Detail file: {report.detail_path} "
                "(moved blocks left in place; cleaning is opt-in via "
                "--clean-details)"
            )


def print_repair(report: RepairReport) -> None:
    print(f"Memory Doctor — repair (status: {report.status})")
    if report.status == "dry-run":
        print("Dry run: nothing was written.")
    if report.status == "nothing_to_do":
        print("Nothing to clean up.")
    if report.status == "partial_failure":
        print("Repair stopped partway; see processed/pending below.")
    for item_id in report.journal_processed:
        print(f"- previous repair journal: already processed: {item_id}")
    for item_id in report.journal_pending:
        print(f"- previous repair journal: still pending: {item_id}")
    for path in report.journal_unknown:
        print(
            f"- previous repair journal: state unknown, reconcile by "
            f"hand: {path}"
        )
    for item_id in report.resolved_unapplied:
        print(f"- resolved interrupted record: {item_id}")
    for item_id in report.rehashed:
        print(f"- re-anchored reference hash: {item_id}")
    for item_id in report.rehash_needs_accept:
        print(
            f"- BROKEN reference left alone (re-anchoring it takes "
            f"the current detail text as truth; use --rehash "
            f"--accept-edits to review it): {item_id}"
        )
    for item_id in report.rehash_refused:
        print(
            f"- BROKEN reference refused (the original full text "
            f"is unavailable, or the current text is shorter than "
            f"the original and --force was not given): {item_id}"
        )
    for item_id in report.rehash_unverifiable:
        print(
            f"- BROKEN reference re-anchored without the original "
            f"full text (--accept-edits --force): the current text "
            f"was taken as truth and could not be compared against "
            f"the original: {item_id}"
        )
    for item_id, diff in sorted(report.rehash_diffs.items()):
        print(f"Diff for {item_id} (original -> current detail block):")
        print(diff)
    for item_id in report.rehash_unresolved:
        print(
            f"- reference could not be re-anchored (block missing): "
            f"{item_id}"
        )
    for line in report.journal_close_details:
        print(f"- journal close: {line}")
    if report.journal_closed:
        print("- repair journal closed by hand (files accepted as-is)")
    if report.journal_audit_path:
        print(
            "- CLOSED_UNRESOLVED acceptance recorded in the "
            f"journal audit: {report.journal_audit_path}"
        )
    for item_id in report.unarchived:
        print(f"- unarchived orphan block back into its detail file: {item_id}")
    if report.memory_backup_path:
        print(f"Memory backup: {report.memory_backup_path}")
    for item_id in report.purged_orphans:
        print(
            f"- purge orphaned detail block (another exact copy "
            f"confirmed): {item_id}"
        )
    for item_id in report.archived_orphans:
        print(
            f"- archive orphaned detail block (held in the "
            f"archive, not resolved): {item_id}"
        )
    if report.archived_file:
        print(f"Orphan archive: {report.archived_file}")
    for item_id in report.removed_duplicates:
        print(f"- remove duplicated detail block: {item_id}")
    for item_id in report.removed_unapplied:
        print(
            f"- remove detail block from an interrupted apply (full "
            f"text is in the memory file): {item_id}"
        )
    for item_id in report.kept_orphans:
        print(f"- orphaned detail block kept: {item_id}")
    if report.orphans:
        print(
            "Note: orphaned blocks are kept by default -- an orphan "
            "may be the only copy of its text. To bring one back, "
            "copy its full text from the detail file into the memory "
            "file by hand. To delete only those orphans whose text "
            "provably survives in another exact copy, re-run repair "
            "with --purge-orphans; to move them out of the detail "
            "files without deleting them, use --archive-orphans."
        )
    if report.plan_path:
        print(f"Repair plan written: {report.plan_path}")
    for item_id in report.unresolved:
        print(f"- unresolved (left alone): {item_id}")
    if report.status == "partial_failure":
        print(f"Processed: {', '.join(report.processed) or '(none)'}")
        print(f"Pending: {', '.join(report.pending) or '(none)'}")
    for backup in report.detail_backups:
        print(f"Detail backup: {backup}")
    for sidecar in report.sidecars_updated:
        print(f"Moves record completed: {sidecar}")


def apply_payload(report: ApplyReport) -> dict[str, Any]:
    return {
        "version": PLAN_VERSION,
        "status": report.status,
        "changed": report.changed,
        "committed": report.committed,
        "check_status": report.check_status,
        "memory_path": report.memory_path,
        "detail_path": report.detail_path,
        "backup_path": report.backup_path,
        "planned": [asdict(move) for move in report.planned],
        "applied": [asdict(move) for move in report.applied],
        "skipped": [asdict(skip) for skip in report.skipped],
        "size_before": report.size_before,
        "size_after": report.size_after,
        "budget": report.budget,
        "check_results": [asdict(result) for result in report.check_results],
    }


def restore_payload(report: RestoreReport) -> dict[str, Any]:
    payload = asdict(report)
    payload["version"] = PLAN_VERSION
    return payload


def repair_payload(report: RepairReport) -> dict[str, Any]:
    payload = asdict(report)
    payload["version"] = PLAN_VERSION
    return payload


def parse_today(value: Optional[str]) -> date:
    if value is None:
        return date.today()
    return datetime.strptime(value, "%Y-%m-%d").date()


# ---------------------------------------------------------------------
# update-check: the only network path in this tool.
#
# Everything in this section exists solely for the update-check
# command.  No other command calls any of it, and the two functions
# that open a connection (fetch_latest_release and download_bytes)
# import urllib locally so the separation stays auditable: the rest
# of the program never touches the network.


def parse_version(text: str) -> tuple[int, ...]:
    """Parse "1.2.0" or "v1.2.0" into a tuple of ints.

    Raises ValueError for anything that is not dot-separated
    numbers."""
    cleaned = str(text).strip()
    if cleaned.startswith(("v", "V")):
        cleaned = cleaned[1:]
    parts = cleaned.split(".")
    if not parts or any(not part.isdigit() for part in parts):
        raise ValueError(f"not a version number: {text!r}")
    return tuple(int(part) for part in parts)


def version_is_newer(candidate: str, current: str) -> bool:
    """True when ``candidate`` is a strictly newer version than
    ``current``.  Missing components count as 0 ("1.2" == "1.2.0")."""
    new = parse_version(candidate)
    old = parse_version(current)
    width = max(len(new), len(old))
    new += (0,) * (width - len(new))
    old += (0,) * (width - len(old))
    return new > old


def fetch_latest_release() -> dict[str, Any]:
    """GET the latest-release record from the GitHub API.

    One of the only two network calls in this program (see the
    section header); used solely by update-check."""
    import urllib.request

    request = urllib.request.Request(
        LATEST_RELEASE_API_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"memory-doctor/{TOOL_VERSION}",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))


def download_bytes(url: str) -> bytes:
    """GET ``url`` and return the response body.  The second of the
    only two network calls in this program; used solely by
    update-check in "auto" mode."""
    import urllib.request

    request = urllib.request.Request(
        url, headers={"User-Agent": f"memory-doctor/{TOOL_VERSION}"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def release_script_url(release: dict[str, Any]) -> str:
    """Where to download memory_doctor.py for a release: the
    release's own asset when one is attached, otherwise the raw file
    at the release tag."""
    for asset in release.get("assets") or []:
        if asset.get("name") == "memory_doctor.py" and asset.get(
            "browser_download_url"
        ):
            return str(asset["browser_download_url"])
    tag = str(release.get("tag_name") or "")
    return (
        f"https://raw.githubusercontent.com/{UPDATE_REPO}/{tag}"
        "/memory_doctor.py"
    )


def extract_tool_version(source: str) -> Optional[str]:
    """The TOOL_VERSION a downloaded memory_doctor.py declares, or
    None when it declares none."""
    match = TOOL_VERSION_RE.search(source)
    return match.group(1) if match else None


def run_update_check(
    config: dict[str, Any],
    *,
    fetch_latest: Any = None,
    download: Any = None,
    target_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Run the update check and return a report dictionary.

    ``fetch_latest`` and ``download`` are the network seams: tests
    pass stubs, so the test suite never touches the network.  The
    report's "status" is one of "disabled" (mode off; nothing was
    fetched), "up_to_date", "update_available" (notify mode),
    "updated" (auto mode; the file was replaced), "aborted" (auto
    mode; the download failed verification and nothing was changed),
    or "error" (the release information could not be fetched or
    parsed, or the download itself failed).

    In auto mode the replacement happens only after every check
    passes: the download must decode as UTF-8, compile as Python,
    and declare a TOOL_VERSION equal to the latest release version.
    The current file is then copied to
    ``memory_doctor.py.bak-<old version>`` next to itself before the
    new file is written atomically.  Any failure before that point
    leaves the installed file untouched."""
    mode = update_mode(config)
    report: dict[str, Any] = {"tool_version": TOOL_VERSION, "mode": mode}
    if mode == "off":
        report["status"] = "disabled"
        report["message"] = (
            'update.mode is "off": no update check was performed '
            "and nothing was fetched."
        )
        return report

    fetch = fetch_latest if fetch_latest is not None else fetch_latest_release
    try:
        release = fetch()
    except Exception as exc:  # network failure is a report, not a crash
        report["status"] = "error"
        report["message"] = (
            f"could not fetch the latest release information: {exc}"
        )
        return report
    tag = str(release.get("tag_name") or "")
    try:
        latest = ".".join(str(part) for part in parse_version(tag))
    except ValueError:
        report["status"] = "error"
        report["message"] = (
            f"could not parse the latest release tag: {tag!r}"
        )
        return report
    report["latest_version"] = latest
    report["release_url"] = str(
        release.get("html_url")
        or f"https://github.com/{UPDATE_REPO}/releases/tag/{tag}"
    )
    if not version_is_newer(latest, TOOL_VERSION):
        report["status"] = "up_to_date"
        report["message"] = (
            f"memory-doctor {TOOL_VERSION} is the latest release."
        )
        return report
    if mode == "notify":
        report["status"] = "update_available"
        report["message"] = (
            f"memory-doctor {latest} is available "
            f"(installed: {TOOL_VERSION}). Nothing was downloaded "
            "or changed; see the release page to update."
        )
        return report

    # mode == "auto": download, verify, back up, then replace.
    get = download if download is not None else download_bytes
    url = release_script_url(release)
    report["download_url"] = url
    try:
        data = get(url)
    except Exception as exc:  # a failed download changes nothing
        report["status"] = "error"
        report["message"] = f"could not download {url}: {exc}"
        return report
    try:
        source = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        report["status"] = "aborted"
        report["message"] = (
            f"the downloaded file is not valid UTF-8 ({exc}); "
            "nothing was changed."
        )
        return report
    try:
        compile(source, "memory_doctor.py", "exec")
    except SyntaxError as exc:
        report["status"] = "aborted"
        report["message"] = (
            f"the downloaded file failed the Python syntax check "
            f"({exc}); nothing was changed."
        )
        return report
    declared = extract_tool_version(source)
    if declared != latest:
        report["status"] = "aborted"
        report["message"] = (
            f"the downloaded file declares TOOL_VERSION {declared!r} "
            f"but the latest release is {latest}; refusing to "
            "install it. Nothing was changed."
        )
        return report
    target = (
        Path(target_path)
        if target_path is not None
        else Path(__file__).resolve()
    )
    backup = target.with_name(f"{target.name}.bak-{TOOL_VERSION}")
    current = target.read_bytes() if target.exists() else b""
    atomic_write_bytes(backup, current)
    atomic_write_bytes(target, data)
    report["status"] = "updated"
    report["backup_path"] = str(backup)
    report["installed_sha256"] = sha256_hex(data)
    report["message"] = (
        f"updated memory-doctor {TOOL_VERSION} -> {latest}. "
        f"The previous file was kept at {backup}."
    )
    return report


def print_update_check(report: dict[str, Any]) -> None:
    print("Memory Doctor — update-check")
    print(f"Installed version: {report['tool_version']}")
    print(f"Update mode: {report['mode']}")
    if report.get("latest_version"):
        print(f"Latest release: {report['latest_version']}")
    if report.get("release_url"):
        print(f"Release page: {report['release_url']}")
    if report.get("backup_path"):
        print(f"Backup of the previous file: {report['backup_path']}")
    print(str(report.get("message", "")))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="memory-doctor",
        description="Inspect file-based agent memory and move overflow detail out of it.",
    )
    parser.add_argument("--config", type=Path, help="path to config JSON")
    parser.add_argument(
        "--version",
        action="version",
        version=f"memory-doctor {TOOL_VERSION}",
    )
    parser.add_argument(
        "--today",
        help="override today's date for stale/overflow-plan (YYYY-MM-DD)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="check configured file sizes")
    check_parser.add_argument("--json", action="store_true", help="emit JSON")

    stale_parser = subparsers.add_parser(
        "stale", help="list conservative stale candidates"
    )
    stale_parser.add_argument("--json", action="store_true", help="emit JSON")

    plan_parser = subparsers.add_parser(
        "overflow-plan",
        help="write a JSON overflow plan (changes nothing)",
    )
    plan_parser.add_argument(
        "--output",
        help="plan path, or '-' for stdout; defaults to the configured output",
    )

    apply_parser = subparsers.add_parser(
        "apply",
        help="perform the moves named by a plan file (dry-run unless --yes)",
    )
    apply_parser.add_argument(
        "--plan", type=Path, required=True, help="plan JSON from overflow-plan"
    )
    apply_parser.add_argument(
        "--yes",
        action="store_true",
        help="actually write (without this flag, apply is a dry run)",
    )
    apply_parser.add_argument("--json", action="store_true", help="emit JSON")

    restore_parser = subparsers.add_parser(
        "restore",
        help="restore the memory file from an apply backup (the detail "
        "file is left unchanged unless --clean-details is given); "
        "dry-run unless --yes",
    )
    restore_parser.add_argument(
        "--backup", type=Path, required=True, help="backup file created by apply"
    )
    restore_parser.add_argument(
        "--yes",
        action="store_true",
        help="actually write (without this flag, restore is a dry run)",
    )
    restore_parser.add_argument(
        "--force",
        action="store_true",
        help="restore even when the memory file was edited after the "
        "apply (only takes effect together with --yes)",
    )
    restore_parser.add_argument(
        "--clean-details",
        action="store_true",
        help="also remove the moved blocks from the detail file "
        "(only blocks nothing else references)",
    )
    restore_parser.add_argument(
        "--show-diff",
        action="store_true",
        help="also print the full unified diff between the current "
        "memory file and the backup",
    )
    restore_parser.add_argument(
        "--confirm-diff",
        type=str,
        default=None,
        help="the diff digest shown by a dry run (or --show-diff); "
        "required together with --force --yes, so only the exact "
        "reviewed diff can execute",
    )
    restore_parser.add_argument("--json", action="store_true", help="emit JSON")

    repair_parser = subparsers.add_parser(
        "repair",
        help="clean up integrity leftovers (interrupted records and "
        "duplicated detail blocks; orphaned blocks are kept unless "
        "--purge-orphans or --archive-orphans is given); dry-run "
        "unless --yes",
    )
    repair_parser.add_argument(
        "--yes",
        action="store_true",
        help="actually write (without this flag, repair is a dry run)",
    )
    repair_parser.add_argument(
        "--purge-orphans",
        action="store_true",
        help="also delete orphaned detail blocks, but only those "
        "whose full text provably survives in another exact copy",
    )
    repair_parser.add_argument(
        "--archive-orphans",
        action="store_true",
        help="move orphaned detail blocks into an archive file in "
        "the backup directory and remove them from the detail "
        "files (only together with --yes; never deletes text)",
    )
    repair_parser.add_argument(
        "--rehash",
        action="store_true",
        help="re-anchor references whose recorded hashes no longer "
        "match their detail blocks; an exclusive mode (no other "
        "repair work runs with it); dry-run unless --yes",
    )
    repair_parser.add_argument(
        "--accept-edits",
        action="store_true",
        help="with --rehash: also re-anchor BROKEN references, "
        "taking the detail blocks' current text as the truth "
        "(the diff against the original text is shown first; "
        "requires a plan together with --yes)",
    )
    repair_parser.add_argument(
        "--force",
        action="store_true",
        help="with --rehash --accept-edits: allow re-anchoring a "
        "BROKEN reference whose current text is shorter than the "
        "original (normally refused as a suspected truncation)",
    )
    repair_parser.add_argument(
        "--close-journal",
        action="store_true",
        help="show the unfinished repair journal's unknown files "
        "and, with --yes, back them up and close the journal by "
        "hand (the explicit exit when a journal cannot be "
        "reconciled automatically)",
    )
    repair_parser.add_argument(
        "--list-archived",
        action="store_true",
        help="list the orphan blocks held in the archive "
        "(--archive-orphans) and exit",
    )
    repair_parser.add_argument(
        "--unarchive",
        metavar="ITEM_ID",
        help="bring one archived orphan block back into the "
        "detail file it came from; dry-run unless --yes",
    )
    repair_parser.add_argument(
        "--output",
        type=Path,
        help="in a dry run, also write a repair plan JSON pinning "
        "the target files and blocks",
    )
    repair_parser.add_argument(
        "--plan",
        type=Path,
        help="execute exactly the repair plan written by an earlier "
        "dry run (requires --yes; aborts if anything changed)",
    )
    repair_parser.add_argument("--json", action="store_true", help="emit JSON")

    unlock_parser = subparsers.add_parser(
        "unlock",
        help="show the lock file's contents; with --yes, delete it "
        "(the manual escape hatch for locks that are never "
        "recovered automatically). A lock positively held by a "
        "running process in this environment is refused; "
        "--force --yes is the only way to remove it",
    )
    unlock_parser.add_argument(
        "--yes",
        action="store_true",
        help="actually delete the lock file (without this flag, "
        "unlock only shows its contents)",
    )
    unlock_parser.add_argument(
        "--force",
        action="store_true",
        help="delete the lock even when it is held by a running "
        "process in this environment (only together with --yes)",
    )
    unlock_parser.add_argument("--json", action="store_true", help="emit JSON")

    update_parser = subparsers.add_parser(
        "update-check",
        help="check GitHub for a newer memory-doctor release (the "
        "only command that uses the network). What happens then "
        "follows update.mode: \"off\" does not check, \"notify\" "
        "(default) only reports, \"auto\" downloads and installs "
        "after verification and a backup",
    )
    update_parser.add_argument("--json", action="store_true", help="emit JSON")
    return parser


APPLY_EXIT_CODES = {
    "success": EXIT_OK,
    "nothing_to_do": EXIT_OK,
    "dry-run": EXIT_OK,
    "partial": EXIT_WARNING,
    "no_candidates": EXIT_WARNING,
}


def guarded_plan_output_paths(
    config: dict[str, Any], config_dir: Path
) -> set[Path]:
    """Paths a plan file must never overwrite: the memory file, every
    configured check target, and the existing daily logs."""
    guarded: set[Path] = set()
    memory_path = resolve_path(config["memory_file"], config_dir)
    guarded.add(memory_path.resolve())
    for entry in config.get("files", []):
        guarded.add(resolve_path(entry["path"], config_dir).resolve())
    daily = config.get("daily_logs", {})
    if daily.get("directory"):
        directory = resolve_path(daily["directory"], config_dir)
        pattern = str(daily.get("glob", "*.md"))
        if directory.is_dir():
            for path in directory.glob(pattern):
                guarded.add(path.resolve())
    return guarded


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config, config_dir, config_path = load_config(args.config)
        today = parse_today(args.today)

        if args.command == "check":
            results = run_check(config, config_dir)
            if args.json:
                payload = {
                    "version": PLAN_VERSION,
                    "tool_version": TOOL_VERSION,
                    "config": str(config_path),
                    "results": [
                        asdict(result)
                        for result in results
                        if result.status != "NOTICE"
                    ],
                    "notices": [
                        asdict(result)
                        for result in results
                        if result.status == "NOTICE"
                    ],
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print_check(results)
            return check_exit_code(results)

        if args.command == "update-check":
            report = run_update_check(config)
            if args.json:
                payload = {
                    "version": PLAN_VERSION,
                    "tool_version": TOOL_VERSION,
                    **report,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print_update_check(report)
            if report["status"] == "error":
                return EXIT_ERROR
            if report["status"] == "aborted":
                return EXIT_ABORTED
            return EXIT_OK

        if args.command == "apply":
            try:
                report = run_apply(
                    config, config_dir, args.plan, yes=args.yes
                )
            except PartialApplyError as exc:
                if args.json:
                    payload = apply_payload(exc.report)
                    payload["error"] = str(exc)
                    payload["phase"] = exc.phase
                    print(json.dumps(payload, ensure_ascii=False, indent=2))
                else:
                    print_apply(exc.report)
                    print(
                        f"error: {exc} (phase: {exc.phase})",
                        file=sys.stderr,
                    )
                return EXIT_PARTIAL_FAILURE
            except OSError as exc:
                # A detail block whose content differs from the plan
                # (append_to_detail reports it as "BROKEN: ...") is
                # an abort -- nothing was changed -- not a runtime
                # error: exit code 3.
                if not str(exc).startswith(("BROKEN", "detail block(s)")):
                    raise
                if args.json:
                    print(
                        json.dumps(
                            {
                                "version": PLAN_VERSION,
                                "status": "aborted",
                                "error": str(exc),
                            },
                            ensure_ascii=False,
                            indent=2,
                        )
                    )
                else:
                    print(f"aborted: {exc}", file=sys.stderr)
                return EXIT_ABORTED
            if args.json:
                print(
                    json.dumps(
                        apply_payload(report), ensure_ascii=False, indent=2
                    )
                )
            else:
                print_apply(report)
                if report.check_results:
                    print_check(report.check_results)
            if any(
                result.status in INTEGRITY_STATUSES
                for result in report.check_results
            ):
                return EXIT_INTEGRITY
            return APPLY_EXIT_CODES.get(report.status, EXIT_ERROR)

        if args.command == "restore":
            try:
                report = run_restore(
                    config,
                    config_dir,
                    args.backup,
                    force=args.force,
                    clean_details=args.clean_details,
                    yes=args.yes,
                    show_diff=args.show_diff,
                    confirm_diff=args.confirm_diff,
                )
            except RestoreConflictError as exc:
                if args.json:
                    print(
                        json.dumps(
                            {
                                "version": PLAN_VERSION,
                                "status": "conflict",
                                "error": str(exc),
                            },
                            ensure_ascii=False,
                            indent=2,
                        )
                    )
                else:
                    print(f"restore refused: {exc}", file=sys.stderr)
                return EXIT_CONFLICT
            except PartialRestoreError as exc:
                if args.json:
                    payload = restore_payload(exc.report)
                    payload["status"] = "partial_failure"
                    payload["error"] = str(exc)
                    print(json.dumps(payload, ensure_ascii=False, indent=2))
                else:
                    print_restore(exc.report)
                    print(f"error: {exc}", file=sys.stderr)
                return EXIT_PARTIAL_FAILURE
            if args.json:
                print(
                    json.dumps(
                        restore_payload(report), ensure_ascii=False, indent=2
                    )
                )
            else:
                print_restore(report)
                if report.check_results:
                    print_check(report.check_results)
            if report.status == "dry-run":
                return EXIT_OK
            if any(
                result.status in INTEGRITY_STATUSES
                for result in report.check_results
            ):
                return EXIT_INTEGRITY
            return EXIT_OK

        if args.command == "unlock":
            result = run_unlock(
                config, config_dir, yes=args.yes, force=args.force
            )
            if args.json:
                payload = {"version": PLAN_VERSION, **result}
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(f"Lock file: {result['lock_path']}")
                if not result["exists"]:
                    print("No lock file exists; nothing to do.")
                else:
                    info = result["info"]
                    if info is not None:
                        print(f"  pid: {info['pid']}")
                        print(f"  hostname: {info['hostname']}")
                        print(f"  environment: {info['env']}")
                        print(f"  created_at: {info['created_at']}")
                    else:
                        print(
                            "  (contents are not readable lock JSON; "
                            "raw contents follow)"
                        )
                        print(f"  {result['raw']!r}")
                    if result["removed"]:
                        print("Lock file removed.")
                    elif result["refused"]:
                        print(
                            f"Refused: {result['refused']}. "
                            "If you are certain the lock must go, "
                            "re-run with unlock --force --yes."
                        )
                    elif args.yes:
                        print("Lock file could not be removed.")
                    else:
                        print(
                            "Not removed. Re-run unlock with --yes "
                            "to delete it."
                        )
            if result["refused"]:
                return EXIT_ABORTED
            return EXIT_OK

        if args.command == "repair":
            if args.plan is not None and not args.yes:
                print(
                    "error: repair --plan requires --yes (a plan is "
                    "executed, not previewed); run repair without "
                    "--plan for a dry run",
                    file=sys.stderr,
                )
                return EXIT_ERROR
            if args.output is not None and args.yes:
                print(
                    "error: repair --output writes a plan during a "
                    "dry run; it cannot be combined with --yes",
                    file=sys.stderr,
                )
                return EXIT_ERROR
            special_modes = sum(
                bool(flag)
                for flag in (
                    args.rehash,
                    args.close_journal,
                    args.list_archived,
                    args.unarchive,
                )
            )
            if special_modes > 1:
                print(
                    "error: --rehash, --close-journal, "
                    "--list-archived, and --unarchive are exclusive "
                    "modes; combine at most one of them per run",
                    file=sys.stderr,
                )
                return EXIT_ERROR
            if args.rehash and (args.purge_orphans or args.archive_orphans):
                print(
                    "error: --rehash is an exclusive mode and "
                    "cannot be combined with --purge-orphans or "
                    "--archive-orphans",
                    file=sys.stderr,
                )
                return EXIT_ERROR
            if special_modes and (
                args.plan is not None or args.output is not None
            ) and not args.rehash:
                print(
                    "error: --plan and --output belong to the "
                    "standard repair and --rehash flows only",
                    file=sys.stderr,
                )
                return EXIT_ERROR
            if args.list_archived:
                entries = run_list_archived(config, config_dir)
                if args.json:
                    print(
                        json.dumps(
                            {
                                "version": PLAN_VERSION,
                                "archived": entries,
                            },
                            ensure_ascii=False,
                            indent=2,
                        )
                    )
                else:
                    print("Memory Doctor — archived orphan blocks")
                    if not entries:
                        print("No archived orphan blocks.")
                    for entry in entries:
                        print(
                            f"- {entry['id']}: from "
                            f"{entry.get('source_file')} "
                            f"(archived {entry.get('archived_at')}, "
                            f"present: {entry['present']})"
                        )
                return EXIT_OK
            try:
                if args.close_journal:
                    report = run_close_journal(
                        config, config_dir, yes=args.yes
                    )
                elif args.unarchive:
                    report = run_unarchive(
                        config,
                        config_dir,
                        args.unarchive,
                        yes=args.yes,
                    )
                elif args.rehash:
                    report = run_rehash(
                        config,
                        config_dir,
                        yes=args.yes,
                        accept_edits=args.accept_edits,
                        force=args.force,
                        plan_path=args.plan,
                        output_path=args.output,
                    )
                else:
                    report = run_repair(
                        config,
                        config_dir,
                        yes=args.yes,
                        purge_orphans=args.purge_orphans,
                        archive_orphans=args.archive_orphans,
                        plan_path=args.plan,
                        output_path=args.output,
                    )
            except PlanRequiredError as exc:
                if args.json:
                    print(
                        json.dumps(
                            {
                                "version": PLAN_VERSION,
                                "status": "plan_required",
                                "error": str(exc),
                            },
                            ensure_ascii=False,
                            indent=2,
                        )
                    )
                else:
                    print(f"error: {exc}", file=sys.stderr)
                return EXIT_ERROR
            except PartialRepairError as exc:
                if args.json:
                    payload = repair_payload(exc.report)
                    payload["status"] = "partial_failure"
                    payload["error"] = str(exc)
                    print(
                        json.dumps(payload, ensure_ascii=False, indent=2)
                    )
                else:
                    print_repair(exc.report)
                    print(f"error: {exc}", file=sys.stderr)
                return EXIT_PARTIAL_FAILURE
            if args.json:
                print(
                    json.dumps(
                        repair_payload(report), ensure_ascii=False, indent=2
                    )
                )
            else:
                print_repair(report)
                if report.check_results:
                    print_check(report.check_results)
            if args.unarchive and not report.unarchived:
                return EXIT_ERROR
            if any(
                result.status in INTEGRITY_STATUSES
                for result in report.check_results
            ):
                return EXIT_INTEGRITY
            return EXIT_OK

        memory_path = resolve_path(config["memory_file"], config_dir)
        if not memory_path.is_file():
            print(f"error: memory file not found: {memory_path}", file=sys.stderr)
            return EXIT_ERROR
        text = memory_path.read_text(encoding="utf-8")

        if args.command == "stale":
            candidates, warnings = run_stale(text, config, today)
            if args.json:
                payload = {
                    "version": PLAN_VERSION,
                    "date": today.isoformat(),
                    "source": str(memory_path),
                    "warnings": warnings,
                    "candidates": [asdict(candidate) for candidate in candidates],
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print_stale(candidates, warnings)
            return EXIT_OK

        if args.command == "overflow-plan":
            plan_text, plan = build_overflow_plan(
                text, config, config_dir, today
            )
            projected = int(plan["projected_size_bytes"])
            budget = int(plan["budget_bytes"])
            if args.output == "-":
                print(plan_text, end="")
            else:
                if args.output:
                    output_path = resolve_path(args.output, config_dir)
                else:
                    output_template = str(
                        config.get("overflow_plan", {}).get(
                            "output", "reports/overflow-plan-{date}.json"
                        )
                    )
                    output_path = resolve_path(
                        output_template.format(date=today.isoformat()), config_dir
                    )
                if output_path.resolve() in guarded_plan_output_paths(
                    config, config_dir
                ):
                    print(
                        "error: the plan output path resolves to a memory "
                        f"or log file ({output_path}); refusing to "
                        "overwrite it",
                        file=sys.stderr,
                    )
                    return EXIT_ERROR
                output_path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_private(output_path, plan_text.encode("utf-8"))
                print(f"Overflow plan written: {output_path}")
                print(
                    f"Items selected: {len(plan['items'])}; projected "
                    f"MEMORY.md size after moves: {projected} bytes "
                    f"(budget {budget})"
                )
                for entry in plan["items"]:
                    print(
                        f"- [{entry['section']}] line "
                        f"{entry['line_number']} {entry['title']}: "
                        f"{entry.get('selection_reason', '')}"
                    )
                for warning in plan["warnings"]:
                    print(f"Warning: {warning}")
            return EXIT_OK if projected <= budget else EXIT_WARNING

        parser.error(f"unknown command: {args.command}")
        return EXIT_ERROR
    except (AbortError, ProtectedSectionError) as exc:
        # ProtectedSectionError (a protected-section name that
        # matches no heading) is an abort -- nothing was changed --
        # so it shares exit code 3 with AbortError, not the runtime
        # error code 2.
        if getattr(args, "command", None) in {
            "apply",
            "restore",
            "repair",
        } and getattr(args, "json", False):
            print(
                json.dumps(
                    {
                        "version": PLAN_VERSION,
                        "status": "aborted",
                        "error": str(exc),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(f"aborted: {exc}", file=sys.stderr)
        return EXIT_ABORTED
    except (
        FileNotFoundError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        UnicodeError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
