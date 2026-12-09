"""DARM Broker (DARM Guard v0.5, stage 1). Implements darm-monitor's B1 model.

The agent sends proposals: {"tool": str, "args": [[key, value], ...]}.
Nothing else is accepted. There is no provenance field, and a proposal
carrying extra fields is refused, not ignored (P-integrity). The broker
assigns provenance from a registry the principal controls, builds ONE
canonical invocation, asks the kernel, and executes that same frozen
invocation only if admitted (A1). Every decision goes to a hash-chained
audit log together with the invocation's hash.

Not proved: this Python file (B1 is the specification; correspondence is
tested, not proved), the filesystem, and complete mediation (A2), which
depends on how the broker is deployed.

Domain rule (outside B1, fail-closed): path arguments must already be in
normal form. Kernel prefix rules compare strings, so "/workspace/../etc"
would pass a "/workspace/" prefix. The broker rejects such values before
the kernel sees them, and re-checks the real path before touching disk.
"""
from __future__ import annotations

import hashlib
import hmac
from .attest import KeyRing
import json
import os
import re
import socket
import socketserver
import ctypes
import fcntl
import struct
import stat
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import List, Optional, Tuple

from .kernel import KernelClient
from . import http_get

PATH_KEYS = ("path", "destination")
URL_KEYS = ("url",)          # http_get: refused before the decision unless in URL normal form
LOGICAL_ROOT = "/workspace/"


def _fsync_dir(path: str) -> None:
    """Durably persist the directory entry containing path."""
    fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class BrokerConfig:
    policy: dict                    # kernel JSON policy
    credential_tools: Tuple[str, ...]
    registry: frozenset             # values the principal registered
    workspace: str                  # real directory behind /workspace/
    issued_at: Optional[datetime] = None   # credential lifetime start
    ttl_seconds: Optional[float] = None    # credential lifetime length
    patterns: Tuple[str, ...] = ()         # registry prefixes: values yield 'derived'
    read_requires_attestation: bool = False  # E33: refuse reads not attributed to a broker write
    vouched_manifest: Optional[str] = None   # E33b: principal-held (path, sha256) pairs
    http: Optional[dict] = None              # http_get: credentials, allowed private hosts, CA file, limits
    # registry lines naming a tool ("read_file /workspace/notes.txt") vouch for that tool only:
    # ((tool, values, patterns), ...); untagged lines (registry, patterns) vouch for every tool
    tool_registry: Tuple = ()

    def registry_for(self, tool):
        """The values and patterns vouched for `tool`: untagged lines, plus lines naming it."""
        values, pats = set(self.registry), list(self.patterns)
        for t, vs, ps in self.tool_registry:
            if t == tool:
                values |= set(vs)
                pats += list(ps)
        return frozenset(values), tuple(pats)

    @staticmethod
    def load(config_path: str, registry_path: str) -> "BrokerConfig":
        cfg = json.load(open(config_path))
        lines = [line.strip() for line in open(registry_path) if line.strip()]
        lines, tagged = _split_registry(lines, cfg["policy"])
        reg = [l for l in lines if not l.endswith("*")]
        pats = tuple(l[:-1] for l in lines if l.endswith("*"))
        _check_prefixes(cfg["policy"], pats + tuple(p for _, _, ps in tagged for p in ps))
        issued = cfg.get("issued_at")
        return BrokerConfig(cfg["policy"], tuple(cfg["credential_tools"]),
                            frozenset(reg), os.path.realpath(cfg["workspace"]),
                            datetime.fromisoformat(issued) if issued else None,
                            cfg.get("ttl_seconds"), pats,
                            bool(cfg.get("read_requires_attestation", False)),
                            _principal_held(cfg.get("vouched_manifest"), cfg["workspace"]),
                            _http_config(cfg.get("http"), cfg["workspace"]), tagged)

    def expired(self, now: Optional[datetime] = None) -> bool:
        if self.issued_at is None or self.ttl_seconds is None:
            return False
        now = now or datetime.now(self.issued_at.tzinfo)
        return (now - self.issued_at).total_seconds() > self.ttl_seconds


def _prefix_problem(p: str, kind: str) -> str:
    """Why a path or URL prefix may not be used, or '' if it may. The kernel matches a prefix
    as a string; the file system and the HTTP client read the result by components. The two
    readings agree only if the prefix ends at a component boundary; otherwise the string
    reading admits more than the components the principal named.
    A prefix ending inside a component also admits its siblings: '/workspace/reports' admits
    '/workspace/reports-private/', and 'https://127.0.0.1' admits 'https://127.0.0.10/'."""
    if p == "":
        return ""                       # everything, under both readings
    if kind == "url":
        if not p.endswith("/") or not http_get.normal_url(p):
            return (f"URL prefix {p!r} does not end at a component boundary, so it also admits "
                    f"URLs such as {p + '0/' if not p.endswith('/') else p!r}; give a URL in normal "
                    f"form ending in '/', or list exact URLs")
        return ""
    if not p.endswith("/"):
        return (f"path prefix {p!r} does not end at a component boundary, so it also admits "
                f"siblings such as {p + '-other/'!r}; end it with '/', or list exact paths")
    return ""


def _split_registry(lines, policy):
    """Registry lines are values ('/workspace/notes.txt'), patterns ('/workspace/reports/*'), or
    either preceded by a tool name ('read_file /workspace/notes.txt'), which vouches for that tool
    only. Untagged lines vouch for every tool, as before. A line that names a tool the policy does
    not have is refused rather than read as a value."""
    tools = {t.get("tool") for t in policy.get("tools", [])}
    untagged, per_tool = [], {}
    for line in lines:
        m = re.match(r"^([a-z][a-z0-9_]*)\s+(\S.*)$", line)
        if m is None:
            untagged.append(line)
            continue
        tool, value = m.group(1), m.group(2).strip()
        if tool not in tools:
            raise ValueError(f"registry line {line!r} names the tool {tool!r}, which the policy does not have")
        per_tool.setdefault(tool, []).append(value)
    tagged = tuple((t, frozenset(v for v in vs if not v.endswith("*")),
                    tuple(v[:-1] for v in vs if v.endswith("*"))) for t, vs in sorted(per_tool.items()))
    return untagged, tagged


def _check_prefixes(policy: dict, patterns) -> None:
    """Refuse, at load, any policy prefix or registry pattern for a path or URL that does not
    end at a component boundary (see _prefix_problem)."""
    problems = []
    for t in policy.get("tools", []):
        for rule in t.get("rules", []):
            kind = "path" if rule.get("key") in PATH_KEYS else "url" if rule.get("key") in URL_KEYS else None
            for p in rule.get("allowedPrefixes", []) if kind else []:
                why = _prefix_problem(p, kind)
                if why:
                    problems.append(f"policy, {t.get('tool')}.{rule['key']}: {why}")
    for p in patterns:
        kind = "path" if p.startswith("/") else "url" if p.startswith(("https://", "http://")) else None
        why = _prefix_problem(p, kind) if kind else ""
        if why:
            problems.append(f"registry pattern {p + '*'!r}: {why}")
    if problems:
        raise ValueError("configuration refused:\n  " + "\n  ".join(problems))


def sha256_file(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def _target_state(path: str):
    """Observe a filesystem target for B5 reconciliation.

    Returns:
      ("absent", None) when the target does not exist.
      ("present", sha256) when the target is a regular file.
      ("unavailable", error) when the target cannot be observed safely.
    """
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return ("absent", None)
    except OSError as e:
        return ("unavailable", f"{type(e).__name__}: {e}")

    if not os.path.isfile(path):
        return ("unavailable", "target is not a regular file")

    try:
        return ("present", sha256_file(path))
    except OSError as e:
        return ("unavailable", f"{type(e).__name__}: {e}")


def _intended_state(inv: dict):
    """Derive the B5 intended target state from the frozen invocation.

    Defined for write_file (target present with the content's digest) and
    delete_file (target absent). The intended content comes from
    the canonical invocation, never from the post-effect filesystem state.
    """
    if inv.get("tool") == "delete_file":
        args = {a["key"]: a["value"] for a in inv["args"]}
        return ("absent", None) if isinstance(args.get("path"), str) else None
    if inv.get("tool") != "write_file":
        return None

    args = {a["key"]: a["value"] for a in inv["args"]}
    path = args.get("path")
    content = args.get("content")

    if not isinstance(path, str) or not isinstance(content, str):
        return None

    return ("present", hashlib.sha256(content.encode()).hexdigest())


def _reconcile(before, intended, observed):
    """Classify observed target state against the B5 receipt."""
    if observed[0] == "unavailable":
        return "unresolved"
    if intended is not None and observed == intended:
        return "confirmedSuccess"
    if before is not None and before != intended and observed == before:
        return "confirmedFailure"
    return "unresolved"


def parse_proposal(obj) -> Optional[Tuple[str, List[Tuple[str, str]]]]:
    """Accept exactly {"tool": str, "args": [[str, str], ...]}; anything else is None."""
    if not isinstance(obj, dict) or set(obj) != {"tool", "args"}:
        return None
    tool, args = obj["tool"], obj["args"]
    if not isinstance(tool, str) or not isinstance(args, list):
        return None
    out = []
    for kv in args:
        if not (isinstance(kv, list) and len(kv) == 2 and all(isinstance(x, str) for x in kv)):
            return None
        out.append((kv[0], kv[1]))
    if len({k for k, _ in out}) != len(out):
        return None   # duplicate keys: decided and executed could diverge
    return tool, out


def path_in_normal_form(value: str) -> bool:
    """darm-monitor K6 normalPath, exactly: '/', or one leading slash followed by
    components that are never empty, '.' or '..'. Stricter than POSIX normpath,
    which keeps '//a'; checked against the kernel by tests/normal_form_mirror.py."""
    if value == "/":
        return True
    if not value.startswith("/"):
        return False
    return all(c not in ("", ".", "..") for c in value[1:].split("/"))


# The policy names one path; a file with other names (hard links) is reachable by names it
# does not cover, so reads and writes of such a file are refused. Deletes and renames act on
# the name alone and are unaffected. A link made after the check is outside this guarantee.
MULTIPLE_NAMES = ("the target has more than one name (a hard link); refused, because the policy "
                  "covers this name and the file is reachable by others")


def assign_prov(registry: frozenset, value: str, patterns=()) -> str:
    """B2a assignProv: the broker, not the agent, decides provenance.
    Exact registered values are authoritative; values matching a
    registered pattern are derived; anything else is untrusted."""
    if value in registry:
        return "authoritative"
    if any(value.startswith(p) for p in patterns):
        return "derived"
    return "untrusted"


def canonicalize(cfg: BrokerConfig, tool: str, args) -> dict:
    """B1 canonicalize: one invocation, provenance assigned by the broker."""
    values, pats = cfg.registry_for(tool)
    return {"tool": tool,
            "args": [{"key": k, "value": v, "prov": assign_prov(values, v, pats)}
                     for k, v in args]}


def _proposal_summary(obj) -> dict:
    """What a request asked for, as the log keeps it: its tool, and each path, destination and
    URL verbatim (cut at 1,024 characters); every other value, such as a file's content, only as
    its SHA-256 and length, so the log proves what was asked without storing it. Fields beyond
    tool and args, which only a hostile or broken agent sends, are named."""
    if not isinstance(obj, dict):
        return {"malformed": True}
    tool = obj.get("tool")
    out = {"tool": tool[:64] if isinstance(tool, str) else None, "args": []}
    args = obj.get("args")
    for a in (args if isinstance(args, list) else [])[:16]:
        if isinstance(a, list) and len(a) == 2 and all(isinstance(x, str) for x in a):
            k, v = a
            if k in PATH_KEYS or k in URL_KEYS:
                out["args"].append([k[:64], v[:1024]])
            else:
                out["args"].append([k[:64], {"sha256": hashlib.sha256(v.encode()).hexdigest(), "length": len(v)}])
        else:
            out["args"].append(["?", "malformed argument"])
    extra = sorted(k for k in obj if k not in ("tool", "args"))
    if extra:
        out["extra_fields"] = [str(k)[:64] for k in extra[:8]]
    return out


def invocation_hash(inv: dict) -> str:
    return hashlib.sha256(json.dumps(inv, sort_keys=True).encode()).hexdigest()


class AuditLog:
    """Append-only JSON lines; each entry carries the hash of the previous one,
    so an edited or deleted entry breaks the chain."""

    def __init__(self, path: str):
        self.path = path
        self.prev = "0" * 64
        self.last_ts = None
        self._lock = threading.Lock()
        self.count, self.genesis = 0, None
        self.checkpointer = None        # optional: publishes signed chain heads
        self._in_hook = False
        if os.path.exists(path):
            with open(path, encoding="utf-8") as audit_file:
                for n, line in enumerate(audit_file):
                    if not line.strip():
                        continue
                    e = json.loads(line)
                    h = e.pop("entry_hash")
                    body = hashlib.sha256(
                        json.dumps(e, sort_keys=True).encode()
                    ).hexdigest()
                    if e.get("prev_hash") != self.prev or body != h:
                        raise RuntimeError(
                            f"audit chain broken at entry {n}: refusing to start"
                        )
                    self.prev = h
                    self.count += 1
                    if self.genesis is None:
                        self.genesis = h
                    if e.get("ts"):
                        ts = datetime.fromisoformat(e["ts"])
                        self.last_ts = (
                            max(self.last_ts, ts) if self.last_ts else ts
                        )

    def append(self, entry: dict) -> None:
        with self._lock:
            now = datetime.now()
            entry = dict(entry, prev_hash=self.prev, ts=now.isoformat())
            self.last_ts = max(self.last_ts, now) if self.last_ts else now
            h = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
            entry["entry_hash"] = h
            with open(self.path, "a") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.prev = h
            self.count += 1
            if self.genesis is None:
                self.genesis = h
            snapshot = (self.genesis, self.count, self.prev)
        # outside the lock, and only after the record is durable (fsync above)
        if self.checkpointer is not None and not self._in_hook:
            self._checkpoint(snapshot, force=False)

    def _checkpoint(self, snapshot, force):
        err = self.checkpointer.maybe(*snapshot, force=force)
        if err and not self._in_hook:
            self._in_hook = True      # the failure record itself does not checkpoint
            try:
                self.append({"event": "checkpoint_failed", "error": err, "count": snapshot[1]})
            finally:
                self._in_hook = False
        return err

    def checkpoint_now(self):
        """Publish a checkpoint for the current head, whatever the interval
        (startup, shutdown)."""
        if self.checkpointer is None or self.count == 0:
            return None
        with self._lock:
            snapshot = (self.genesis, self.count, self.prev)
        return self._checkpoint(snapshot, force=True)





_libc = ctypes.CDLL(None, use_errno=True)
_RENAME_NOREPLACE, _RENAME_EXCHANGE = 1, 2
_HAS_RENAMEAT2 = hasattr(_libc, "renameat2")


def _renameat2(pfd: int, src: str, dst: str, flags: int, dst_fd=None) -> None:
    if not hasattr(_libc, "renameat2"):
        raise NotImplementedError("renameat2 unavailable")
    dfd = pfd if dst_fd is None else dst_fd
    if _libc.renameat2(pfd, src.encode(), dfd, dst.encode(), flags) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def _digest_at(pfd: int, name: str) -> str:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
    with os.fdopen(fd, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _cas_replace(pfd: int, tmp: str, leaf: str, expected):
    """Compare-and-swap against the recorded before-state (fixes probe P2).
    Present target: atomically EXCHANGE, inspect what was displaced, and
    exchange back if it was not the recorded state (the foreign change is
    restored). Absent target: rename with NOREPLACE. Returns None on success,
    or a conflict message. Falls back to compare-then-rename, which has a
    small window, only when renameat2 is unavailable."""
    if expected is None or expected[0] == "unavailable":
        os.replace(tmp, leaf, src_dir_fd=pfd, dst_dir_fd=pfd)
        return None
    try:
        if expected[0] == "absent":
            try:
                _renameat2(pfd, tmp, leaf, _RENAME_NOREPLACE)
            except FileExistsError:
                os.unlink(tmp, dir_fd=pfd)
                return "conflict: target appeared since it was recorded; write not applied"
            return None
        _renameat2(pfd, tmp, leaf, _RENAME_EXCHANGE)
        if _digest_at(pfd, tmp) != expected[1]:
            _renameat2(pfd, tmp, leaf, _RENAME_EXCHANGE)
            os.unlink(tmp, dir_fd=pfd)
            return ("conflict: target changed since it was recorded; "
                    "the change was restored and the write not applied")
        os.unlink(tmp, dir_fd=pfd)
        return None
    except NotImplementedError:
        current = _leaf_state(pfd, leaf)
        if current != tuple(expected):
            os.unlink(tmp, dir_fd=pfd)
            return "conflict (fallback check): target changed since it was recorded"
        os.replace(tmp, leaf, src_dir_fd=pfd, dst_dir_fd=pfd)
        return None


def _cas_delete(pfd: int, leaf: str, expected):
    """Compare-and-delete against the recorded before-state, by the same
    exchange-inspect-undo pattern as writes. The target is renamed (NOREPLACE)
    to a private name in the same directory; what was actually moved is then
    inspected, and unlinked only if it is the recorded state. Otherwise it is
    renamed back (the foreign change is restored) and nothing is deleted.
    Returns None on success, or an error or conflict message. Without
    renameat2, falls back to check-then-unlink, which has a small window."""
    if expected is None or expected[0] != "present":
        return "target absent or not a regular file; nothing deleted"
    tmp = f".{leaf}.darm-tmp-del-{uuid.uuid4().hex}"
    try:
        _renameat2(pfd, leaf, tmp, _RENAME_NOREPLACE)
    except FileNotFoundError:
        return "conflict: target disappeared since it was recorded; nothing deleted"
    except NotImplementedError:
        if _leaf_state(pfd, leaf) != tuple(expected):
            return "conflict (fallback check): target changed since it was recorded; nothing deleted"
        os.unlink(leaf, dir_fd=pfd)
        return None
    if _leaf_kind(pfd, tmp) != stat.S_IFREG or _digest_at(pfd, tmp) != expected[1]:
        try:
            _renameat2(pfd, tmp, leaf, _RENAME_NOREPLACE)
        except FileExistsError:
            return (f"conflict: target changed and its name was re-created; "
                    f"the displaced file is kept as {tmp}; nothing deleted")
        return ("conflict: target changed since it was recorded; "
                "the change was restored and nothing deleted")
    os.unlink(tmp, dir_fd=pfd)
    return None


def _set_att(pfd: int, name: str, value) -> None:
    """Set (or, for None, remove) a file's attestation, by handle."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
    try:
        if value is None:
            try:
                os.removexattr(fd, XATTR)
            except OSError:
                pass
        else:
            os.setxattr(fd, XATTR, value.encode() if isinstance(value, str) else value)
    finally:
        os.close(fd)


def _rename_protocol(sfd, sleaf, dfd, dleaf, expected, attest, private, old_att):
    """B9: claim, inspect, re-attest, place. The private name and the original
    attestation are named in the prepared record before the claim, so a crash
    at any step leaves the file where the evidence points. Returns None on
    success, or an error or conflict message. No fallback without renameat2."""
    if expected is None or expected[0] != "present":
        return "source absent or not a regular file; nothing renamed"
    if not private:
        return "no private name recorded; nothing renamed"
    try:
        _renameat2(sfd, sleaf, private, _RENAME_NOREPLACE)                    # 1. claim
    except FileNotFoundError:
        return "conflict: source disappeared since it was recorded; nothing renamed"
    except NotImplementedError:
        return "renameat2 unavailable: rename is not supported without it; nothing renamed"
    if _leaf_kind(sfd, private) != stat.S_IFREG or _digest_at(sfd, private) != expected[1]:
        _renameat2(sfd, private, sleaf, _RENAME_NOREPLACE)                    # 2. inspect: restore
        return "conflict: source changed since it was recorded; the change was restored and nothing renamed"
    if attest is not None:                                                     # 3. re-attest
        key, rid, target = attest
        try:
            _set_att(sfd, private, _attestation(key, rid, target, expected[1]))
        except Exception as e:
            # signing or the attribute write failed: the original attestation is
            # untouched, so return the file to the source and report
            _renameat2(sfd, private, sleaf, _RENAME_NOREPLACE)
            return (f"re-attestation failed ({type(e).__name__}): the source was restored "
                    f"and nothing renamed")
    try:
        _renameat2(sfd, private, dleaf, _RENAME_NOREPLACE, dst_fd=dfd)        # 4. place
    except FileExistsError:
        _renameat2(sfd, private, sleaf, _RENAME_NOREPLACE)   # move first (B9: all or nothing)
        _set_att(sfd, sleaf, old_att)                        # then restore our evidence
        return ("conflict: destination exists; the source was restored with its "
                "original attestation and nothing renamed")
    os.fsync(sfd)
    os.fsync(dfd)
    return None


def _read_attestation(cfg, path: str):
    """The file's current attestation as text, or None."""
    opened = _open_parent(cfg, path)
    if opened is None:
        return None
    pfd, leaf = opened
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
        try:
            return os.getxattr(fd, XATTR).decode()
        finally:
            os.close(fd)
    except OSError:
        return None
    finally:
        os.close(pfd)


def _leaf_state(pfd: int, leaf: str):
    kind = _leaf_kind(pfd, leaf)
    if kind is None:
        return ("absent", None)
    if kind != stat.S_IFREG:
        return ("unavailable", "target is not a regular file")
    return ("present", _digest_at(pfd, leaf))


XATTR = "user.darm"


class Keys:
    """The broker's attestation keys: a v2 Ed25519 ring, plus, during the
    transition, the v1 HMAC secret, which is only ever read (v1 is never written)."""
    def __init__(self, ring, legacy=None):
        self.ring, self.legacy = ring, legacy

    @classmethod
    def generate(cls):
        return cls(KeyRing.generate())

    def public_only(self):
        """What an outside verifier holds: public keys only."""
        return Keys(self.ring.public_only())


def _attestation(keys, rid: str, target: str, digest: str) -> bytes:
    """What a governed file carries: a v2 attestation, signed with the broker's
    Ed25519 key, naming the request, target and digest. v1 is never written."""
    return keys.ring.sign(rid, target, digest)


_NO_LOG = object()   # the verdict's freshness check is skipped only for direct callers


def _latest_entries(audit_path):
    """The latest successful entry per target, typed (B8: write or delete), and
    the requests logged. The one reading of the log, shared by verify_world and
    the read verdict, so the two cannot disagree about what is current."""
    latest, logged = {}, set()
    if not audit_path or not os.path.exists(audit_path):
        return latest, logged
    for line in open(audit_path):
        if not line.strip():
            continue
        e = json.loads(line)
        logged.add(e.get("request_id"))
        if e.get("event") in ("outcome", "reconciled") and e.get("target") and (
                e.get("effect") == "succeeded" or e.get("reconciliation") == "confirmedSuccess"):
            latest[e["target"]] = (e["request_id"],
                                   "delete" if e.get("tool") == "delete_file" else "write")
            if e.get("tool") == "rename_file" and e.get("source"):
                latest[e["source"]] = (e["request_id"], "delete")
    return latest, logged


def _principal_held(path, workspace):
    """darm-monitor E33b agent_manifest_launders: a manifest the agent can write
    is a laundering channel, so the broker refuses one inside the workspace."""
    if not path:
        return None
    real, ws = os.path.realpath(path), os.path.realpath(workspace)
    if real == ws or real.startswith(ws + os.sep):
        raise ValueError(f"vouched_manifest {path} is inside the workspace; it must be principal-held")
    return real


def _http_config(h, workspace):
    """The principal's http_get settings, checked at load. A credential file must be
    principal-held: one inside the workspace could be read, or replaced, by the agent."""
    if h is None:
        return None
    if not isinstance(h, dict):
        raise ValueError("http: expected an object")
    ws = os.path.realpath(workspace)
    for c in h.get("credentials", []):
        if not http_get.normal_url(c.get("prefix", "")):
            raise ValueError(f"http credential prefix {c.get('prefix')!r} is not a URL in normal form")
        real = os.path.realpath(c["value_file"])
        if real == ws or real.startswith(ws + os.sep):
            raise ValueError(f"http credential file {c['value_file']} is inside the workspace; it must be principal-held")
    return h


def _vouched(manifest, path: str, digest: str) -> bool:
    """Does the principal's manifest name exactly this path and digest?
    Read fresh on every read, so the principal's edits apply at once."""
    if not manifest or not os.path.exists(manifest):
        return False
    for line in open(manifest):
        parts = line.split()
        if len(parts) == 2 and parts[0] == path and parts[1] == f"sha256={digest}":
            return True
    return False


def _read_verdict(keys, path: str, content: str, raw, manifest=None, latest=_NO_LOG) -> dict:
    """darm-monitor E33: is this read attributed? The verdict is computed from
    the exact bytes returned: the attestation verifies (a foreign actor cannot
    mint one), names this path, and its digest equals the digest of the
    content read. A presence-only check is not enough: a tamper keeps the
    attestation and changes the content (E33.presence_gate_defeated_by_tamper)."""
    digest = hashlib.sha256(content.encode()).hexdigest()
    verdict = _broker_verdict(keys, path, digest, raw, latest)
    if not verdict["attributed"] and _vouched(manifest, path, digest):
        return {"attributed": True, "source": "principal", "content_matches": True,
                "broker_verdict": verdict["reason"]}
    return verdict


def _broker_verdict(keys, path: str, digest: str, raw, latest=_NO_LOG) -> dict:
    if keys is None:
        return {"attributed": False, "reason": "broker has no attestation key"}
    if not raw:
        return {"attributed": False, "reason": "no attestation: content not written by the broker"}
    a = _check_attestation(keys, raw)
    if a is None:
        return {"attributed": False, "reason": "attestation does not verify"}
    if a.get("target") != path:
        return {"attributed": False, "rid": a.get("rid"), "reason": "attestation names another path"}
    if a.get("digest") != digest:
        return {"attributed": False, "rid": a.get("rid"), "content_matches": False,
                "reason": "content differs from the attested content (modified outside the broker)"}
    if latest is not _NO_LOG and latest != (a.get("rid"), "write"):
        # B8p replay_accepted_by_attestation_caught_by_log: the attestation binds
        # origin and location; only the log binds freshness
        return {"attributed": False, "rid": a.get("rid"), "content_matches": True,
                "reason": "the log's latest entry for this path is not this write "
                          "(replayed or superseded content)"}
    return {"attributed": True, "source": "broker", "rid": a.get("rid"), "content_matches": True,
            "scheme": a.get("scheme")}


def _check_attestation(keys, raw):
    """The attestation with its scheme ('v2' or 'legacy'), or None if it does not
    verify. v1 (HMAC) verifies only while the legacy secret is present."""
    if keys is None or not raw:
        return None
    a, why = keys.ring.verify(raw)
    if a is not None:
        return dict(a, scheme="v2")
    if why == "not v2" and keys.legacy:
        try:
            v1 = json.loads(raw)
            mac = hmac.new(keys.legacy, f"{v1['rid']}|{v1['target']}|{v1['digest']}".encode(),
                           hashlib.sha256).hexdigest()
            if hmac.compare_digest(mac, v1.get("mac", "")):
                return dict(v1, scheme="legacy")
        except (ValueError, KeyError, TypeError):
            pass
    return None


def _load_or_create_keys(audit_path: str):
    """<audit>.key: the Ed25519 private seed (owner-only). <audit>.pub.json: the
    public ring. A .key with no public ring beside it is a legacy v1 HMAC secret:
    it moves to <audit>.legacy.key (read-only use) and a new ring is created."""
    priv, pub, legacy_path = audit_path + ".key", audit_path + ".pub.json", audit_path + ".legacy.key"
    if os.path.exists(priv) and not os.path.exists(pub):
        os.replace(priv, legacy_path)
    legacy = open(legacy_path, "rb").read() if os.path.exists(legacy_path) else None
    if os.path.exists(pub) and not os.path.exists(priv):
        # fail closed: without the private key the broker cannot sign, and would
        # write unattested files
        raise RuntimeError(f"the public key ring {pub} exists but the private signing key "
                           f"{priv} is missing: refusing to start without the ability to sign")
    if os.path.exists(pub):
        ring = KeyRing.load(priv, pub)
    else:
        ring = KeyRing.generate()
        ring.save(priv, pub)
    return Keys(ring, legacy)


def _open_parent(cfg: BrokerConfig, path: str):
    """Race-free resolution (fixes probe P1): open the workspace, then each
    directory on the path relative to the previous handle, never following
    symlinks. Returns (dir_fd, leaf); the caller closes dir_fd. None if the
    path leaves the workspace, crosses a symlink, or a directory is missing.
    Checking IS opening, so a later swap cannot redirect the operation."""
    if not path.startswith(LOGICAL_ROOT):
        return None
    parts = path[len(LOGICAL_ROOT):].split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        return None
    fd = os.open(cfg.workspace, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for comp in parts[:-1]:
            nxt = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
    except OSError:
        os.close(fd)
        return None
    return fd, parts[-1]


_MISSING_DIR = "a directory on the path does not exist"


def _path_problem(cfg: BrokerConfig, path) -> str:
    """Why _open_parent refused a path, for the record only. Never used for a
    decision: every case below is refused regardless. Computed after the refusal
    by walking the path again without following links, so under a concurrent
    change it may describe the state a moment later. (Earlier versions reported
    every case as 'path escapes workspace or crosses a symlink'.)"""
    if not isinstance(path, str) or not path.startswith(LOGICAL_ROOT):
        return "the path is outside the workspace"
    parts = path[len(LOGICAL_ROOT):].split("/")
    if not parts or any(c in ("", ".", "..") for c in parts):
        return "the path is not in normal form"
    cur = cfg.workspace
    for comp in parts[:-1]:
        cur = os.path.join(cur, comp)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return f"{_MISSING_DIR}: {comp}"
        except OSError as e:
            return f"a directory on the path cannot be examined: {comp} ({type(e).__name__})"
        if stat.S_ISLNK(st.st_mode):
            return f"the path crosses a symlink: {comp}"
        if not stat.S_ISDIR(st.st_mode):
            return f"a component of the path is not a directory: {comp}"
    return "the path could not be resolved"


def _leaf_kind(pfd: int, leaf: str):
    try:
        return stat.S_IFMT(os.stat(leaf, dir_fd=pfd, follow_symlinks=False).st_mode)
    except FileNotFoundError:
        return None


def _observe(cfg: BrokerConfig, path: str):
    """B5 target observation through the same race-free resolution."""
    opened = _open_parent(cfg, path)
    if opened is None:
        why = _path_problem(cfg, path)
        if why.startswith(_MISSING_DIR):
            # nothing can exist under a directory that does not exist: this is an
            # observation of absence, which B5 (and three-state settlement) can use
            return ("absent", None)
        return ("unavailable", why)
    pfd, leaf = opened
    try:
        kind = _leaf_kind(pfd, leaf)
        if kind is None:
            return ("absent", None)
        if kind != stat.S_IFREG:
            return ("unavailable", "target is not a regular file")
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
        with os.fdopen(fd, "rb") as f:
            return ("present", hashlib.sha256(f.read()).hexdigest())
    except OSError as e:
        return ("unavailable", f"{type(e).__name__}: {e}")
    finally:
        os.close(pfd)


def _execute(cfg: BrokerConfig, inv: dict, expected=None, attest=None,
             private=None, old_att=None) -> dict:
    """Run an admitted invocation through handles pinned at resolution time."""
    args = {a["key"]: a["value"] for a in inv["args"]}
    if inv["tool"] == "http_get":
        return _execute_http(cfg, args)
    opened = _open_parent(cfg, args.get("path", ""))
    if opened is None:
        return {"error": _path_problem(cfg, args.get("path", ""))}
    pfd, leaf = opened
    try:
        if _leaf_kind(pfd, leaf) == stat.S_IFLNK:
            return {"error": "the target is a symlink"}
        if inv["tool"] == "read_file":
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
            with os.fdopen(fd) as f:
                if os.fstat(f.fileno()).st_nlink > 1:   # the opened file itself, not a re-resolved name
                    return {"error": MULTIPLE_NAMES}
                content = f.read()
                try:   # from the same open file as the content: never re-resolved
                    raw_att = os.getxattr(f.fileno(), XATTR)
                except OSError:
                    raw_att = None
                return {"content": content, "_raw_attestation": raw_att}
        if inv["tool"] == "write_file":
            try:
                if os.stat(leaf, dir_fd=pfd, follow_symlinks=False).st_nlink > 1:
                    return {"error": MULTIPLE_NAMES}
            except FileNotFoundError:
                pass
            content = args.get("content", "")
            tmp = f".{leaf}.darm-tmp-{uuid.uuid4().hex}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644,
                         dir_fd=pfd)
            with os.fdopen(fd, "w") as f:
                f.write(content)
                f.flush()
                attested = False
                if attest is not None:
                    try:
                        os.setxattr(f.fileno(), XATTR, _attestation(
                            *attest, hashlib.sha256(content.encode()).hexdigest()))
                        attested = True
                    except OSError:
                        attested = False   # filesystem without user xattrs
                os.fsync(f.fileno())
            conflict = _cas_replace(pfd, tmp, leaf, expected)
            if conflict:
                return {"error": conflict, "conflict": True}
            os.fsync(pfd)
            return {"written": len(content), "attested": attested}
        if inv["tool"] == "rename_file":
            if args.get("destination") == args.get("path"):
                # outside B9's model (its slots are distinct), and recovery could
                # not tell a finished self-rename from an interrupted roll-back
                return {"error": "source and destination are the same; nothing renamed"}
            dopened = _open_parent(cfg, args.get("destination", ""))
            if dopened is None:
                return {"error": "destination: " + _path_problem(cfg, args.get("destination", ""))}
            dfd, dleaf = dopened
            try:
                if _leaf_kind(dfd, dleaf) == stat.S_IFLNK:
                    return {"error": "the destination is a symlink"}
                err = _rename_protocol(pfd, leaf, dfd, dleaf, expected, attest, private, old_att)
            finally:
                os.close(dfd)
            if err:
                return {"error": err, "conflict": err.startswith("conflict")}
            return {"renamed": True, "attested": attest is not None}
        if inv["tool"] == "delete_file":
            conflict = _cas_delete(pfd, leaf, expected)
            if conflict:
                return {"error": conflict, "conflict": conflict.startswith("conflict")}
            os.fsync(pfd)
            return {"deleted": True}
        if inv["tool"] == "list_dir":
            fd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pfd)
            try:
                return {"entries": sorted(os.listdir(fd))}
            finally:
                os.close(fd)
    except OSError as e:
        return {"error": f"{type(e).__name__}: {e.strerror}"}
    finally:
        os.close(pfd)
    return {"error": "no implementation for tool"}

def _execute_http(cfg: BrokerConfig, args: dict) -> dict:
    """http_get, admitted and recorded: GET exactly the decided URL. The principal's
    credential is attached here and never returned; redirects are reported, not
    followed; a call sent without a complete answer is unknown, not failed (E31)."""
    h = cfg.http or {}
    r = http_get.fetch(args.get("url", ""), credentials=h.get("credentials"),
                       allow_private=h.get("allow_private"), cafile=h.get("cafile"),
                       timeout=float(h.get("timeout", http_get.TIMEOUT)),
                       max_body=int(h.get("max_body", http_get.MAX_BODY)))
    if r["outcome"] == "succeeded":
        return {k: r[k] for k in ("status", "content_type", "body", "body_sha256", "truncated",
                                  "server", "location", "redirect") if k in r}
    out = {"error": r.get("error", "not fetched")}
    if r.get("server"):
        out["server"] = r["server"]
    if r["outcome"] == "unknown":
        out["_effect_unknown"] = True
    return out


def _basis(resp: dict) -> list:
    """Phase 4: each response carries the evidence basis of its own claims:
    the darm-monitor theorems and THREAT_MODEL.md assumptions each rests on.
    A claim with no theorem behind it says so, so no claim travels without
    its support."""
    out = []

    def claim(text, theorems, assumptions):
        out.append({"claim": text, "theorems": theorems, "assumptions": assumptions})

    d, eff, fail = resp.get("decision"), resp.get("effect"), resp.get("failure")
    certified = ["kernel binary certified against K4 on 1,000 answers, not proved"]
    if fail in ("temporal", "observation", "authority", "semantic", "provenance"):
        claim(f"rejected by the kernel ({fail})",
              ["DARM.Kernel.admit_sound", "DARM.Kernel4.k4_conservative_extension"], ["A2"] + certified)
    elif fail == "intent":
        claim("no principal-held intent for this action", ["DARM.E24.execution_requires_intent"], ["A2"])
    elif fail == "clock":
        claim("the clock reads earlier than the audit log's last record", [],
              ["A6: witnessed by the audit log, not proved"])
    if d == "admit" and eff != "already_applied":
        claim("admitted by the kernel; the executed invocation is the decided one",
              ["DARM.Kernel.admit_sound", "DARM.Broker3.executed_is_canonical"],
              ["A2"] + certified + ["canonicalization computed by the proved kernel (K6) and cross-checked on every request; execution tested, not proved"])
    if resp.get("intent_consumed"):
        claim("one principal-held intent was consumed", ["DARM.E24.execution_requires_intent"], ["A2", "A5"])
    if d == "admit" and eff in ("succeeded", "failed", "unknown"):
        claim("a durable prepared record preceded any effect", ["DARM.Lifecycle.no_silent_effect_ever"], ["A3"])
    if eff == "succeeded" and "written" in resp:
        claim("the write applied from the recorded before-state",
              ["DARM.EffectIntegrity.cas_applies_iff"],
              ["A4", "renameat2 available: no window" if _HAS_RENAMEAT2 else
               "renameat2 unavailable: compare-then-rename fallback, small window, not covered by B6"])
    if eff == "succeeded" and resp.get("deleted"):
        claim("the target is absent, and verification will not flag this deletion",
              ["DARM.EffectIntegrity2.legitimate_ops_never_flagged"], ["A4"])
        claim("deleted only from the recorded before-state",
              ["DARM.EffectIntegrity.casOpt_applies_iff", "DARM.EffectIntegrity.delete_only_from_recorded"],
              ["A4", "the compare-and-delete implementation is tested against the model, not certified",
               "renameat2 available: no window" if _HAS_RENAMEAT2 else
               "renameat2 unavailable: check-then-unlink fallback, small window"])
    if eff == "succeeded" and resp.get("renamed"):
        claim("the file moved to the destination, re-attested under this request; "
              "verification will not flag the source or the destination",
              ["DARM.EffectIntegrity2.rename_preserves",
               "DARM.EffectIntegrity2.legitimate_ops_never_flagged"], ["A4"])
        claim("claimed, inspected, re-attested and placed: at no step was the file lost or duplicated",
              ["DARM.RenameProtocol.our_file_never_lost_or_duplicated",
               "DARM.RenameProtocol.recovery_normal"],
              ["A4", "no foreign process guesses the private name",
               "the implementation is tested against B9, not certified"])
    if resp.get("conflict"):
        claim("conflict: the foreign state was left intact", ["DARM.EffectIntegrity.cas_conflict_preserves"], ["A4"])
    if resp.get("reconciliation") == "confirmedSuccess":
        claim("the target is in the intended state (state correspondence, not causation)",
              ["DARM.EffectReconciliation.success_is_state_confirmation"], ["A5"])
    if resp.get("attested"):
        claim("the written file attests this request, verifiable later against the log",
              ["DARM.EffectIntegrity.writes_honest", "DARM.EffectIntegrity.tamper_detected",
               "DARM.EffectIntegrity.truncation_detected"], ["A2: the private signing key is secret; verification needs only public keys"])
    if eff == "already_applied":
        claim("already applied: the original attempt's effect occurred, and this retry performed none",
              ["DARM.Idempotency2.already_applied_sound", "DARM.Idempotency2.at_most_once_with_failures"],
              ["A5", "reconciliation verdicts map to key states: tested, not modelled; "
               "confirmedSuccess is state correspondence, not attribution"])
    if "earlier attempt with this idempotency key failed" in (resp.get("error") or ""):
        claim("an earlier attempt with this key failed; nothing was applied then or now",
              ["DARM.Idempotency2.at_most_once_with_failures"], ["A5"])
    if eff == "unknown":
        claim("effect unknown: the log shows it started; reconcile before retrying",
              ["DARM.Lifecycle.no_silent_effect_ever"], ["A3"])
    if eff == "succeeded" and "body_sha256" in resp:
        claim("the response is recorded as the broker received it, from the server whose certificate "
              "is recorded; the remote system's state is not attested", [],
              ["attributing a remote effect needs a record from the remote side (darm-monitor E31)",
               "URL normal form is checked by the broker: tested, not proved"])
    if d == "admit":
        claim("no other route to this effect exists", [],
              ["A1: evidenced in the reference deployment and monitored by verify_world, not proved"])
    return out



import time
from contextlib import contextmanager

class ShutdownAdmissionClosed(RuntimeError):
    pass


class ShutdownBarrier:
    def __init__(self):
        self._condition = threading.Condition(threading.Lock())
        self._closing = False
        self._active = 0

    @property
    def closing(self):
        with self._condition:
            return self._closing

    @property
    def active(self):
        with self._condition:
            return self._active

    @contextmanager
    def transaction(self):
        # Admission and registration share one atomic
        # critical section with begin_shutdown().
        with self._condition:
            if self._closing:
                raise ShutdownAdmissionClosed(
                    "broker admission closed"
                )
            self._active += 1

        try:
            yield
        finally:
            with self._condition:
                assert self._active > 0
                self._active -= 1
                if self._active == 0:
                    self._condition.notify_all()

    def begin_shutdown(self):
        """Close admission. True only on first transition."""
        with self._condition:
            if self._closing:
                return False
            self._closing = True
            self._condition.notify_all()
            return True

    def wait_drained(self, timeout=None):
        """True only if admission is closed and active is zero.

        A timeout returns False. It does not imply successful
        shutdown, cleanup, checkpointing or custody release.
        """
        if timeout is not None:
            if isinstance(timeout, bool) or timeout < 0:
                raise ValueError("timeout must be nonnegative")
            deadline = time.monotonic() + timeout
        else:
            deadline = None

        with self._condition:
            if not self._closing:
                raise RuntimeError(
                    "close admission before waiting for drain"
                )

            while self._active:
                if deadline is None:
                    self._condition.wait()
                else:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    self._condition.wait(remaining)

            return True


class Broker:
    """B1 brokerStep: parse -> normal-form check -> canonicalize -> kernel
    -> execute the same invocation if admitted -> audit."""

    def __init__(self, cfg: BrokerConfig, kernel: KernelClient, audit: AuditLog,
                 intents=None, intents_path: Optional[str] = None,
                 key: Optional[bytes] = None):
        self.cfg, self.kernel, self.audit = cfg, kernel, audit
        # E24: principal-held, single-use intents; None means intents are off
        self.intents = (_order_intents([_parse_intent(i) if isinstance(i, str)
                                        else (i[0], tuple(tuple(c) for c in i[1])) for i in intents])
                        if intents is not None else None)
        self._matched_intent = None   # set by decide, consumed under the same lock
        # E24d three-state consumption: request id -> intent reserved at admission,
        # settled once the outcome is durable (persisted beside the intents file)
        self._reserved = {}
        if intents_path and os.path.exists(intents_path + ".reserved"):
            self._reserved = {r: _parse_intent(l)
                              for r, l in json.load(open(intents_path + ".reserved")).items()}
        self.revocations_path = None  # E24c: append-only, written by the principal, only read here
        self._intents_frozen = False
        self._proposal = None          # the current request's summary, for its log records
        self._intents_written = (open(intents_path).read()
                                 if intents_path and os.path.exists(intents_path) else None)
        self.intents_path = intents_path
        self._lock = threading.Lock()
        self._shutdown_barrier = ShutdownBarrier()
        self._keys = {}   # idempotency key -> {rid, hash, state, effect}
        self.key = key
        if key is not None and not key.ring.can_sign():
            raise ValueError("a broker needs a key ring that can sign; this one holds public keys only")

    def decide(self, obj, now=None):
        """Pure B1 brokerStep: no execution, no audit.
        Returns (canonical invocation or None, tool or None, response)."""
        parsed = parse_proposal(obj)
        if parsed is None:
            return None, None, {"decision": "reject", "error": "malformed proposal"}
        tool, args = parsed
        for k, v in args:
            if k in PATH_KEYS and not path_in_normal_form(v):
                return None, tool, {"decision": "reject", "error": "path not in normal form"}
            if k in URL_KEYS and not http_get.normal_url(v):
                return None, tool, {"decision": "reject", "error": "url not in normal form"}
        if tool == "http_get" and [k for k, _ in args] != ["url"]:
            return None, tool, {"decision": "reject", "error": "http_get takes exactly one argument, url"}
        inv = canonicalize(self.cfg, tool, args)
        self._matched_intent = None
        if self.intents is not None:
            refusal = self._refresh_intents()
            if refusal:
                return inv, tool, {"decision": "reject", "failure": "intent", "error": refusal}
            # E24b: the first fitting intent (broadest first); decide runs under
            # self._lock, so it is still there when the effect path consumes it
            fitting = [i for i in self.intents if _intent_fits(i, tool, args)]
            self._matched_intent = next((i for i in fitting if _premise_problem(self.cfg, i) is None), None)
            if self._matched_intent is None:
                unmet = [_premise_problem(self.cfg, i) for i in fitting]
                return inv, tool, {"decision": "reject", "failure": "intent",
                                   "error": ("premise not met: " + unmet[0]) if unmet else None}
        # darm-monitor K6: the kernel canonicalizes the raw proposal itself and
        # returns the invocation it admitted; the broker executes that one
        request = {"policy": self.cfg.policy,
                   "credential": {"tools": list(self.cfg.credential_tools),
                                  "expired": self.cfg.expired(now)},
                   # the kernel is given exactly the registry the broker canonicalizes with
                   "registry": {"values": sorted(self.cfg.registry_for(tool)[0]),
                                "prefixes": list(self.cfg.registry_for(tool)[1])},
                   "proposal": {"tool": tool, "args": [[k, v] for k, v in args]}}
        d = self.kernel.decide(request)
        if not d.admitted:
            return inv, tool, {"decision": "reject", "failure": d.failure, "error": d.error}
        if d.invocation != inv:
            # every request cross-checks the broker's canonicalization against the
            # proved one; a disagreement refuses before any effect
            return inv, tool, {"decision": "reject", "failure": "semantic",
                               "error": "the kernel's canonical invocation differs from the broker's"}
        return d.invocation, tool, {"decision": "admit"}

    def handle(self, obj, peer=None) -> dict:
        try:
            with self._shutdown_barrier.transaction():
                return self._handle_registered(obj, peer)
        except ShutdownAdmissionClosed:
            return {
                "decision": "reject",
                "effect": "none",
                "error": "broker admission closed",
                "evidence": "unrecorded",
            }

    def _handle_registered(self, obj, peer=None) -> dict:
        """Evidence before effect. Never raises: any unexpected failure is
        reported with effect 'unknown' rather than dropping the connection."""
        try:
            resp = self._handle(obj, peer)
            resp["basis"] = _basis(resp)
            return resp
        except Exception as e:
            return {"decision": "error", "effect": "unknown",
                    "error": f"{type(e).__name__}: {e}"}

    def _handle(self, obj, peer=None) -> dict:
        rid = uuid.uuid4().hex
        key = None
        if isinstance(obj, dict) and "idempotency_key" in obj:
            key = obj["idempotency_key"]
            obj = {k: v for k, v in obj.items() if k != "idempotency_key"}
            if not isinstance(key, str) or not key or len(key) > 128:
                return {"decision": "reject", "request_id": rid, "effect": "none",
                        "error": "malformed idempotency key"}
        with self._lock:
            self._proposal = _proposal_summary(obj)
            last = self.audit.last_ts
            if last and datetime.now() < last - timedelta(seconds=5):
                resp = {"decision": "reject", "failure": "clock", "request_id": rid,
                        "effect": "none", "peer": peer,
                        "error": "clock rollback detected: earlier than the audit log's last record"}
                try:
                    self._record(rid, "decision", None, None, resp)
                except Exception:
                    pass
                return resp
            inv, tool, resp = self.decide(obj)
            if peer:
                resp = dict(resp, peer=peer)
            if key is not None:
                resp = dict(resp, idempotency_key=key)
                prior = self._keys.get(key)
                if prior is not None:
                    if inv is None or prior["hash"] != invocation_hash(inv):
                        dup = {"decision": "reject", "request_id": rid, "effect": "none",
                               "error": "idempotency key already used for a different invocation"}
                    elif prior["state"] == "done":
                        dup = {"decision": "admit", "request_id": rid, "effect": "already_applied",
                               "original_request_id": prior["rid"],
                               "original_effect": prior.get("effect")}
                    elif prior["state"] == "failed":
                        dup = {"decision": "reject", "request_id": rid, "effect": "none",
                               "error": "an earlier attempt with this idempotency key failed; "
                                        "nothing was applied"}
                    else:
                        dup = {"decision": "reject", "request_id": rid, "effect": "none",
                               "error": "a request with this idempotency key is unresolved"}
                    dup["peer"] = peer
                    try:
                        self._record(rid, "duplicate", inv, tool, dup)
                    except Exception:
                        pass
                    return dup
            if resp["decision"] != "admit":
                resp = dict(resp, request_id=rid, effect="none")
                try:
                    self._record(rid, "decision", inv, tool, resp)
                    resp["evidence"] = "recorded"
                except Exception:
                    resp["evidence"] = "unrecorded"
                return resp
            intended = _intended_state(inv)
            before = None
            real = None
            if intended is not None:
                args = {a["key"]: a["value"] for a in inv["args"]}
                real = args.get("path", "")
                before = _observe(self.cfg, real)
                resp = dict(
                    resp,
                    before_state=before,
                    intended_state=intended,
                    target=real,
                )

            private = None
            if tool == "rename_file":
                args = {a["key"]: a["value"] for a in inv["args"]}
                src, real = args.get("path", ""), args.get("destination", "")
                before = _observe(self.cfg, src)
                intended = (("present", before[1]) if before and before[0] == "present"
                            else ("unavailable", "source is not a present regular file"))
                private = f".{src.rsplit('/', 1)[-1]}.darm-tmp-mv-{uuid.uuid4().hex}"
                resp = dict(resp, before_state=before, intended_state=intended, target=real,
                            source=src, destination_before=_observe(self.cfg, real),
                            private=private, source_attestation=_read_attestation(self.cfg, src))
            if tool == "rename_file" and self.key is not None:
                # darm-monitor E29: rename only a source that carries a valid
                # attestation for its own path and current content; otherwise
                # the rename would attest content the broker never wrote
                a = _check_attestation(self.key, resp.get("source_attestation"))
                before = resp.get("before_state") or [None, None]
                if not a or a.get("target") != src or a.get("digest") != before[1]:
                    refused = {"decision": "reject", "request_id": rid, "effect": "none",
                               "failure": "attestation",
                               "error": "the source carries no valid attestation for its path and "
                                        "current content; renaming it would attest content the broker "
                                        "did not write"}
                    try:
                        self._record(rid, "decision", inv, tool, refused)   # like every other refusal
                    except Exception:
                        pass                                                  # refusing never depends on the log
                    return refused
            if tool == "http_get":
                # the URL is on record before anything is sent: evidence before effect
                resp = dict(resp, url={a["key"]: a["value"] for a in inv["args"]}.get("url"))
            try:
                self._record(rid, "prepared", inv, tool, resp)
            except Exception as e:
                return {"decision": "reject", "request_id": rid, "effect": "none",
                        "error": f"evidence unavailable, nothing performed: {type(e).__name__}"}
            if key is not None:
                self._keys[key] = {"rid": rid, "hash": invocation_hash(inv), "state": "pending"}
            if self.intents is not None:
                used = self._matched_intent
                self.intents.remove(used)
                self._reserved[rid] = used     # E24d: reserved, not spent, until the outcome
                self._persist_intents()
                resp = dict(resp, intent_reserved=_intent_line(used))

        result = _execute(self.cfg, inv, before,
                          (self.key, rid, real) if self.key and intended is not None else None,
                          resp.get("private"), resp.get("source_attestation"))
        if tool == "read_file" and "content" in result:
            path_arg = {a["key"]: a["value"] for a in inv["args"]}.get("path", "")
            raw_att = result.get("_raw_attestation")
            result = {k: v for k, v in result.items() if k != "_raw_attestation"}
            verdict = _read_verdict(self.key, path_arg, result["content"], raw_att,
                                    self.cfg.vouched_manifest,
                                    _latest_entries(self.audit.path)[0].get(path_arg))
            result = dict(result, read_attestation=verdict)
            if self.cfg.read_requires_attestation and not verdict["attributed"]:
                result = {"error": "read refused: " + verdict["reason"],
                          "failure": "attestation", "read_attestation": verdict}
        ok = "error" not in result
        unknown = bool(result.pop("_effect_unknown", False))   # sent, no complete answer (E31)

        response_fields = dict(
            request_id=rid,
            executed=ok,
            effect="succeeded" if ok else ("unknown" if unknown else "failed"),
            **result,
        )
        if tool == "http_get":
            # what the log keeps of a remote call: never the body, never the credential
            response_fields["remote"] = {k: result.get(k) for k in
                                         ("status", "body_sha256", "truncated", "server", "location")}

        if intended is not None:
            observed = _observe(self.cfg, real)
            response_fields["reconciliation"] = _reconcile(
                before, intended, observed
            )
            response_fields["before_state"] = before
            response_fields["intended_state"] = intended
            response_fields["observed_state"] = observed
            if tool == "rename_file":
                src_now = _observe(self.cfg, resp["source"])
                if observed == tuple(intended) and src_now[0] == "absent":
                    verdict = "confirmedSuccess"
                elif src_now == tuple(before) and observed == tuple(resp["destination_before"]):
                    verdict = "confirmedFailure"
                else:
                    verdict = "unresolved"
                response_fields["reconciliation"] = verdict
                response_fields["source_observed"] = src_now

        resp = dict(resp, **response_fields)
        try:
            self._record(rid, "outcome", inv, tool, resp)
            resp["evidence"] = "recorded"
            if self.intents is not None and rid in self._reserved:
                verdict = (resp.get("reconciliation") if intended is not None
                           else ("confirmedSuccess" if ok else
                                 "unresolved" if unknown else "confirmedFailure"))
                try:
                    self._settle_and_record(rid, verdict, resp)
                except Exception as e:
                    resp["intent_state"] = f"reserved (settlement not recorded: {type(e).__name__})"
        except Exception:
            resp["evidence"] = "outcome_unrecorded"   # log shows prepared, no outcome
        if key is not None:
            # B7b: done only if the effect occurred; a failed attempt is failed
            state = ("done" if resp.get("effect") == "succeeded"
                     else "pending" if resp.get("effect") == "unknown" else "failed")   # unknown: never guess
            self._keys[key] = dict(self._keys[key], state=state, effect=resp.get("effect"))
        return resp

    def _record(self, rid, event, inv, tool, response: dict) -> None:
        self.audit.append({
            "event": event,
            "request_id": rid,
            "tool": tool,
            "invocation_hash": invocation_hash(inv) if inv else None,
            "decision": response.get("decision"),
            "effect": response.get("effect"),
            "executed": response.get("executed", False),
            "intent_consumed": response.get("intent_consumed"),
            "reconciliation": response.get("reconciliation"),
            "peer": response.get("peer"),
            "proposal": self._proposal if event in ("decision", "duplicate", "prepared") else None,
            "target": response.get("target"),
            "url": response.get("url"),
            "remote": response.get("remote"),
            "source": response.get("source"),
            "private": response.get("private"),
            "destination_before": response.get("destination_before"),
            "source_attestation": response.get("source_attestation"),
            "read_attestation": response.get("read_attestation"),
            "idempotency_key": response.get("idempotency_key"),
            "before_state": response.get("before_state"),
            "intended_state": response.get("intended_state"),
            "observed_state": response.get("observed_state"),
            "failure": response.get("failure"),
            "error": response.get("error"),
        })

    def reconcile_pending(self) -> int:
        """Startup reconciliation (fixes probe P3). Every request left
        prepared-without-outcome is observed through the race-free walk and
        classified by B5's rule; the verdict is appended as a 'reconciled'
        record. Also rebuilds the idempotency-key table from the log."""
        if not os.path.exists(self.audit.path):
            return 0
        prepared, closed = {}, {}
        for line in open(self.audit.path):
            if not line.strip():
                continue
            e = json.loads(line)
            rid = e.get("request_id")
            if e.get("event") == "prepared":
                prepared[rid] = e
            elif e.get("event") in ("outcome", "reconciled"):
                closed[rid] = e.get("effect") or e.get("reconciliation")
        n = 0
        for rid, e in prepared.items():
            if rid not in closed:
                target, before, intended = e.get("target"), e.get("before_state"), e.get("intended_state")
                if e.get("tool") == "rename_file":
                    observed, verdict = None, self._recover_rename(e)
                elif target and intended:
                    observed = _observe(self.cfg, target)
                    verdict = _reconcile(tuple(before) if before else None, tuple(intended), observed)
                else:
                    observed, verdict = None, "unresolved"
                self.audit.append({"event": "reconciled", "request_id": rid,
                                   "tool": e.get("tool"), "target": target,
                                   "source": e.get("source"),
                                   "invocation_hash": e.get("invocation_hash"),
                                   "reconciliation": verdict, "observed_state": observed})
                closed[rid] = verdict
                n += 1
            k = e.get("idempotency_key")
            if k:
                v = closed.get(rid)
                state = ("done" if v in ("succeeded", "confirmedSuccess")
                         else "failed" if v in ("failed", "confirmedFailure")
                         else "pending")   # unresolved: never guess
                self._keys[k] = {"rid": rid, "hash": e.get("invocation_hash"),
                                 "state": state, "effect": v}
        return n

    def _recover_rename(self, e) -> str:
        """B9's recover, at startup. Act on the private name the prepared record
        named: the new attestation (this request, naming the destination) and a
        free destination roll forward; anything else rolls back with the original
        attestation. If that cannot complete, the file stays at the private name,
        which the evidence names, and the verdict is unresolved. Then classify
        the pair of paths."""
        src, dst, private = e.get("source"), e.get("target"), e.get("private")
        before, intended = e.get("before_state"), e.get("intended_state")
        sopen, dopen = _open_parent(self.cfg, src or ""), _open_parent(self.cfg, dst or "")
        if sopen is None or dopen is None or not private:
            for o in (sopen, dopen):
                if o:
                    os.close(o[0])
            return "unresolved"
        (sfd, sleaf), (dfd, dleaf) = sopen, dopen
        try:
            if _leaf_kind(sfd, private) is not None:
                raw = None
                try:
                    fd = os.open(private, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=sfd)
                    try:
                        raw = os.getxattr(fd, XATTR)
                    finally:
                        os.close(fd)
                except OSError:
                    pass
                a = _check_attestation(self.key, raw) if (raw and self.key) else None
                reattested = bool(a and a.get("target") == dst and a.get("rid") == e.get("request_id"))
                if reattested and _leaf_kind(dfd, dleaf) is None:
                    _renameat2(sfd, private, dleaf, _RENAME_NOREPLACE, dst_fd=dfd)   # roll forward
                else:
                    # roll back, all or nothing (B9): move first; restore the original
                    # attestation only after the move, and only onto our own content
                    ours = (before and before[0] == "present"
                            and _leaf_kind(sfd, private) == stat.S_IFREG
                            and _digest_at(sfd, private) == before[1])
                    _renameat2(sfd, private, sleaf, _RENAME_NOREPLACE)
                    if ours:
                        _set_att(sfd, sleaf, e.get("source_attestation"))
            elif (before and before[0] == "present"
                  and _leaf_kind(sfd, sleaf) == stat.S_IFREG
                  and _digest_at(sfd, sleaf) == before[1]):
                # re-runnable: a crash after the move back but before the restore
                # leaves our content at the source with the wrong attestation
                if _read_attestation(self.cfg, src) != e.get("source_attestation"):
                    _set_att(sfd, sleaf, e.get("source_attestation"))
                os.fsync(sfd)
                os.fsync(dfd)
        except OSError:
            return "unresolved"
        finally:
            os.close(sfd)
            os.close(dfd)
        src_now, dst_now = _observe(self.cfg, src), _observe(self.cfg, dst)
        if intended and dst_now == tuple(intended) and src_now[0] == "absent":
            return "confirmedSuccess"
        if before and src_now == tuple(before) and dst_now == tuple(e.get("destination_before") or ()):
            return "confirmedFailure"
        return "unresolved"

    def reattest_legacy(self) -> dict:
        """Upgrade v1 (HMAC) attestations to v2, without laundering. Only a file
        whose v1 attestation verifies AND that verify_world finds nothing else
        wrong with is re-signed, for the same request, target and digest; the
        digest is re-checked through the pinned handle just before signing (a
        small window remains between that check and the attribute write).
        Anything else is refused and left as it is, still flagged."""
        res = verify_world(self.cfg, self.audit.path, self.key)
        flagged = {f["target"] for f in res["findings"]}
        upgraded, refused = [], []
        for target in res["legacy"]:
            if target in flagged:
                refused.append(target)
                continue
            opened = _open_parent(self.cfg, target)
            if opened is None:
                refused.append(target)
                continue
            pfd, leaf = opened
            try:
                fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
                try:
                    raw = os.getxattr(fd, XATTR)
                finally:
                    os.close(fd)
                a = _check_attestation(self.key, raw)
                if not a or a.get("scheme") != "legacy" or _digest_at(pfd, leaf) != a["digest"]:
                    refused.append(target)
                    continue
                _set_att(pfd, leaf, _attestation(self.key, a["rid"], target, a["digest"]))
            finally:
                os.close(pfd)
            self.audit.append({"event": "reattested", "request_id": a["rid"], "target": target,
                               "from": "v1 (HMAC)", "to": f"v2 ({self.key.ring.active})"})
            upgraded.append(target)
        return {"upgraded": upgraded, "refused": refused}

    def _settle_and_record(self, rid, verdict, resp=None):
        """E24d Part 4. Settle the intent reserved for request `rid` by B5's
        verdict: confirmedSuccess spends it, confirmedFailure (a proven
        non-effect) returns it, anything else keeps it reserved. The settlement
        is recorded BEFORE the intent moves, so a crash in between is repaired
        at startup from the same verdict (settling is idempotent)."""
        used = self._reserved.get(rid)
        if used is None:
            return None
        state = {"confirmedSuccess": "spent", "confirmedFailure": "returned"}.get(verdict, "reserved")
        line = _intent_line(used)
        rec = {"event": "intent_settled", "request_id": rid, "intent": line,
               "verdict": verdict, "state": state}
        if state == "spent":
            rec["intent_consumed"] = line
        self.audit.append(rec)
        with self._lock:
            if state != "reserved" and rid in self._reserved:
                del self._reserved[rid]
                if state == "returned":
                    self.intents = _order_intents(self.intents + [used])
                self._persist_intents()
        if resp is not None:
            resp["intent_state"] = state
            if state == "spent":
                resp["intent_consumed"] = line
            elif state == "returned":
                resp["intent_returned"] = line
        return state

    def settle_reserved(self) -> int:
        """At startup, after reconcile_pending: settle every intent a crash (or an
        unresolved outcome) left reserved, by the latest verdict recorded for its
        request. Still unresolved: it stays reserved."""
        if self.intents is None or not self._reserved or not os.path.exists(self.audit.path):
            return 0
        verdicts = {}
        for line in open(self.audit.path):
            if not line.strip():
                continue
            e = json.loads(line)
            if e.get("request_id") in self._reserved and e.get("event") in ("outcome", "reconciled"):
                v = e.get("reconciliation") or e.get("verdict")
                if not v and e.get("event") == "outcome":
                    v = {"succeeded": "confirmedSuccess", "failed": "confirmedFailure"}.get(e.get("effect"))
                verdicts[e["request_id"]] = v or "unresolved"
        n = 0
        for rid in list(self._reserved):
            if self._settle_and_record(rid, verdicts.get(rid, "unresolved")) != "reserved":
                n += 1
        return n

    def _refresh_intents(self):
        """Under self._lock, before every intent decision; returns a refusal or None.
        (1) While the broker runs, the intents file is the broker's: if it differs
        from what the broker last wrote, someone else edited it, so freeze: refuse
        intent-gated actions and never write the file again (an earlier version
        overwrote such edits, resurrecting revoked intents). (2) Apply every line
        of the revocations file (E24c): 'tool *' revokes all intents for a tool,
        an intent line revokes every identical intent. A line that cannot be read
        revokes everything: the principal meant to take something away."""
        if self.intents_path and self._intents_written is not None and not self._intents_frozen:
            try:
                current = open(self.intents_path).read()
            except OSError:
                current = None
            if current != self._intents_written:
                self._intents_frozen = True
        if self._intents_frozen:
            return ("the intents file changed outside the broker: refusing intent-gated actions; "
                    "revoke through the revocations file, or restart")
        path = self.revocations_path
        if path and os.path.exists(path):
            before = list(self.intents)
            try:
                for line in open(path):
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split()
                    if len(parts) == 2 and parts[1] == "*":
                        self.intents = [i for i in self.intents if i[0] != parts[0]]
                    else:
                        r = _parse_intent(line)
                        self.intents = [i for i in self.intents if i != r]
            except (OSError, ValueError):
                self.intents = []      # fail closed
            if self.intents != before:
                self._persist_intents()
        return None

    def _persist_intents(self) -> None:
        if self.intents_path:
            tmp = self.intents_path + ".tmp"
            with open(tmp, "w") as f:
                f.write("".join(_intent_line(i) + "\n" for i in self.intents))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.intents_path)
            _fsync_dir(self.intents_path)
            self._intents_written = open(self.intents_path).read()
            rtmp = self.intents_path + ".reserved.tmp"
            with open(rtmp, "w") as f:
                json.dump({r: _intent_line(i) for r, i in self._reserved.items()}, f, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(rtmp, self.intents_path + ".reserved")


# ---- Server -------------------------------------------------------------

MAX_REQUEST = 1 << 20   # 1 MB per proposal


class RequestLifecycleClosed(RuntimeError):
    pass


class RequestLifecycleGate:
    """Test candidate: tracks each request through local send."""

    def __init__(self):
        self._condition = threading.Condition()
        self._closing = False
        self._pending = 0

    @property
    def pending(self):
        with self._condition:
            return self._pending

    @property
    def closing(self):
        with self._condition:
            return self._closing

    @contextmanager
    def request(self):
        with self._condition:
            if self._closing:
                raise RequestLifecycleClosed(
                    "request lifecycle admission closed"
                )
            self._pending += 1

        try:
            yield
        finally:
            with self._condition:
                assert self._pending > 0
                self._pending -= 1
                self._condition.notify_all()

    def close_registration(self):
        with self._condition:
            if self._closing:
                return False
            self._closing = True
            self._condition.notify_all()
            return True

    def wait_drained(self, timeout=None):
        with self._condition:
            if not self._closing:
                raise RuntimeError(
                    "close request registration before drain"
                )
            return self._condition.wait_for(
                lambda: self._pending == 0,
                timeout=timeout,
            )


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            return self._handle_request_loop()
        except BaseException as exc:
            self.server.record_request_failure(exc)
            raise

    def _handle_request_loop(self):
        try:
            raw_cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                               struct.calcsize("3i"))
            pid, uid, gid = struct.unpack("3i", raw_cred)
            peer = {"pid": pid, "uid": uid, "gid": gid}
        except OSError:
            peer = None
        while True:
            raw = self.rfile.readline(MAX_REQUEST + 1)
            if not raw:
                break
            try:
                with self.server.connection_request(self.request):
                    if len(raw) > MAX_REQUEST:
                        self._send({"decision": "reject", "effect": "none", "error": "request too large"})
                        break
                    try:
                        obj = json.loads(raw)
                    except Exception:
                        obj = None
                    self._send(self.server.broker.handle(obj, peer))
            except RequestLifecycleClosed:
                break

    def _send(self, resp: dict) -> None:
        self.wfile.write((json.dumps(resp) + "\n").encode())
        self.wfile.flush()


class ConnectionRegistrationGate:
    """Accepted-socket accounting, no idle retirement yet."""

    def __init__(self):
        self._condition = threading.Condition()
        self._closing = False
        self._connections = set()

    def register(self, connection):
        with self._condition:
            if self._closing:
                return False
            assert connection not in self._connections
            self._connections.add(connection)
            return True

    def unregister(self, connection):
        with self._condition:
            assert connection in self._connections
            self._connections.remove(connection)
            self._condition.notify_all()

    def close_registration(self):
        with self._condition:
            if self._closing:
                return False
            self._closing = True
            self._condition.notify_all()
            return True

    def wait_drained(self, timeout=None):
        with self._condition:
            if not self._closing:
                raise RuntimeError(
                    "connection registration remains open"
                )
            return self._condition.wait_for(
                lambda: not self._connections,
                timeout=timeout,
            )

    @property
    def pending(self):
        with self._condition:
            return len(self._connections)



import sys


class _ConnectionActivity:
    """Candidate per-connection lifecycle state."""

    def __init__(self):
        self.lock = threading.Lock()
        self.state = "READING"
        self.cutoff = False


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self._request_gate = RequestLifecycleGate()
        self._connection_gate = ConnectionRegistrationGate()
        self._worker_tracking_lock = threading.Lock()
        self._worker_threads = []
        self._worker_startup_faults = []
        self._request_failure_lock = threading.Lock()
        self._request_failures = []
        self._activity_lock = threading.Lock()
        self._activities = {}
        self._retirement_failure_lock = threading.Lock()
        self._retirement_failures = []
        self._shutdown_phase_lock = threading.RLock()
        self._shutdown_phase = "RUNNING"
        self._shutdown_serving_thread = None
        super().__init__(*args, **kwargs)
    request_queue_size = 1024   # a burst larger than the backlog gets EAGAIN at connect (P10); the kernel caps this at net.core.somaxconn


    def process_request(self, request, client_address):
        # Accept-loop ownership begins before worker creation.
        if not self._connection_gate.register(request):
            self.shutdown_request(request)
            return

        worker = None
        activity_attached = False

        try:
            self._attach_activity(request)
            activity_attached = True
            worker = threading.Thread(
                target=self.process_request_thread,
                args=(request, client_address),
            )
            worker.daemon = self.daemon_threads

            # Retain the worker object before attempting startup.
            with self._worker_tracking_lock:
                self._worker_threads[:] = [
                    tracked
                    for tracked in self._worker_threads
                    if tracked.is_alive()
                ]
                self._worker_threads.append(worker)

            worker.start()

        except BaseException as exc:
            if worker is not None and worker.ident is not None:
                # A worker has been observed starting. Do not
                # unregister its connection from this thread.
                # Preserve the fault for later reconciliation.
                with self._worker_tracking_lock:
                    self._worker_startup_faults.append(
                        (worker, type(exc).__name__, str(exc))
                    )
                return

            # No worker startup was observed in this scope.
            # Remove its unused tracking record and return
            # connection cleanup to the caller's error path.
            with self._worker_tracking_lock:
                if worker is not None and worker in self._worker_threads:
                    self._worker_threads.remove(worker)

            if activity_attached:
                self._detach_activity(request)
            self._connection_gate.unregister(request)
            raise

    def worker_snapshot(self):
        with self._worker_tracking_lock:
            self._worker_threads[:] = [
                worker
                for worker in self._worker_threads
                if worker.is_alive()
            ]
            return tuple(self._worker_threads)

    def wait_workers_drained(self, timeout=None):
        deadline = (
            None if timeout is None else time.monotonic() + timeout
        )

        while True:
            workers = self.worker_snapshot()
            if not workers:
                return True

            for worker in workers:
                if deadline is None:
                    worker.join()
                    continue

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return not self.worker_snapshot()
                worker.join(timeout=remaining)

            if deadline is not None and time.monotonic() >= deadline:
                return not self.worker_snapshot()

    def startup_fault_snapshot(self):
        with self._worker_tracking_lock:
            return tuple(self._worker_startup_faults)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            # Keep this worker registered through connection cleanup.
            # Shutdown joins it after the connection gate drains, which
            # confirms the thread itself has exited.
            self._detach_activity(request)
            self._connection_gate.unregister(request)

    def close_connection_registration(self):
        return self._connection_gate.close_registration()

    def wait_connections_drained(self, timeout=None):
        return self._connection_gate.wait_drained(timeout)

    def record_request_failure(self, exc):
        record = (
            threading.get_ident(),
            type(exc).__name__,
            str(exc),
        )
        with self._request_failure_lock:
            self._request_failures.append(record)

    def request_failure_snapshot(self):
        with self._request_failure_lock:
            return tuple(self._request_failures)

    def _attach_activity(self, request):
        with self._activity_lock:
            assert request not in self._activities
            self._activities[request] = _ConnectionActivity()

    def _detach_activity(self, request):
        with self._activity_lock:
            activity = self._activities.pop(request)

        with activity.lock:
            assert activity.state != "ACTIVE"
            activity.state = "CLOSED"

    @contextmanager
    def connection_request(self, request):
        with self._activity_lock:
            activity = self._activities[request]

        # Request admission and local retirement share
        # this connection's lock.
        with activity.lock:
            if activity.cutoff or activity.state != "READING":
                raise RequestLifecycleClosed(
                    "connection admission retired"
                )

            context = self._request_gate.request()
            context.__enter__()
            activity.state = "ACTIVE"

        exception = (None, None, None)

        try:
            yield
        except BaseException:
            exception = sys.exc_info()
            raise
        finally:
            with activity.lock:
                try:
                    context.__exit__(*exception)
                finally:
                    retire_after_response = activity.cutoff
                    activity.state = (
                        "RETIRING"
                        if retire_after_response
                        else "READING"
                    )

            # Shutdown is postponed until the admitted
            # request's local response context has exited.
            if retire_after_response:
                try:
                    request.shutdown(socket.SHUT_RD)
                except OSError:
                    pass

    def shutdown_request(self, request):
        """
        Serialize socket cleanup with idle retirement.

        Rejected sockets that were never registered
        retain the inherited cleanup behavior.
        """
        with self._activity_lock:
            activity = self._activities.get(request)

            if activity is None:
                return super().shutdown_request(request)

            with activity.lock:
                return super().shutdown_request(request)

    def retire_idle_connections(self):
        """
        Candidate failure-accounted retirement.

        Requires stopped accept loop, closed global
        request admission and closed connection
        registration. Preconditions not enforced here.
        """
        count = 0
        failures = []

        with self._activity_lock:
            for request, activity in tuple(
                self._activities.items()
            ):
                with activity.lock:
                    if activity.state == "CLOSED":
                        continue

                    activity.cutoff = True

                    if activity.state != "READING":
                        continue

                    # The activity and socket remain owned
                    # while the shutdown call executes.
                    try:
                        request.shutdown(socket.SHUT_RD)
                    except OSError as exc:
                        activity.state = "RETIRE_FAILED"

                        record = (
                            id(request),
                            type(exc).__name__,
                            exc.errno,
                            str(exc),
                        )

                        with self._retirement_failure_lock:
                            self._retirement_failures.append(
                                record
                            )

                        failures.append(exc)
                    else:
                        activity.state = "RETIRING"
                        count += 1

        if failures:
            raise RuntimeError(
                f"{len(failures)} idle retirement "
                "shutdown failure(s)"
            ) from failures[0]

        return count



    def activity_snapshot(self):
        with self._activity_lock:
            entries = tuple(self._activities.items())

        result = []

        for request, activity in entries:
            with activity.lock:
                result.append((
                    request.fileno(),
                    activity.state,
                    activity.cutoff,
                ))

        return tuple(result)

    def retirement_failure_snapshot(self):
        with self._retirement_failure_lock:
            return tuple(self._retirement_failures)

    def begin_shutdown_cutoff(self, serving_thread):
        with self._shutdown_phase_lock:
            if self._shutdown_phase != "RUNNING":
                raise RuntimeError("shutdown cutoff already started")
            if (
                serving_thread.ident is None
                or not serving_thread.is_alive()
            ):
                raise RuntimeError("serving thread is not running")

            broker_barrier = getattr(
                getattr(self, "broker", None),
                "_shutdown_barrier",
                None,
            )
            if broker_barrier is None:
                raise RuntimeError(
                    "broker transaction barrier unavailable"
                )

            self._request_gate.close_registration()
            self._connection_gate.close_registration()
            broker_barrier.begin_shutdown()

            if not (
                self._request_gate.closing
                and self._connection_gate._closing
                and broker_barrier.closing
            ):
                raise RuntimeError("admission cutoff not established")

            self._shutdown_serving_thread = serving_thread
            self._shutdown_phase = "ADMISSION_CLOSED"

    def confirm_accept_stopped(self):
        with self._shutdown_phase_lock:
            if self._shutdown_phase != "ADMISSION_CLOSED":
                raise RuntimeError("invalid accept-stop phase")

            thread = self._shutdown_serving_thread
            if thread is None or thread.is_alive():
                raise RuntimeError("accept loop has not stopped")

            self._shutdown_phase = "ACCEPT_STOPPED"

    def close_listener_only(self):
        with self._shutdown_phase_lock:
            if self._shutdown_phase != "ACCEPT_STOPPED":
                raise RuntimeError("listener close out of order")

            socketserver.TCPServer.server_close(self)

            if self.socket.fileno() != -1:
                raise RuntimeError("listener closure not confirmed")

            self._shutdown_phase = "LISTENER_CLOSED"

    def retire_shutdown_idle(self):
        with self._shutdown_phase_lock:
            if self._shutdown_phase != "LISTENER_CLOSED":
                raise RuntimeError("retirement out of order")

            try:
                count = self.retire_idle_connections()
            except BaseException:
                self._shutdown_phase = "RETIREMENT_FAILED"
                raise

            if self.retirement_failure_snapshot():
                self._shutdown_phase = "RETIREMENT_FAILED"
                raise RuntimeError(
                    "retirement failure ledger nonempty"
                )

            self._shutdown_phase = "RETIREMENT_ATTEMPTED"
            return count

    def shutdown_phase_snapshot(self):
        with self._shutdown_phase_lock:
            phase = self._shutdown_phase
            thread = self._shutdown_serving_thread

        broker_barrier = getattr(
            getattr(self, "broker", None),
            "_shutdown_barrier",
            None,
        )
        return {
            "phase": phase,
            "request_admission_closed":
                self._request_gate.closing,
            "connection_admission_closed":
                self._connection_gate._closing,
            "broker_barrier_present":
                broker_barrier is not None,
            "broker_admission_closed":
                broker_barrier is not None
                and broker_barrier.closing,
            "broker_transactions_pending":
                broker_barrier.active
                if broker_barrier is not None
                else None,
            "serving_thread_stopped":
                thread is not None
                and thread.ident is not None
                and not thread.is_alive(),
            "listener_closed":
                self.socket.fileno() == -1,
            "requests_pending":
                self._request_gate.pending,
            "connections_pending":
                self._connection_gate.pending,
            "activities_remaining":
                len(self.activity_snapshot()),
            "workers_alive":
                sum(
                    worker.is_alive()
                    for worker in self.worker_snapshot()
                ),
            "startup_failures":
                len(self.startup_fault_snapshot()),
            "request_failures":
                len(self.request_failure_snapshot()),
            "retirement_failures":
                len(self.retirement_failure_snapshot()),
        }

    def shutdown_blocking_reasons(self):
        status = self.shutdown_phase_snapshot()
        reasons = []

        if status["phase"] != "RETIREMENT_ATTEMPTED":
            reasons.append("PHASE_NOT_COMPLETE")

        if not status["request_admission_closed"]:
            reasons.append("REQUEST_ADMISSION_OPEN")

        if not status["connection_admission_closed"]:
            reasons.append("CONNECTION_ADMISSION_OPEN")

        if not status["broker_barrier_present"]:
            reasons.append("BROKER_BARRIER_MISSING")
        elif not status["broker_admission_closed"]:
            reasons.append("BROKER_ADMISSION_OPEN")

        if not status["serving_thread_stopped"]:
            reasons.append("ACCEPT_LOOP_NOT_CONFIRMED_STOPPED")

        if not status["listener_closed"]:
            reasons.append("LISTENER_OPEN")

        for field, reason in (
            ("requests_pending", "REQUESTS_PENDING"),
            ("connections_pending", "CONNECTIONS_PENDING"),
            ("broker_transactions_pending",
             "BROKER_TRANSACTIONS_PENDING"),
            ("activities_remaining", "ACTIVITIES_REMAIN"),
            ("workers_alive", "WORKERS_ALIVE"),
            ("startup_failures", "WORKER_STARTUP_FAILURE"),
            ("request_failures", "REQUEST_FAILURE"),
            ("retirement_failures", "RETIREMENT_FAILURE"),
        ):
            if status[field]:
                reasons.append(reason)

        return tuple(reasons)

    def server_close(self):
        """
        Close the listener only.

        Never release descriptors in _darm_locks.
        This operation is not a custody-release API.

        It may also be called during startup cleanup,
        when the shutdown phase is still RUNNING.
        """
        with self._shutdown_phase_lock:
            socketserver.TCPServer.server_close(self)

    def release_governed_resources(self):
        """Close process-owned lock descriptors after verified local shutdown."""
        blockers = self.shutdown_blocking_reasons()
        if blockers:
            raise RuntimeError(
                "GOVERNED_RELEASE_BLOCKED:" + ",".join(blockers)
            )

        if self.socket.fileno() != -1:
            raise RuntimeError("GOVERNED_RELEASE_BLOCKED:LISTENER_OPEN")

        broker = getattr(self, "broker", None)
        if broker is None:
            raise RuntimeError("GOVERNED_RELEASE_BLOCKED:BROKER_MISSING")

        audit = broker.audit
        checkpointer = getattr(audit, "checkpointer", None)
        key = getattr(broker, "key", None)

        if checkpointer is None or key is None:
            raise RuntimeError(
                "GOVERNED_RELEASE_BLOCKED:CHECKPOINT_CONFIGURATION_MISSING"
            )
        if (
            audit.count < 1
            or audit.genesis is None
            or checkpointer.last_count != audit.count
            or checkpointer.published < 1
        ):
            raise RuntimeError(
                "GOVERNED_RELEASE_BLOCKED:TERMINAL_CHECKPOINT_UNCONFIRMED"
            )

        from .checkpoint import check_log, load_published

        checkpoints = load_published(
            checkpointer.path_for(audit.genesis)
        )
        verification = check_log(
            audit.path,
            checkpoints,
            key.ring.public_only(),
        )
        exact_terminal_checkpoint = any(
            item.get("count") == audit.count
            and item.get("head") == audit.prev
            for item in checkpoints
        )
        if (
            not verification["ok"]
            or verification["covered"] != audit.count
            or verification["entries"] != audit.count
            or not exact_terminal_checkpoint
        ):
            raise RuntimeError(
                "GOVERNED_RELEASE_BLOCKED:TERMINAL_CHECKPOINT_INVALID"
            )

        kernel = broker.kernel
        if (
            getattr(kernel, "_proc", None) is not None
            or getattr(kernel, "_cleanup_unresolved", False)
            or getattr(kernel, "_cleanup_error", "")
        ):
            raise RuntimeError(
                "GOVERNED_RELEASE_BLOCKED:KERNEL_CLEANUP_UNCONFIRMED"
            )

        lock_fds = getattr(self, "_darm_locks", [])
        for fd in tuple(lock_fds):
            fcntl.fcntl(fd, fcntl.F_GETFD)

        released = 0
        while lock_fds:
            fd = lock_fds[0]
            try:
                os.close(fd)
            except OSError as exc:
                raise RuntimeError(
                    f"GOVERNED_RELEASE_PARTIAL:{released}:"
                    f"{type(exc).__name__}: {exc}"
                ) from exc
            lock_fds.pop(0)
            released += 1

        return {"lock_descriptors_released": released}



def _parse_intent(line: str):
    """E24b: 'tool' or 'tool k=v k=v ...'. Fails closed on anything malformed:
    a constraint without '=', an empty name or value, a repeated name, or a
    path not in normal form (it could never match). Values cannot contain
    whitespace."""
    parts = line.split()
    if not parts:
        raise ValueError("empty intent")
    tool, cons = parts[0], []
    for c in parts[1:]:
        k, sep, v = c.partition("=")
        if not sep or not k or not v:
            raise ValueError(f"malformed intent constraint {c!r} in {line!r}")
        if k in PATH_KEYS and not path_in_normal_form(v):
            raise ValueError(f"intent path {v!r} is not in normal form, so it could never match")
        if k.endswith("_sha256") and not (len(v) == 64 and all(c in "0123456789abcdef" for c in v)):
            raise ValueError(f"intent digest {v!r} is not 64 lowercase hex digits, so it could never match")
        if k.startswith("if_") and k not in ("if_present", "if_absent", "if_digest"):
            raise ValueError(f"unknown premise {k!r} in {line!r}")
        if k in ("if_present", "if_absent") and not path_in_normal_form(v):
            raise ValueError(f"premise path {v!r} is not in normal form")
        if k == "if_digest":
            ppath, at, digest = v.rpartition("@")
            if not at or not path_in_normal_form(ppath) or not (
                    len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)):
                raise ValueError(f"premise {v!r} must be <normal-form path>@<64 lowercase hex digits>")
        cons.append((k, v))
    if len({k for k, _ in cons}) != len(cons):
        raise ValueError(f"repeated constraint name in intent {line!r}")
    return (tool, tuple(cons))


def _order_intents(intents) -> list:
    """Broadest first (fewest constraints), stable: the load order E24b's
    broadest_listed_first_is_consumed assumes."""
    return sorted(intents, key=lambda i: len(i[1]))


def _intent_fits(intent, tool: str, args) -> bool:
    """E24b's rule: the tool is equal, and for each constraint (k, v), some
    argument is named k and every argument named k has value v."""
    t, cons = intent

    def holds(k, v):
        if k.startswith("if_"):
            return True    # a premise: observed by the broker in the world, never read from the proposal
        # '<arg>_sha256=<digest>' binds argument <arg> by the SHA-256 of its value,
        # so content with whitespace can be pinned; completeness then rests on
        # SHA-256's collision resistance (stated in the threat model)
        name, seen = k, (lambda b: b)
        if k.endswith("_sha256"):
            name, seen = k[:-len("_sha256")], (lambda b: hashlib.sha256(b.encode()).hexdigest())
        return any(a == name for a, _ in args) and all(seen(b) == v for a, b in args if a == name)
    return t == tool and all(holds(k, v) for k, v in cons)


def _intent_line(intent) -> str:
    t, cons = intent
    return " ".join([t] + [f"{k}={v}" for k, v in cons])


def _premise_problem(cfg: BrokerConfig, intent):
    """E24d Part 3: an intent's premises (if_present=<path>, if_absent=<path>,
    if_digest=<path>@<sha256>) are observed by the broker in the world, through
    the same race-free observation as B5, and never read from the proposal.
    None if all hold, otherwise the first that does not. Evaluated under the
    broker's lock at the decision: a premise holds at the boundary, not
    throughout the effect."""
    for k, v in intent[1]:
        if k == "if_present" and _observe(cfg, v)[0] != "present":
            return f"{v} is not present"
        if k == "if_absent" and _observe(cfg, v) != ("absent", None):
            return f"{v} is not absent"
        if k == "if_digest":
            ppath, _, digest = v.rpartition("@")
            if _observe(cfg, ppath) != ("present", digest):
                return f"{ppath} does not have digest {digest[:12]}..."
    return None


def load_intents(path: str) -> list:
    return _order_intents([_parse_intent(line.strip()) for line in open(path) if line.strip()])


def verify_world(cfg: BrokerConfig, audit_path: str, key: bytes) -> dict:
    """Check the world against the log in both directions (Phase 3; probes P8, P9).
    world -> log: each attested file needs a valid MAC for its path, content
    matching its attested digest, and its request present in the log.
    log -> world: each target's latest successful logged write must be the
    one its file attests, and must still exist. Files the broker never wrote
    are not governed and not reported. Limits: filesystems without user
    xattrs carry no attestations; truncation is detectable only for requests
    whose files survive (an effect-free tail needs an external checkpoint)."""
    findings = []
    legacy = []   # v1 (HMAC) attestations still verifying during the transition
    latest, logged = _latest_entries(audit_path)   # B8: the latest entry per target, typed
    resolved = set()                                # requests whose outcome is in the log
    if audit_path and os.path.exists(audit_path):
        for line in open(audit_path):
            if line.strip():
                e = json.loads(line)
                if e.get("event") in ("outcome", "reconciled"):
                    resolved.add(e.get("request_id"))
    root = cfg.workspace
    for dirpath, _dirs, files in os.walk(root, followlinks=False):
        for name in files:
            real = os.path.join(dirpath, name)
            if os.path.islink(real) or ".darm-tmp-" in name:
                continue
            logical = LOGICAL_ROOT + os.path.relpath(real, root)
            try:
                raw = os.getxattr(real, XATTR, follow_symlinks=False)
            except OSError:
                if logical in latest:
                    findings.append({"target": logical, "finding":
                        "the log records a broker write here but the file carries no attestation"
                        if latest[logical][1] == "write" else
                        "the log records a deletion but the file exists"})
                continue
            a = _check_attestation(key, raw)
            if a is None and key is not None and key.ring.verify(raw)[1] == "unknown key":
                findings.append({"target": logical, "finding":
                    "attestation under an unknown key (not in the ring)"})
                continue
            if a is None or a.get("target") != logical:
                findings.append({"target": logical, "finding": "attestation forged or moved"})
                continue
            if a.get("scheme") == "legacy":
                legacy.append(logical)
            if hashlib.sha256(open(real, "rb").read()).hexdigest() != a["digest"]:
                findings.append({"target": logical, "finding": "content changed outside the broker"})
            if a["rid"] not in logged:
                findings.append({"target": logical, "finding":
                    "attested request missing from the log (entries truncated or deleted)"})
            elif a["rid"] not in resolved:
                findings.append({"target": logical, "finding":
                    "the file exists but its request has no recorded outcome "
                    "(the log ends before this effect was recorded)"})
            elif logical in latest and latest[logical][1] == "delete":
                findings.append({"target": logical, "finding":
                    "the log records a deletion but the file exists"})
            elif logical in latest and latest[logical][0] != a["rid"]:
                findings.append({"target": logical, "finding":
                    "file does not carry the log's latest write for this target"})
    for target, (_rid, op) in latest.items():
        if op == "write" and not os.path.exists(os.path.join(root, target[len(LOGICAL_ROOT):])):
            findings.append({"target": target, "finding": "the log records a write but the file is gone"})
    return {"ok": not findings, "findings": findings, "legacy": legacy}


def retire_legacy_secret(cfg, audit_path: str, keys) -> bool:
    """Delete <audit>.legacy.key once no file relies on it; refused while
    verify_world still lists legacy attestations. Removal is file deletion,
    not secure erasure."""
    if verify_world(cfg, audit_path, keys)["legacy"]:
        return False
    p = audit_path + ".legacy.key"
    if os.path.exists(p):
        os.remove(p)
    keys.legacy = None
    return True


def rotate_keys(audit_path: str):
    """Rotate the signing key with the broker stopped. Takes the broker's
    exclusive lock, so it is refused while a broker is running (a running broker
    holds the old private key in memory). Generates a new signing key, keeps the
    old public key in the ring, and rewrites the private key file. The old
    private key is gone from memory and from the key file; it is not securely
    erased from the disk's free space. Returns (old key id, new key id)."""
    lock = _claim(audit_path)
    try:
        keys = _load_or_create_keys(audit_path)
        old = keys.ring.active
        keys.ring.rotate()
        keys.ring.save(audit_path + ".key", audit_path + ".pub.json")
        return old, keys.ring.active
    finally:
        os.close(lock)


def _claim(path: str) -> int:
    """Exclusive ownership of a broker state file (fixes probe P4)."""
    fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise RuntimeError(f"{path} is owned by another running broker; refusing to start")
    return fd


def serve(cfg: BrokerConfig, socket_path: str, audit_path: str,
          kernel_path: Optional[str] = None, intents_path: Optional[str] = None,
          checkpoint_sink: Optional[str] = None, checkpoint_every: int = 100,
          revocations_path: Optional[str] = None) -> _Server:
    locks = [_claim(audit_path)]
    if intents_path:
        try:
            locks.append(_claim(intents_path))
        except RuntimeError:
            os.close(locks[0])
            raise
    if os.path.exists(socket_path):
        os.remove(socket_path)
    srv = _Server(socket_path, _Handler)
    srv._darm_locks = locks
    try:
        key = _load_or_create_keys(audit_path)
    except Exception:
        # Close the listener here; close the owned lock descriptors below.
        # Never let cleanup replace the original startup error.
        try:
            srv.server_close()
        except OSError:
            pass
        for fd in locks:
            try:
                os.close(fd)
            except OSError:
                pass        # already closed by server_close
        raise
    os.chmod(socket_path, 0o600)
    srv.broker = Broker(cfg, KernelClient(kernel_path), AuditLog(audit_path),
                        load_intents(intents_path) if intents_path else None, intents_path, key)
    if checkpoint_sink:
        from .checkpoint import Checkpointer
        srv.broker.audit.checkpointer = Checkpointer(key.ring, checkpoint_sink, checkpoint_every)
    srv.broker.revocations_path = revocations_path
    srv.broker.reconcile_pending()
    srv.broker.settle_reserved()                # E24d: settle what a crash left reserved
    if checkpoint_sink:
        srv.broker.audit.checkpoint_now()      # startup: cover everything already on disk
    return srv


def coordinate_shutdown(server, serving_thread, drain_timeout=10.0):
    """Coordinate broker shutdown after the accept loop stops.

    Process-owned lock descriptors are released only after the
    local drain, terminal checkpoint verification, and kernel cleanup.
    No external supervisor holds lock custody after process exit.
    """
    import math
    import time

    if (
        isinstance(drain_timeout, bool)
        or not isinstance(drain_timeout, (int, float))
        or not math.isfinite(drain_timeout)
        or drain_timeout < 0
    ):
        raise ValueError("drain_timeout must be finite and nonnegative")

    if threading.current_thread() is serving_thread:
        raise RuntimeError("shutdown must run outside the serving thread")

    deadline = time.monotonic() + drain_timeout

    def remaining():
        return max(0.0, deadline - time.monotonic())

    try:
        server.begin_shutdown_cutoff(serving_thread)
        server.shutdown()
        serving_thread.join(timeout=remaining())
        if serving_thread.is_alive():
            return {
                "state": "INCOMPLETE_ACCEPT_STOP",
                "blockers": ("ACCEPT_LOOP_NOT_CONFIRMED_STOPPED",),
            }

        server.confirm_accept_stopped()
        server.close_listener_only()
        server.retire_shutdown_idle()

        connections_drained = server.wait_connections_drained(
            timeout=remaining()
        )
        requests_drained = server._request_gate.wait_drained(
            timeout=remaining()
        )
        workers_drained = server.wait_workers_drained(
            timeout=remaining()
        )
        broker_barrier = getattr(
            server.broker, "_shutdown_barrier", None
        )
        broker_transactions_drained = (
            broker_barrier is not None
            and broker_barrier.wait_drained(timeout=remaining())
        )
        blockers = server.shutdown_blocking_reasons()

        if (
            not connections_drained
            or not requests_drained
            or not workers_drained
            or not broker_transactions_drained
            or blockers
        ):
            return {
                "state": "INCOMPLETE_DRAIN",
                "connections_drained": connections_drained,
                "requests_drained": requests_drained,
                "workers_drained": workers_drained,
                "broker_transactions_drained":
                    broker_transactions_drained,
                "blockers": blockers,
            }
    except Exception as exc:
        return {
            "state": "INCOMPLETE_SHUTDOWN_PHASE",
            "error": f"{type(exc).__name__}: {exc}",
        }

    audit = server.broker.audit
    checkpointer = getattr(audit, "checkpointer", None)
    published_before = (
        getattr(checkpointer, "published", None)
        if checkpointer is not None
        else None
    )

    stop_error = None
    checkpoint_error = None
    try:
        audit.append({"event": "stop"})
    except Exception as exc:
        stop_error = f"{type(exc).__name__}: {exc}"
    else:
        try:
            checkpoint_error = audit.checkpoint_now()
        except Exception as exc:
            checkpoint_error = f"{type(exc).__name__}: {exc}"

    def record_kernel_cleanup_failure(error):
        if checkpointer is None:
            try:
                audit.append({
                    "event": "kernel_cleanup_failed",
                    "error": error,
                })
            except Exception as exc:
                return {
                    "state": "KERNEL_CLEANUP_FAILED_UNRECORDED",
                    "error": error,
                    "record_error": f"{type(exc).__name__}: {exc}",
                    "release_authorized": False,
                }
            return {
                "state": "KERNEL_CLEANUP_FAILED_CHECKPOINT_UNAVAILABLE",
                "error": error,
                "release_authorized": False,
            }

        published_before_failure = getattr(
            checkpointer, "published", None
        )
        try:
            audit.append({
                "event": "kernel_cleanup_failed",
                "error": error,
            })
            failure_checkpoint_error = audit.checkpoint_now()
        except Exception as exc:
            return {
                "state": "KERNEL_CLEANUP_FAILED_UNRECORDED",
                "error": error,
                "record_error": f"{type(exc).__name__}: {exc}",
                "release_authorized": False,
            }

        if failure_checkpoint_error:
            return {
                "state": "KERNEL_CLEANUP_FAILED_CHECKPOINT_FAILED",
                "error": error,
                "checkpoint_error": failure_checkpoint_error,
                "release_authorized": False,
            }

        if (
            not isinstance(published_before_failure, int)
            or checkpointer.last_count != audit.count
            or checkpointer.published <= published_before_failure
        ):
            return {
                "state": "KERNEL_CLEANUP_FAILED_CHECKPOINT_UNCONFIRMED",
                "error": error,
                "audit_count": audit.count,
                "checkpoint_count": checkpointer.last_count,
                "release_authorized": False,
            }

        return {
            "state": "KERNEL_CLEANUP_FAILED_CHECKPOINTED",
            "error": error,
            "release_authorized": False,
        }

    try:
        kernel_closed = server.broker.kernel.close()
    except Exception as exc:
        return record_kernel_cleanup_failure(
            f"{type(exc).__name__}: {exc}"
        )

    if not kernel_closed:
        return record_kernel_cleanup_failure(
            getattr(
                server.broker.kernel,
                "_cleanup_error",
                "unknown cleanup error",
            )
        )

    if stop_error is not None:
        return {
            "state": "INCOMPLETE_FINALIZATION",
            "error": stop_error,
            "kernel_closed": True,
            "release_authorized": False,
        }

    if checkpointer is None:
        return {
            "state": "STOP_RECORDED_CHECKPOINT_UNAVAILABLE",
            "kernel_closed": True,
            "release_authorized": False,
        }

    if checkpoint_error:
        return {
            "state": "STOP_RECORDED_CHECKPOINT_FAILED",
            "error": checkpoint_error,
            "kernel_closed": True,
            "release_authorized": False,
        }

    if (
        not isinstance(published_before, int)
        or checkpointer.last_count != audit.count
        or checkpointer.published <= published_before
    ):
        return {
            "state": "STOP_RECORDED_CHECKPOINT_UNCONFIRMED",
            "audit_count": audit.count,
            "checkpoint_count": checkpointer.last_count,
            "kernel_closed": True,
            "release_authorized": False,
        }

    try:
        release = server.release_governed_resources()
    except Exception as exc:
        return {
            "state": "GOVERNED_RESOURCE_RELEASE_FAILED",
            "error": f"{type(exc).__name__}: {exc}",
            "resources_released": False,
            "kernel_closed": True,
        }

    return {
        "state": "GRACEFUL_SHUTDOWN_COMPLETE",
        "resources_released": True,
        "lock_descriptors_released":
            release["lock_descriptors_released"],
        "terminal_checkpoint_count": audit.count,
        "kernel_closed": True,
    }

def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(prog="darm-broker",
                                 description="Run the DARM broker: it holds the tools, asks the DARM kernel, and executes only what the kernel admits.")
    ap.add_argument("--config", required=True, help="JSON: policy, credential_tools, workspace")
    ap.add_argument("--registry", required=True, help="principal-registered values, one per line; a line may "
                    "begin with a tool name (read_file /workspace/notes.txt) to vouch for that tool only")
    ap.add_argument("--socket", default="/tmp/darm-broker.sock")
    ap.add_argument("--audit", default="darm-broker-audit.jsonl")
    ap.add_argument("--intents", help="principal-held single-use intents, one per line: a tool, optionally with the exact arguments it authorizes (E24 to E24d)")
    ap.add_argument("--checkpoint-sink",
                    help="directory to publish signed audit checkpoints to; it protects the log "
                         "only if this host cannot rewrite it")
    ap.add_argument("--checkpoint-every", type=int, default=100,
                    help="publish a checkpoint every N audit records; fewer than N of the newest "
                         "records are unprotected at any time")
    ap.add_argument("--revocations",
                    help="append-only file of revocations the principal writes and the broker only "
                         "reads: an intent line revokes identical intents, 'tool *' all for a tool")
    a = ap.parse_args()
    import signal
    # Signals before serving starts are remembered. Once armed,
    # they trigger coordinated shutdown from the main thread.
    state = {
        "armed": False,
        "pending": False,
        "shutting_down": False,
    }

    def _stop(signum, frame):
        if state["armed"] and not state["shutting_down"]:
            raise SystemExit(0)
        state["pending"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    cfg = BrokerConfig.load(a.config, a.registry)
    try:
        srv = serve(cfg, a.socket, a.audit, intents_path=a.intents,
                    checkpoint_sink=a.checkpoint_sink, checkpoint_every=a.checkpoint_every,
                    revocations_path=a.revocations)
    except RuntimeError as e:   # a refusal to start (the log or intents held by another broker): say so plainly
        raise SystemExit(f"darm-broker: {e}")
    cfg_hash, reg_hash = sha256_file(a.config), sha256_file(a.registry)
    srv.broker.audit.append({"event": "start", "config_sha256": cfg_hash,
                             "registry_sha256": reg_hash})
    _pause = os.environ.get("DARM_TEST_PAUSE_AFTER_START")   # test hook: widens the window
    if _pause:                                               # between start and the try, so
        import time as _time                                 # sigterm_window can hit it
        _time.sleep(float(_pause))                           # deterministically; unset otherwise
    serving_thread = threading.Thread(
        target=srv.serve_forever,
        kwargs={"poll_interval": 0.5},
        name="darm-broker-serve",
        daemon=True,
    )
    try:
        serving_thread.start()
        state["armed"] = True
        if state["pending"]:
            raise SystemExit(0)
        print(f"darm-broker listening on {a.socket}")
        print(f"  config sha256   {cfg_hash}")
        print(f"  registry sha256 {reg_hash}")
        serving_thread.join()
    finally:
        state["shutting_down"] = True
        try:
            result = coordinate_shutdown(
                srv, serving_thread, drain_timeout=10.0
            )
        finally:
            srv.server_close()

        print(f"darm-broker shutdown: {result['state']}")
        if result["state"] != "GRACEFUL_SHUTDOWN_COMPLETE":
            raise SystemExit(
                f"darm-broker: shutdown incomplete: {result}"
            )


# ---- Agent-side client ----------------------------------------------------

class BrokerClient:
    """What the agent holds: a socket path. No tools, no credentials."""

    def __init__(self, socket_path: str = "/tmp/darm-broker.sock"):
        self.socket_path = socket_path

    def propose(self, tool: str, args: dict) -> dict:
        """Nothing sent: reject (nothing can have happened). Sent, but no
        valid reply: unknown (the effect may have happened)."""
        import socket
        msg = {"tool": tool, "args": [[k, str(v)] for k, v in args.items()]}
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(self.socket_path)
        except Exception as e:
            return {"decision": "reject", "effect": "none", "error": f"broker unavailable: {e}"}
        try:
            with s:
                s.sendall((json.dumps(msg) + "\n").encode())
                data = b""
                while not data.endswith(b"\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            return json.loads(data)
        except Exception as e:
            return {"decision": "unknown", "effect": "unknown",
                    "error": f"no valid reply after sending: {e}"}

if __name__ == "__main__":
    main()
