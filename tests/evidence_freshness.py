"""Freshness and disclosure of the evidence (Paper III findings E1-02 and E1-04), against a
real broker. Predictions first.

E1-02: byte-exact prefixes of a valid log verified, including one that ended after a write's
prepared record but before its outcome, while the written file existed. Fixed: verify_world
reports a file whose request has no recorded outcome, and audit checks the log against the
published checkpoints (--checkpoints), warning when none are given.
E1-04: checkpoint publication failures sat in a valid log while audit and report said nothing.
Fixed: audit counts them as findings and report warns."""
import json, os, shutil, subprocess, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, ROOT)
import darm_guard.broker as B
import darm_guard.checkpoint as C
from darm_guard.kernel import KernelClient

D = "/tmp/darmdemo"
env = dict(os.environ, PYTHONPATH=ROOT)
cli = [sys.executable, "-m", "darm_guard.cli"]
results = []


def check(label, got, predicted):
    results.append(got == predicted)
    print(f"  {label}: {got}   (predicted {predicted})")


def fresh(path):
    for f in (path, path + ".key", path + ".pub.json", path + ".legacy.key", path + ".lock"):
        if os.path.exists(f):
            os.remove(f)


def write(b, name):
    r = b.handle({"tool": "write_file", "args": [["path", "/workspace/reports/" + name], ["content", name]]})
    assert r.get("effect") == "succeeded", r


def audit(*args):
    r = subprocess.run(cli + ["audit", *args], env=env, capture_output=True, text=True)
    return r.returncode, r.stdout


cfg = B.BrokerConfig.load(f"{D}/config.json", f"{D}/registry.txt")
keys = B.Keys.generate()

print("1-5. E1-02: shortened logs")
S = f"{D}/fr_sink"; shutil.rmtree(S, ignore_errors=True)
L = f"{D}/fr.jsonl"; fresh(L)
keys.ring.save(L + ".key", L + ".pub.json")
log = B.AuditLog(L)
log.checkpointer = C.Checkpointer(keys.ring, S, 2)
b = B.Broker(cfg, KernelClient(), log, None, None, keys)
write(b, "fr1.md")
write(b, "fr2.md")
cpfile = log.checkpointer.path_for(log.genesis)
lines = open(L).read().splitlines()
events = [json.loads(x).get("event") for x in lines]
last_prepared = max(i for i, e in enumerate(events) if e == "prepared")
P = f"{D}/fr_prepared_only.jsonl"
open(P, "w").write("\n".join(lines[:last_prepared + 1]) + "\n")      # ends after fr2's prepared record
shutil.copy(L + ".pub.json", P + ".pub.json")
rc, out = audit("--audit", P, "--config", f"{D}/config.json", "--registry", f"{D}/registry.txt")
check("1 prepared-only prefix while the file exists: refused, and says why",
      (rc, "no recorded outcome" in out), (1, True))
rc, out = audit("--audit", L, "--checkpoints", cpfile)
check("2 the whole log against its checkpoints: holds", (rc, "extends all" in out), (0, True))
cps = C.load_published(cpfile)
cut = cps[-1]["count"] - 1
T = f"{D}/fr_truncated.jsonl"
open(T, "w").write("\n".join(lines[:cut]) + "\n")                     # a byte-exact prefix
shutil.copy(L + ".pub.json", T + ".pub.json")
rc, out = audit("--audit", T)
check("3 the same prefix without checkpoints: chain intact, but the gap is stated",
      (rc, "hash chain: intact" in out, "a shortened copy of this log would pass" in out), (0, True, True))
rc, out = audit("--audit", T, "--checkpoints", cpfile)
check("4 the prefix against the checkpoints: truncation found", (rc, "truncated below" in out), (1, True))
rc, out = audit("--audit", T, "--require-checkpoints")
check("5 --require-checkpoints without checkpoints: fails", rc, 1)

print("6-8. E1-04: checkpoint publication failures")
BAD = f"{D}/fr_bad_sink"; F = f"{D}/fr_fail.jsonl"; fresh(F)
shutil.rmtree(BAD, ignore_errors=True)
open(BAD, "w").write("not a directory")                               # publishing here fails
keys.ring.save(F + ".key", F + ".pub.json")
fa = B.AuditLog(F); fa.checkpointer = C.Checkpointer(keys.ring, BAD, 2)
fb = B.Broker(cfg, KernelClient(), fa, None, None, keys)
write(fb, "ff1.md"); write(fb, "ff2.md")
os.remove(BAD)
n_failed = sum(1 for x in open(F) if '"checkpoint_failed"' in x)
check("6 the failures are in the log", n_failed > 0, True)
rc, out = audit("--audit", F)
check("7 audit discloses them and does not pass", (rc, "failed publication" in out), (1, True))
rep = subprocess.run(cli + ["report", "--audit", F], env=env, capture_output=True, text=True).stdout
check("8 report warns about them", "WARNING: the broker failed to publish" in rep, True)

for p in (L, P, T, F):
    fresh(p)
shutil.rmtree(S, ignore_errors=True)
print(f"\n{sum(results)}/{len(results)} as predicted")
sys.exit(0 if all(results) else 1)
