#!/usr/bin/env python3
"""A full listing of a bind-mounted Mac directory returns every entry that stays put,
exactly once, while other entries in the same directory are added, renamed and removed.

POSIX leaves it open whether entries added or removed during a listing show up, but an entry
that is there the whole time must be returned, and returned once. On macOS, Apple's virtiofs
server numbers entries per open handle and starts over on an offset it did not just hand out,
so the guest's directory cache and its resumed listings used to lose such entries, or
return them twice (#1152).

Driven by tests/bind-readdir-churn.sh. Modes (the directory is the first argument):

  fill DIR N              create N stable files (run on the Mac: much faster than over virtiofs)
  writer DIR SECS         churn DIR: add a directory, rename a file over an entry, remove it
  guest DIR N SECS W      W writers in this container churn DIR while it is listed repeatedly
  list DIR N SECS         list DIR repeatedly (something else, say the Mac, is churning it)
  mid DIR N               a create and an unlink in DIR in the middle of a listing
  two DIR N               two listings under way at once, with a change between them
  fresh DIR               a change made here is in the next listing (the listing kept from before is not stale)
  follow DIR OUT K        list DIR until marker-k appears and then goes, for k in 1..K, and tell OUT (run in the container)
  driver DIR OUT K        make and remove marker-k in DIR on the Mac, waiting for follow to see each (run on the Mac)

The modes that check something print "ok", or what went wrong, and exit 1 on a failure.
"""
import os
import subprocess
import sys
import tempfile
import time


def stable_names(n):
    return {f"stable-{i:05d}" for i in range(n)}


def writer(base, secs):
    end, i = time.time() + secs, 0
    while time.time() < end:
        d = tempfile.mkdtemp(prefix="tmpdir", dir=base)  # add a directory
        p = os.path.join(d, "f")
        with open(p, "w") as fh:
            fh.write("x" * 100)
        os.rename(p, os.path.join(base, f"churn-{os.getpid()}-{i % 50}"))  # rename over an entry
        os.rmdir(d)  # remove the directory
        i += 1
    print(f"writer rounds: {i}")


def check(names, stable):
    """What is wrong with one listing, or None."""
    seen = set(names)
    missing = len(stable - seen)
    # A churn entry may be listed twice if it was renamed over mid-listing; a stable one never.
    dups = len(names) - len(seen)
    stable_dups = len([n for n in names if n in stable]) - len(stable & seen)
    if missing or stable_dups:
        return f"{missing} of {len(stable)} stable entries missing, {stable_dups} listed twice ({dups} repeats in all)"
    return None


def listing_loop(base, stable, secs):
    lists, bad, first = 0, 0, None
    end = time.time() + secs
    while time.time() < end:
        why = check(os.listdir(base), stable)
        lists += 1
        if why:
            bad += 1
            first = first or why
    return lists, bad, first


def mode_guest(base, n, secs, writers):
    stable = stable_names(n)
    ws = [subprocess.Popen([sys.executable, "-I", __file__, "writer", base, str(secs)], stdout=subprocess.PIPE, text=True)
          for _ in range(writers)]
    lists, bad, first = listing_loop(base, stable, secs)
    rounds = []
    for w in ws:
        out = w.communicate()[0]
        rounds.append(int(out.rsplit(":", 1)[1]) if w.returncode == 0 and "writer rounds:" in out else 0)
    if not all(rounds):
        return f"a writer in this container did not run ({rounds} rounds): there was no churn to list under"
    if lists < 3:
        return f"only {lists} listings in {secs} s"
    return f"{bad} of {lists} listings under churn from this container were wrong, e.g. {first}" if bad else None


def mode_list(base, n, secs):
    lists, bad, first = listing_loop(base, stable_names(n), secs)
    if lists < 3:
        return f"only {lists} listings in {secs} s"
    return f"{bad} of {lists} listings under churn from the Mac were wrong, e.g. {first}" if bad else None


def mode_mid(base, n):
    """The entries a reader has returned must not come back when a create or an unlink in the
    same directory lands in the middle of its listing, from another handle or its own."""
    stable = stable_names(n)
    os.listdir(base)  # a first, complete listing: the guest may cache it
    for round_ in range(20):
        names = []
        with os.scandir(base) as it:
            for i, e in enumerate(it):
                names.append(e.name)
                if i == 120:  # a few getdents calls in (musl reads about 50 entries at a time)
                    p = os.path.join(base, f"mid-{os.getpid()}-{round_}")
                    open(p, "w").close()
                    os.unlink(p)
                    os.listdir(base)  # another handle lists meanwhile
        why = check(names, stable)
        if why:
            return f"listing {round_} with a create and an unlink in the middle: {why}"
    # rewinddir: a second pass over the same handle sees the whole directory again.
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for pass_ in (1, 2):
            names = os.listdir(fd)
            why = check(names, stable)
            if why:
                return f"pass {pass_} over one handle: {why}"
    finally:
        os.close(fd)
    return None


def mode_two(base, n):
    """Two handles list at once, and a create lands between: each gets the stable entries once.
    (The directory's kept listing is dropped by the create; the first handle still reads the old one.)"""
    stable = stable_names(n)
    os.listdir(base)
    for round_ in range(10):
        first = []
        it = os.scandir(base)
        for i, e in enumerate(it):
            first.append(e.name)
            if i == 60:
                break
        p = os.path.join(base, f"two-{os.getpid()}-{round_}")
        open(p, "w").close()
        second = os.listdir(base)
        os.unlink(p)
        third = os.listdir(base)
        first += [e.name for e in it]
        it.close()
        for who, names in (("the handle under way", first), ("the one that started after the create", second),
                           ("the one after the unlink", third)):
            why = check(names, stable)
            if why:
                return f"round {round_}, {who}: {why}"
    return None


def mode_fresh(base):
    """What changed here before a listing began is in it: neither a listing kept from before nor
    a handle that lists again over the same directory serves a stale one."""
    names = os.listdir(base)
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i in range(40):
            a, b = os.path.join(base, f"fresh-{os.getpid()}-{i}"), os.path.join(base, f"fresh-{os.getpid()}-{i}r")
            os.listdir(base)  # a listing that may be kept
            open(a, "w").close()
            if os.path.basename(a) not in os.listdir(base) or os.path.basename(a) not in os.listdir(fd):
                return f"{i}: a file created before the listing is not in it"
            os.rename(a, b)
            now = os.listdir(base)
            if os.path.basename(a) in now or os.path.basename(b) not in now:
                return f"{i}: a rename made before the listing is not in it"
            os.mkdir(a)
            if os.path.basename(a) not in os.listdir(base):
                return f"{i}: a directory made before the listing is not in it"
            os.rmdir(a)
            os.unlink(b)
            now = os.listdir(base)
            if os.path.basename(a) in now or os.path.basename(b) in now:
                return f"{i}: an entry removed before the listing is still in it"
    finally:
        os.close(fd)
    if sorted(os.listdir(base)) != sorted(names):
        return "the directory does not end up as it began"
    return None


def touch(path):
    open(path, "w").close()


def wait_for(cond, secs):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.005)
    return False


def mode_follow(base, out, k):
    """In the container: see the Mac's markers come and go, each in a fresh listing."""
    for i in range(1, k + 1):
        m = f"marker-{i}"
        if not wait_for(lambda: m in os.listdir(base), 20):
            return f"{m}, made on the Mac, did not show in a listing in 20 s"
        touch(os.path.join(out, f"seen-{i}"))
        if not wait_for(lambda: m not in os.listdir(base), 20):
            return f"{m}, removed on the Mac, was still in the listing after 20 s"
        touch(os.path.join(out, f"gone-{i}"))
    return None


def mode_driver(base, out, k):
    """On the Mac: make and remove markers, and time how long the container takes to list each."""
    worst = 0.0
    for i in range(1, k + 1):
        for step, act in (("seen", lambda: touch(os.path.join(base, f"marker-{i}"))),
                          ("gone", lambda: os.unlink(os.path.join(base, f"marker-{i}")))):
            t = time.time()
            act()
            if not wait_for(lambda: os.path.exists(os.path.join(out, f"{step}-{i}")), 25):
                return f"the container did not report marker-{i} as {step} in 25 s"
            worst = max(worst, time.time() - t)
    print(f"slowest change to show in a listing: {worst * 1000:.0f} ms", file=sys.stderr)
    return None


def main():
    mode, base = sys.argv[1], sys.argv[2]
    if mode == "fill":
        os.makedirs(base, exist_ok=True)
        for name in stable_names(int(sys.argv[3])):
            open(os.path.join(base, name), "w").close()
        return
    if mode == "writer":
        writer(base, float(sys.argv[3]))
        return
    if mode == "guest":
        why = mode_guest(base, int(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]))
    elif mode == "list":
        why = mode_list(base, int(sys.argv[3]), float(sys.argv[4]))
    elif mode == "mid":
        why = mode_mid(base, int(sys.argv[3]))
    elif mode == "two":
        why = mode_two(base, int(sys.argv[3]))
    elif mode == "fresh":
        why = mode_fresh(base)
    elif mode == "follow":
        why = mode_follow(base, sys.argv[3], int(sys.argv[4]))
    elif mode == "driver":
        why = mode_driver(base, sys.argv[3], int(sys.argv[4]))
    else:
        sys.exit(f"unknown mode {mode}")
    if why:
        print(f"FAIL {why}")
        sys.exit(1)
    print("ok")


if __name__ == "__main__":
    main()
