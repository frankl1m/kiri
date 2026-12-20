#!/usr/bin/env python3
"""Load checks for developers: the engine's large parts kept busy, each answer
compared with what it has to be. Nothing runs this by itself, in CI neither;
tests/stress.sh has the races. It needs Python 3.9 and the docker command
only, so it also runs on Windows.

    python3 tests/stress-load.py                     # every part, then all at once: about 4 minutes
    python3 tests/stress-load.py host-ports udp      # only these
    python3 tests/stress-load.py --extreme           # 60 s each part, 32 workers: about 13 minutes
    python3 tests/stress-load.py http --extreme      # how much a busy server's port takes
    python3 tests/stress-load.py http --rate 5000    # at that many a second; fails if it can't
    python3 tests/stress-load.py --seconds 60 --workers 16

--extreme is for a computer with nothing else to do: it may fail for want of
CPU, memory or disk and not for a fault of Kiri's. host-ports keeps its pace.

The parts:
  host-ports  host.docker.internal from three networks, open and closed ports
              of this computer mixed: a closed one is refused, an open one
              answers, and the service sees one connection for each client
              (Mac and Windows; elsewhere containers have no such relay)
  tcp         a published port: what comes back is what was sent, 1 byte to 1 MB
              (70 KB on Windows, where WSL's own relay carries it)
  http        a published nginx, from as many processes as it takes to ask
              thousands of times a second: each answer whole and right, how
              many a second, and how long half, 99 in 100 and all of them take;
              on connections kept open, and with a new one for each request
  udp         a published UDP port: no answer is another's, few are lost
  network     containers find each other by name while others join and leave
  exec        docker exec: its output, its errors and its exit code
  logs        docker logs -f from the first line to the last, none missing
  files       docker cp both ways, and a volume from one container to the next
  build       images built at once, each with its own files
  runs        docker run --rm: its output and exit code, and nothing left

The engine is the docker command's own (DOCKER_CONTEXT, DOCKER_HOST). It only
touches what it makes (label kiri-load), and removes it, but for the images it
starts from and the build cache. They come from KIRI_TEST_REGISTRY (default
public.ecr.aws/docker/library). Exits 1 if anything failed. It can't see the engine's
own memory, descriptors or threads: look at those beside it.
"""
import argparse
import collections
import hashlib
import json
import os
import pathlib
import platform
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

IMAGE = "python:3.13-alpine"
NGINX = "nginx:alpine"
RATE = 0  # --rate: requests a second asked of http, 0 for as many as it can
RUN = f"kiri-load-{uuid.uuid4().hex[:6]}"
LABEL = f"kiri-load={RUN}"
STOP = threading.Event()  # Ctrl-C: the workers end, then everything is removed
LIMIT = 90  # seconds for any one command


def docker(*args, data=None, ok=True, limit=LIMIT):
    """The command's result; with `ok`, anything but success is an error."""
    r = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=limit)
    if ok and r.returncode:
        raise RuntimeError(f"docker {args[0]} exited {r.returncode}: {r.stderr.decode(errors='replace').strip()[-200:]}")
    return r


def out(*args, **kw):
    return docker(*args, **kw).stdout.decode().strip()


def same(got, want, what):
    if got != want:
        raise AssertionError(f"{what}: {str(got)[:80]!r}, not {str(want)[:80]!r}")


class Part:
    """A part's count of rounds, its failures, and its slowest round."""

    def __init__(self, name):
        self.name, self.lock = name, threading.Lock()
        self.rounds, self.slowest, self.failed, self.note = 0, 0.0, collections.Counter(), ""

    def fail(self, why):
        with self.lock:
            self.failed[why] += 1

    def keep(self, seconds, workers, work):
        """`work(worker, round)` again and again in each worker, for `seconds`."""
        end = time.monotonic() + seconds

        def worker(w):
            n = 0
            while time.monotonic() < end and not STOP.is_set():
                began = time.monotonic()
                try:
                    work(w, n)
                except Exception as e:  # noqa: BLE001 - every kind is a finding
                    self.fail(f"{type(e).__name__}: {e}"[:300])
                n += 1
                with self.lock:
                    self.rounds += 1
                    self.slowest = max(self.slowest, time.monotonic() - began)

        threads = [threading.Thread(target=worker, args=(w,)) for w in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()


def container(*args, command=("sleep", "3600")):
    """A container of ours in the background: its id."""
    return out("run", "-d", "--init", "--label", LABEL, *args, IMAGE, *command)


def python(code):
    return ("python3", "-u", "-c", code)


def published(cid, port):
    host, port = out("port", cid, port).splitlines()[0].rsplit(":", 1)
    return host, int(port)


def until(what, test, limit=30):
    end = time.monotonic() + limit
    while not test():
        if time.monotonic() > end:
            raise RuntimeError(f"{what}: not in {limit} s")
        time.sleep(0.1)


# --- the parts: each takes its Part, how long and with how many workers ---

HOST_CLIENT = """
import collections, socket, sys, threading, time
opened, closed, end = int(sys.argv[1]), list(map(int, sys.argv[2].split(","))), time.time() + int(sys.argv[3])
seen, lock = collections.Counter(), threading.Lock()
def call(port, want, n):
    t = time.time(); s = socket.socket(); s.settimeout(20)
    try:
        s.connect(("host.docker.internal", port))
        if want == "refused": got = "open"
        else:
            m = b"%d-%d" % (threading.get_ident(), n); s.sendall(m); s.shutdown(socket.SHUT_WR); b = b""
            while d := s.recv(65536): b += d
            got = "answered" if b == b"hi " + m else "wrong answer"
    except ConnectionRefusedError: got = "refused"
    except OSError as e: got = repr(e)
    s.close()
    with lock:
        seen[f"{want}: {got}"] += 1
        seen["slowest ms"] = max(seen["slowest ms"], int((time.time() - t) * 1000))
def opens(n=0):
    while time.time() < end: call(opened, "answered", n); n += 1; time.sleep(0.1)
def shut(i, n=0):
    while time.time() < end: call(closed[(i + n) % len(closed)], "refused", n); n += 1; time.sleep(0.02)
ts = [threading.Thread(target=opens) for _ in range(4)] + [threading.Thread(target=shut, args=(i,)) for i in range(40)]
[t.start() for t in ts]; [t.join() for t in ts]
for k, v in seen.items(): print(v, k)
"""


def host_ports(part, seconds, _workers):
    # A service on this computer's loopback only. The pauses keep it under the
    # ports a system has for its own calls (16384 for 2 minutes on Windows).
    taken = collections.Counter()
    server = socket.create_server(("127.0.0.1", 0), backlog=512)

    def answer(conn):
        with conn:
            got = b""
            while d := conn.recv(65536):
                got += d
            conn.sendall(b"hi " + got)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                if server.fileno() < 0:
                    return
                continue
            taken["connections"] += 1
            threading.Thread(target=answer, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    free = [socket.create_server(("127.0.0.1", 0)) for _ in range(8)]
    closed = ",".join(str(s.getsockname()[1]) for s in free)
    for s in free:
        s.close()
    net = f"{RUN}-host"
    docker("network", "create", "--label", LABEL, net)
    notes = []
    for network in ("bridge", net, "host"):
        before = taken["connections"]
        each = max(5, seconds // 3)
        said = out("run", "--rm", "-i", "--label", LABEL, "--network", network, IMAGE, "python3", "-", str(server.getsockname()[1]), closed, str(each),
                   data=HOST_CLIENT.encode(), limit=each + LIMIT)
        seen = {k: int(n) for n, k in (line.split(" ", 1) for line in said.splitlines())}
        slowest, answered = seen.pop("slowest ms"), seen.get("answered: answered", 0)
        for k, n in seen.items():
            part.rounds += n
            if k not in ("answered: answered", "refused: refused"):
                part.failed[f"{network}, {k}"] += n
        time.sleep(1)
        if taken["connections"] - before != answered:
            part.fail(f"{network}: the service saw {taken['connections'] - before} connections for {answered} clients")
        part.slowest = max(part.slowest, slowest / 1000)
        notes.append(f"{network.replace(RUN + '-host', 'own')} {answered} answered, {seen.get('refused: refused', 0)} refused")
    server.close()
    part.note = "; ".join(notes)


TCP_ECHO = """
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self):
        while d := self.request.recv(65536): self.request.sendall(d)
class S(socketserver.ThreadingTCPServer): request_queue_size = 256; daemon_threads = True
S(("0.0.0.0", 9000), H).serve_forever()
"""


def tcp(part, seconds, workers):
    addr = published(container("-p", "127.0.0.1::9000", command=python(TCP_ECHO)), "9000/tcp")

    # On Windows a port of 127.0.0.1 is served by WSL's own relay, for any program
    # in WSL. It drops what is still to come once the client has closed its side,
    # and stops for good with much to carry both ways at once.
    wsl = sys.platform == "win32"
    sizes = (1, 100, 1500, 70_000) + (() if wsl else (1_000_000,))

    def ask(data):
        with socket.create_connection(addr, 20) as s:
            def send():
                s.sendall(data)
                if not wsl:
                    s.shutdown(socket.SHUT_WR)

            sender = threading.Thread(target=send)
            sender.start()
            got, n = hashlib.sha256(), 0
            while (n < len(data) or not wsl) and (d := s.recv(65536)):
                got.update(d)
                n += len(d)
            sender.join()
            return got.digest()

    until("the service", lambda: quiet(lambda: ask(b"x") == hashlib.sha256(b"x").digest()))

    def work(_w, n):
        data = os.urandom(sizes[n % len(sizes)])
        if ask(data) != hashlib.sha256(data).digest():
            raise AssertionError(f"{len(data)} bytes came back different")
        time.sleep(0.02)

    part.keep(seconds, workers, work)


def quiet(test):
    try:
        return test()
    except OSError:
        return False


HTTP_CLIENT = """
import collections, json, socket, struct, sys, threading, time
host, port, seconds, threads, rate, keep, body = sys.argv[1], *map(int, sys.argv[2:7]), sys.argv[7].encode()
seen, took, lock, began = collections.Counter(), [], threading.Lock(), time.perf_counter()
end = began + seconds
ask = b"GET /load HTTP/1.1\\r\\nHost: load\\r\\nConnection: " + (b"keep-alive" if keep else b"close") + b"\\r\\n\\r\\n"
def connect():
    s = socket.create_connection((host, port), 20); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s
def drop(s):
    # With a reset: thousands left in TIME_WAIT would use up this computer's ports.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)); s.close()
def one(s):
    s.sendall(ask); got = b""
    while b"\\r\\n\\r\\n" not in got or len(got) < got.index(b"\\r\\n\\r\\n") + 4 + len(body):
        d = s.recv(65536)
        if not d: return False, "the answer was cut short"
        got += d
    head, _, rest = got.partition(b"\\r\\n\\r\\n")
    if not head.startswith(b"HTTP/1.1 200 "): return False, head.split(b"\\r\\n")[0].decode(errors="replace")
    return b"connection: close" not in head.lower(), "ok" if rest == body else "a wrong body"
def worker(i):
    s, n, mine, times = None, 0, collections.Counter(), []
    while True:
        due = began + (n * threads + i) / rate if rate else time.perf_counter()
        n += 1
        if due >= end or time.perf_counter() >= end: break
        if due > time.perf_counter(): time.sleep(due - time.perf_counter())
        try:
            s = s or connect(); alive, what = one(s)
        except OSError as e: alive, what = False, repr(e)
        # From when it was due: a request that waits for the one before has waited.
        times.append(time.perf_counter() - due); mine[what] += 1
        if s and not (alive and keep):
            try: drop(s)
            except OSError: s.close()
            s = None
    if s: s.close()
    with lock: seen.update(mine); took.extend(times)
ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
[t.start() for t in ts]; [t.join() for t in ts]
print(json.dumps([seen, [round(t * 1000, 2) for t in took]]))
"""


def http(part, seconds, workers):
    body = uuid.uuid4().hex * 32
    cid = out("run", "-d", "--label", LABEL, "-p", "127.0.0.1::80", NGINX)
    docker("exec", "-i", cid, "sh", "-c", "cat > /usr/share/nginx/html/load", data=body.encode())
    host, port = published(cid, "80/tcp")

    until("nginx", lambda: quiet(lambda: b" 200" in first(host, port)))
    processes = max(1, min(workers // 2, os.cpu_count() or 1))
    notes = []
    for keep in (1, 0):
        each = max(2, seconds // 2)
        args = [sys.executable, "-c", HTTP_CLIENT, host, str(port), str(each), "8", str(-(-RATE // processes)), str(keep), body]
        clients = [subprocess.Popen(args, stdout=subprocess.PIPE) for _ in range(processes)]
        seen, took = collections.Counter(), []
        for c in clients:
            said, _ = c.communicate(timeout=each + LIMIT)
            if c.returncode:
                part.fail("a client ended badly")
                continue
            s, t = json.loads(said)
            seen.update(s)
            took += t
        took.sort()
        if not took:
            part.fail("no answers")
            continue
        good, rate = seen.pop("ok", 0), len(took) / each
        part.rounds += len(took)
        part.slowest = max(part.slowest, took[-1] / 1000)
        kind = "kept open" if keep else "one each"
        for why, n in seen.items():
            part.failed[f"{kind}: {why}"] += n
        if RATE and good / each < RATE * 0.95:
            part.fail(f"{kind}: {good / each:.0f} a second, not {RATE}")
        notes.append(f"{kind} {rate:.0f}/s, p50 {took[len(took) // 2]:.1f} ms, p99 {took[len(took) * 99 // 100]:.1f} ms, max {took[-1]:.0f} ms")
    part.note = f"{processes * 8} connections; " + "; ".join(notes)


def first(host, port):
    with socket.create_connection((host, port), 5) as s:
        s.sendall(b"GET /load HTTP/1.0\r\n\r\n")
        return s.recv(100)


UDP_ECHO = """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 9000))
while True:
    d, a = s.recvfrom(65536); s.sendto(d, a)
"""


def udp(part, seconds, workers):
    addr = published(container("-p", "127.0.0.1::9000/udp", command=python(UDP_ECHO)), "9000/udp")
    lost = collections.Counter()

    def ask(s, data):
        s.sendto(data, addr)
        try:
            while (got := s.recv(65536)) != data:
                # One of its own to an earlier question, late, is no fault.
                if got[:8] != data[:8] or got[:10] == data[:10]:
                    raise AssertionError("an answer for somebody else, or damaged")
            return True
        except (socket.timeout, ConnectionResetError):
            return False

    def sock():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        return s

    with sock() as s:
        until("the service", lambda: ask(s, b"first---00"))

    def work(w, n):
        with sock() as s:
            for i in range(20):
                if not ask(s, f"{w:04}{n:04}{i:02}".encode() + os.urandom(random.choice((0, 500, 1400)))):
                    lost["n"] += 1

    part.keep(seconds, workers, work)
    sent = part.rounds * 20
    part.note = f"{lost['n']} of {sent} lost"
    if lost["n"] * 100 > sent:
        part.fail(f"more than 1 in 100 lost: {lost['n']} of {sent}")


def network(part, seconds, workers):
    net = f"{RUN}-net"
    docker("network", "create", "--label", LABEL, net)
    name = f"{RUN}-server"
    container("--network", net, "--name", name, command=python(TCP_ECHO))
    client = container("--network", net)
    ask = f"import socket;s=socket.create_connection(('{name}',9000),10);s.sendall(b'x'*9);s.shutdown(1);print(sum(len(d) for d in iter(lambda:s.recv(99),b'')))"
    until("the service", lambda: docker("exec", client, *python(ask), ok=False).returncode == 0)

    def work(w, n):
        if w % 2:
            same(out("exec", client, *python(ask)), "9", "by name")
        else:
            same(out("run", "--rm", "--label", LABEL, "--network", net, IMAGE, *python(ask)), "9", "from a new container")

    part.keep(seconds, workers, work)


def exec_(part, seconds, workers):
    cid = container()

    def work(w, n):
        size = (10, 5000, 300_000)[n % 3]
        data = (b"%d" % (w % 10)) * size
        r = docker("exec", "-i", cid, "sh", "-c", f"cat; echo err-{w}-{n} >&2; exit {n % 100}", data=data, ok=False)
        same((r.returncode, r.stderr.decode().strip(), len(r.stdout)), (n % 100, f"err-{w}-{n}", size), "exit code, errors, output")
        same(r.stdout == data, True, "the output is its own")

    part.keep(seconds, workers, work)


def logs(part, seconds, workers):
    def work(w, n):
        lines = 3000
        name = f"{RUN}-log-{w}-{n}"
        container("--name", name, command=("sh", "-c", f"i=0; while [ $i -lt {lines} ]; do echo line $i; i=$((i+1)); done"))
        try:
            want = [f"line {i}" for i in range(lines)]
            same(out("logs", "-f", name).splitlines() == want, True, "every line once and in order, followed")
            same(out("logs", "--tail", "5", name).splitlines(), want[-5:], "the last lines")
        finally:
            docker("rm", "-f", name)

    part.keep(seconds, max(2, workers // 2), work)


def files(part, seconds, workers):
    cid = container()
    with tempfile.TemporaryDirectory() as tmp:

        def work(w, n):
            data = os.urandom((1, 5000, 2_000_000)[n % 3])
            here, back = pathlib.Path(tmp, f"{w}"), pathlib.Path(tmp, f"{w}-back")
            here.write_bytes(data)
            docker("cp", str(here), f"{cid}:/tmp/{w}")
            docker("cp", f"{cid}:/tmp/{w}", str(back))
            same(back.read_bytes() == data, True, "a file copied in and out is the same")
            volume = f"{RUN}-vol-{w}-{n}"
            docker("volume", "create", "--label", LABEL, volume)
            try:
                docker("run", "--rm", "-i", "--label", LABEL, "-v", f"{volume}:/v", IMAGE, "sh", "-c", "cat > /v/f; sync", data=data)
                got = out("run", "--rm", "--label", LABEL, "-v", f"{volume}:/v:ro", IMAGE, "sha256sum", "/v/f").split()[0]
                same(got, hashlib.sha256(data).hexdigest(), "a volume's file in the next container")
            finally:
                docker("volume", "rm", "-f", volume)

        part.keep(seconds, max(2, workers // 2), work)


def build(part, seconds, workers):
    def work(w, n):
        tag, word = f"{RUN}-build:{w}-{n}", uuid.uuid4().hex
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, "word").write_text(word)
            pathlib.Path(tmp, "Dockerfile").write_text(f"FROM {IMAGE}\nLABEL {LABEL}\nCOPY word /word\nRUN cp /word /again && echo {word} > /said\n")
            docker("build", "-q", "-t", tag, tmp)
        try:
            same(out("run", "--rm", "--label", LABEL, tag, "cat", "/word", "/again", "/said"), word * 3, "the image's files")
        finally:
            docker("rmi", "-f", tag)

    part.keep(seconds, max(2, workers // 2), work)


def runs(part, seconds, workers):
    def work(w, n):
        r = docker("run", "--rm", "--label", LABEL, "--label", f"{RUN}=runs", IMAGE, "sh", "-c", f"echo {w}-{n}; exit {n % 100}", ok=False)
        same((r.returncode, r.stdout.decode().strip()), (n % 100, f"{w}-{n}"), "exit code and output")

    part.keep(seconds, workers, work)
    until("every --rm container gone", lambda: not out("ps", "-aq", "--filter", f"label={RUN}=runs"))


PARTS = {"host-ports": host_ports, "tcp": tcp, "http": http, "udp": udp, "network": network, "exec": exec_, "logs": logs, "files": files, "build": build, "runs": runs}


def clean():
    """Removes what is ours, and says what could not be."""
    left = []
    for kind, remove in ((("ps", "-aq"), ("rm", "-f")), (("network", "ls", "-q"), ("network", "rm")), (("volume", "ls", "-q"), ("volume", "rm", "-f")), (("images", "-q"), ("rmi", "-f"))):
        if ids := sorted(set(out(*kind, "--filter", f"label={LABEL}", ok=False).split())):
            docker(*remove, *ids, ok=False)
            left += out(*kind, "--filter", f"label={LABEL}", ok=False).split()
    return left


def run(name, seconds, workers):
    part = Part(name)
    try:
        PARTS[name](part, seconds, workers)
    except Exception as e:  # noqa: BLE001 - a part that can't go on is a failure of its own
        part.fail(f"it ended: {type(e).__name__}: {e}"[:300])
    if not part.rounds:
        part.fail("nothing was tested")
    return part


def report(part, when):
    print(f"{'FAIL' if part.failed else 'ok  '} {part.name} {when}: {part.rounds} rounds, slowest {part.slowest:.1f} s{'; ' + part.note if part.note else ''}", flush=True)
    for why, n in part.failed.most_common(8):
        print(f"       {n} x {why}", flush=True)
    return not part.failed


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("parts", nargs="*", metavar="part", help=", ".join(PARTS))
    args.add_argument("--extreme", action="store_true", help="60 seconds and 32 workers, unless given")
    args.add_argument("--seconds", type=int, help="for each part, and three times that all at once (default 12)")
    args.add_argument("--workers", type=int, help="default 8")
    args.add_argument("--rate", type=int, default=0, help="requests a second for http to ask (default as many as it can)")
    args = args.parse_args()
    global RATE
    RATE = args.rate
    args.seconds = args.seconds or (60 if args.extreme else 12)
    args.workers = args.workers or (32 if args.extreme else 8)
    if unknown := set(args.parts) - set(PARTS):
        sys.exit(f"no such part: {', '.join(sorted(unknown))}")
    names = args.parts or list(PARTS)
    engine = out("version", "--format", "{{.Server.Version}}, kernel {{.Server.KernelVersion}}")
    if "host-ports" in names and platform.system() == "Linux":
        names.remove("host-ports")
        print("skip host-ports: only on a Mac and on Windows")
        if not names:
            sys.exit("nothing to test")
    registry = os.environ.get("KIRI_TEST_REGISTRY", "public.ecr.aws/docker/library")
    for image in (IMAGE, NGINX) if "http" in names else (IMAGE,):
        if docker("image", "inspect", image, ok=False).returncode:
            had = not docker("image", "inspect", f"{registry}/{image}", ok=False).returncode
            if not had:
                docker("pull", "-q", f"{registry}/{image}", limit=600)
            docker("tag", f"{registry}/{image}", image)
            if not had:
                docker("rmi", f"{registry}/{image}")
    print(f"engine {engine}; {args.workers} workers, {args.seconds} s each part", flush=True)
    good = True
    try:
        for name in names:
            good &= report(run(name, args.seconds, args.workers), "alone")
            clean()
        if len(names) > 1:
            done = []
            few = max(2, args.workers // 4)
            threads = [threading.Thread(target=lambda n=n: done.append(run(n, args.seconds * 3, few))) for n in names]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            for part in sorted(done, key=lambda p: names.index(p.name)):
                good &= report(part, "with the rest")
    finally:
        STOP.set()
        for t in threading.enumerate():
            if t is not threading.current_thread() and not t.daemon:
                t.join(LIMIT)
        left = clean()
    if left:
        good = False
        print(f"FAIL {len(left)} containers, networks, volumes or images could not be removed")
    print("all good" if good else "something failed")
    sys.exit(not good)


if __name__ == "__main__":
    main()
