#!/usr/bin/env python3
"""Prove the desktop opt-in network with three real processes.

Three installed-app processes (``python -m cypherstack.desktop``),
separate data directories and ephemeral loopback ports, no central
node and no default peer:

1. a signed post is published in A;
2. B stores A's address and C stores only B's, with the network
   still off — nothing syncs, and ``sync_now`` is refused;
3. B switches on and syncs: A's post arrives in B;
4. C switches on and syncs only with B: A's post arrives in C,
   verified by signature and CID — transitive gossip A -> B -> C;
5. C publishes its own post and syncs: the bounded push carries it
   to B, so a post written in the app leaves the machine;
6. a second post appears in A, B switches off, C syncs again: the
   post does not arrive — off stops the chain.

All three live on one machine here, which is the only way loopback
apps can meet directly; across machines they meet through a
volunteer node both can reach (see ``cypherstack/desktop.py``).
Exits 0 only if every step held.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cypherstack.identity import Identity  # noqa: E402
from cypherstack.post import Post  # noqa: E402


def call(url: str, payload: dict | None = None,
         app_header: bool = False) -> tuple[int, dict]:
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    if app_header:
        headers["X-CypherStack-App"] = "1"
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def control(base: str, **payload) -> tuple[int, dict]:
    return call(f"{base}/app/network", payload, app_header=True)


def cids(base: str) -> set[str]:
    status, listing = call(f"{base}/posts")
    assert status == 200, listing
    return set(listing["cids"])


def start_app(work: Path, name: str, web: Path) -> tuple[subprocess.Popen, str]:
    ready = work / f"{name}.ready.json"
    env = {**os.environ, "CYPHERSTACK_WEB_DIR": str(web),
           "PYTHONPATH": str(ROOT)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "cypherstack.desktop",
         "--data", str(work / name), "--host", "127.0.0.1",
         "--port", "0", "--ready-file", str(ready)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    for _ in range(200):
        if ready.exists():
            info = json.loads(ready.read_text())
            return proc, info["url"].rstrip("/")
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early:\n{proc.stdout.read()}")
        time.sleep(0.1)
    raise RuntimeError(f"{name} never became ready")


def main() -> int:
    checks = []

    def check(label: str, held: bool) -> None:
        checks.append(held)
        print(f"  {'OK ' if held else 'FAIL'}  {label}")

    with tempfile.TemporaryDirectory(prefix="cypherstack-proof-") as tmp:
        work = Path(tmp)
        web = work / "web"
        web.mkdir()
        (web / "index.html").write_text("<h1>CypherStack</h1>\n")
        procs = []
        try:
            a_proc, a = start_app(work, "a", web)
            b_proc, b = start_app(work, "b", web)
            c_proc, c = start_app(work, "c", web)
            procs = [a_proc, b_proc, c_proc]
            print(f"three desktop processes: A={a} B={b} C={c}")

            author = Identity.generate()
            post = Post.create(author, "First post from A",
                               "Signed in A, read in C.")
            status, _ = call(f"{a}/post", post.to_dict())
            check(f"signed post published in A ({post.cid[:19]}...)",
                  status == 200 and post.cid in cids(a))

            print("network off everywhere:")
            control(b, action="add_peer", url=a)
            control(c, action="add_peer", url=b)
            status, refused = control(b, action="sync_now")
            check("sync_now while off is refused (network_off)",
                  status == 400
                  and refused.get("error_code") == "network_off")
            time.sleep(1.0)
            check("B and C still hold nothing",
                  not cids(b) and not cids(c))
            _, status_b = call(f"{b}/app/network")
            check("B stored the peer without connecting "
                  "(last_sync is null)",
                  status_b["enabled"] is False
                  and status_b["peers"][0]["last_sync"] is None)

            print("B on, then C on (C knows only B):")
            control(b, action="enable")
            control(b, action="sync_now")
            check("A's post arrived in B", post.cid in cids(b))
            control(c, action="enable")
            _, status_c = control(c, action="sync_now")
            check("A's post arrived in C via B (A -> B -> C)",
                  post.cid in cids(c))
            _, served = call(f"{c}/post/{post.cid}")
            arrived = Post.from_dict(served)
            check("the copy in C verifies: same CID, valid signature, "
                  "same author",
                  arrived.cid == post.cid and arrived.verify()
                  and arrived.author == author.public_key_hex)
            check("C reports the peer honestly "
                  f"(posts_received={status_c['peers'][0]['posts_received']}, "
                  f"last_error={status_c['peers'][0]['last_error']})",
                  status_c["peers"][0]["posts_received"] >= 1
                  and status_c["peers"][0]["last_error"] is None
                  and status_c["peers"][0]["last_sync"] is not None)

            print("push: a post written in C leaves C:")
            own = Post.create(Identity.generate(), "Written in C",
                              "Pushed to B on sync.")
            call(f"{c}/post", own.to_dict())
            control(c, action="sync_now")
            check("B now holds C's post", own.cid in cids(b))

            print("off stops the chain:")
            second = Post.create(author, "Second post from A",
                                 "B is off; this must not reach C.")
            call(f"{a}/post", second.to_dict())
            control(b, action="disable")
            control(c, action="sync_now")
            time.sleep(0.5)
            check("B never pulled the second post",
                  second.cid not in cids(b))
            check("C never received it either",
                  second.cid not in cids(c))
        finally:
            for proc in procs:
                proc.terminate()
            for proc in procs:
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
    held = all(checks) and len(checks) == 11
    print(f"\n{'PROVED' if held else 'FAILED'}: "
          f"{sum(checks)}/{len(checks)} checks, three real processes, "
          "no central node")
    return 0 if held else 1


if __name__ == "__main__":
    raise SystemExit(main())
