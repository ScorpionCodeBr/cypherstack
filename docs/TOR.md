# Running a node as a Tor onion service

A CypherStack node can run as a Tor onion service: readers and peers
reach it only through the Tor network, its real IP address never
appears anywhere, and no exit node is involved. Onion services are
end-to-end encrypted by Tor itself, so plain HTTP *inside* the onion
circuit is already private — that is why an onion-service node does
not need a TLS certificate, and why the peer directory accepts
`http://<56-char>.onion:8777` addresses alongside clearnet ones.

This guide covers the operator side. The code side is
`cypherstack/tor.py` (SOCKS5 client, standard library only), the
`tor_proxy` / `onion_address` options on `VolunteerNode`, and the
`--tor-proxy` / `--onion-address` flags on `scripts/run_node.py`.

The installed desktop app reaches `.onion` peers too: with Tor
running, set `CYPHERSTACK_TOR_PROXY=127.0.0.1:9050` before opening
it and the launcher passes `--tor-proxy` to the local app (or pass
the flag directly to `python -m cypherstack.desktop`). Without a
proxy, an `.onion` peer — trailing dot included — is refused at the
door and its name never reaches a clearnet resolver; clearnet peers
still go direct and see the person's IP.

## 1. Install Tor

Debian / Ubuntu:

```sh
sudo apt install tor
```

macOS (Homebrew):

```sh
brew install tor
```

Tor is **not** bundled with CypherStack and the library never starts
it. That is deliberate: a daemon that can de-anonymize its operator
should be installed and configured by the operator, not by a
publishing library.

## 2. Create the hidden service

Add to `/etc/tor/torrc` (or `$(brew --prefix)/etc/tor/torrc`):

```
HiddenServiceDir /var/lib/tor/cypherstack/
HiddenServicePort 80 127.0.0.1:8777
```

Then restart Tor and read the address it generated:

```sh
sudo systemctl restart tor
sudo cat /var/lib/tor/cypherstack/hostname
# aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion
```

The node keeps listening on `127.0.0.1:8777` — Tor forwards to it.
Nothing about the node changes except how the outside world reaches
it. Keep the node bound to localhost: the onion service *is* the
public face, and binding a public address as well would leak the
node's real IP to anyone who connects directly.

The hidden-service private key lives in
`/var/lib/tor/cypherstack/` (the `hs_ed25519_secret_key` file). Back
it up like any identity key: whoever holds it *is* that onion
address. Lose it and the address is gone for good.

## 3. Run the node with Tor

```sh
python scripts/run_node.py --name node-onion --port 8777 \
    --tor-proxy 127.0.0.1:9050 \
    --onion-address aaaa...aaaa.onion \
    --peer http://bbbb...bbbb.onion:8777
```

- `--tor-proxy` is the SOCKS5 address of the local Tor daemon
  (default port 9050; Tor Browser uses 9150). It is how this node
  reaches `.onion` peers.
- `--onion-address` is the address from step 2. The node advertises
  it in `GET /info` (`onion_address` / `onion_url`) so readers and
  peers can find it; it does not change what the node binds to.
- `--peer` accepts `.onion` base URLs exactly like clearnet ones,
  and the signed peer directory accepts them too
  (see `docs/PEER_DIRECTORY.md`).

Verify it works from another machine (or the same one, through Tor):

```sh
curl --socks5-hostname 127.0.0.1:9050 \
    http://aaaa...aaaa.onion:8777/info
```

`--socks5-hostname` matters: plain `--socks5` resolves the name
locally first, which fails for `.onion` and leaks the name to your
DNS resolver. The node itself always sends the name to the proxy —
a `.onion` peer with no `--tor-proxy` is simply unreachable (sync
returns 0, publish returns False) rather than resolved on the
clearnet.

## 4. What Tor does and does not do here

| Claim | True? |
|---|---|
| The node's real IP is hidden from readers and peers. | Yes — they only ever see the onion address. |
| Traffic between peers is encrypted. | Yes — by the Tor circuit, even over plain HTTP. |
| A post's author is hidden from the node that stores it. | No — the post carries the author's public key by design; see `docs/ANONYMITY.md` for the author-side advice (publish over Tor, from a device that is not your daily phone). |
| Tor makes the node fast. | No — expect seconds per gossip round, not milliseconds. Onion circuits are slower than direct connections; `scripts/run_node.py --sync-every` defaults to 60 seconds, which is fine. |
| Tor makes the node untouchable. | No — the operator's machine, the Tor daemon's configuration, and the hidden-service key are still the operator's responsibility. |

Two operational warnings:

- **Do not run the same node identity on clearnet and onion.**
  If `http://203.0.113.10:8777` and `http://aaaa...onion:8777`
  serve the same posts with the same node name and peer list, an
  observer can link the onion address to the IP address. Pick one
  face per node.
- **Do not mix identities in one Tor daemon.** A node and a
  personal browser sharing one Tor instance share circuits and
  timing. Operators who care about separation run a dedicated Tor
  daemon for the node (its own `torrc`, its own data directory).

## 5. HTTPS over onion (rarely needed)

If a peer serves `https://<....onion>`, the node verifies the
certificate inside the Tor tunnel, like any HTTPS peer
(`--tls-cafile` for a self-signed one). A public certificate for a
`.onion` name is not generally available, so in practice onion
peers use plain HTTP — which is fine, because the circuit itself
provides the encryption and the onion address itself provides the
authentication. Do not add TLS to an onion service expecting it to
add anonymity; it adds a certificate to manage and nothing else.

## 6. Troubleshooting

- **`.onion` peer never syncs, sync returns 0.** Check that Tor
  is running (`systemctl status tor`), that `--tor-proxy` points
  at its SOCKS port, and that the peer's onion address is right.
  Test with `curl --socks5-hostname` as in step 3.
- **The node starts but `/info` shows `"tor": false`.** The node
  was started without `--tor-proxy`. Restart with the flag.
- **`Socks5Error: proxy requires authentication`.** Something
  other than Tor is listening on that port. Point `--tor-proxy`
  at Tor's SOCKS port (9050 by default), not at an HTTP proxy.
- **Tor is slow.** That is normal. A post still propagates — a
  gossip round just takes longer. Do not lower `--sync-every`
  below a few seconds to compensate; it only loads the circuit.
