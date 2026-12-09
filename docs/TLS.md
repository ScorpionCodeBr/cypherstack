# TLS for volunteer nodes

CypherStack posts are self-verifying: a signature, not a transport,
is what makes a post trustworthy. TLS does not change that — a post
fetched over plain HTTP is exactly as trustworthy as one fetched
over HTTPS, because the signature is checked either way. What TLS
*does* change is who can watch the traffic: without it, anyone on
the path between reader and node (a Wi-Fi operator, an ISP, a
middlebox) can see which posts a reader requests and which posts a
node holds. With it, they see only that *some* encrypted traffic
flows to the node. See `docs/ANONYMITY.md` for the full picture.

There are two ways to run a node over TLS. Pick one.

## Option A — reverse proxy (recommended for public nodes)

Keep the node on localhost and let a proxy terminate TLS with a
publicly trusted certificate. The node itself does not change, and
readers' browsers verify the certificate with no extra steps.

### Caddy (one install, automatic HTTPS)

Install Caddy (see <https://caddyserver.com/docs/install>), then
copy `docs/examples/Caddyfile` and replace `node.example.org` with
your domain:

```caddy
node.example.org {
    reverse_proxy 127.0.0.1:8777
}
```

Run the node and Caddy:

```sh
python scripts/run_node.py --name node-example --port 8777
caddy run --config docs/examples/Caddyfile
```

Caddy obtains and renews a Let's Encrypt certificate automatically
when the domain points at your server. The node stays on
`127.0.0.1` — it is never reachable directly from the internet.

### nginx (alternative)

With nginx and certbot:

```sh
sudo apt install nginx certbot python3-certbot-nginx
sudo cp docs/examples/nginx.conf /etc/nginx/sites-available/cypherstack
sudo ln -s /etc/nginx/sites-available/cypherstack /etc/nginx/sites-enabled/
sudo certbot --nginx -d node.example.org
```

Replace `node.example.org` in `docs/examples/nginx.conf` with your
domain. Certbot obtains the certificate and renews it automatically.

## Option B — built-in TLS (private or gossip-only nodes)

Pass a certificate and key to the node and it serves HTTPS itself:

```sh
python scripts/run_node.py --name node-private --port 8777 \
    --tls-cert /etc/cypherstack/cert.pem \
    --tls-key /etc/cypherstack/key.pem
```

The certificate must be PEM. You can use a Let's Encrypt certificate
(issued with certbot in standalone mode, for example) or generate a
self-signed one for testing and private gossip:

```sh
python -c "from cypherstack.tls import generate_self_signed_cert; \
    generate_self_signed_cert('cert.pem', 'key.pem')"
```

A self-signed certificate encrypts the transport but proves nothing
about *who* runs the node, so it is wrong for a public reader-facing
node — use Option A for that. It is right for a private node whose
operators exchanged the certificate out of band: a peer that gossips
with such a node trusts the certificate explicitly:

```sh
python scripts/run_node.py --name node-private --port 8778 \
    --tls-cert cert.pem --tls-key key.pem \
    --peer https://127.0.0.1:8777 --tls-cafile peer-cert.pem
```

A node with a certificate but no key (or vice versa) refuses to
start: a half-configured TLS setup must never silently fall back to
plain HTTP. Likewise, gossip with an `https://` peer whose
certificate is not trusted fails closed — the sync returns nothing —
rather than downgrading to plaintext or to unverified TLS. There is
no "trust everything" mode, because that would look secure while a
middlebox reads everything.

## What TLS does and does not protect

| | |
| --- | --- |
| **Protects** | Reading habits: which posts a reader requests, and when. Node inventory: which posts a node holds, as seen from the wire. Content in transit from passive observers. |
| **Does not protect** | A post's existence from the node that stores it — the node sees every request it serves, TLS or not. A reader from a node that logs (nodes log nothing by default, but a modified node could). An author from anyone: posts are public and signed by design. |

In short: TLS hides traffic from observers. It does not hide
anything from the node itself, and it was never meant to. The
anonymity model — no accounts, no logs, client-side moderation —
is unchanged; see `docs/ANONYMITY.md`.

## Checking a node

`GET /info` reports whether a node serves TLS:

```sh
curl https://node.example.org/info
# {"node": "...", "posts": 42, ..., "tls": true, "version": "cypherstack/0.1"}
```

A node bound to a public address without TLS prints a warning at
startup. It still starts — the operator may have their own TLS in
front — but the warning is there because the traffic is readable.
