# Anonymity & Threat Model

This document is honest on purpose. CypherStack protects a specific
thing — the link between an author and their words — against specific
adversaries. It does not promise magic, and the limits below are part
of the design, not fine print to hide.

## 1. What anonymity means here

- **Pseudonymity by default.** You are `anon-<12 hex chars of your
  public key>`. No name, no email, no phone number is ever asked for,
  because there is no account to attach it to.
- **No identity to leak.** There is no user table, no registration log,
  no password database. A breach of a node yields public posts and
  nothing about who wrote or read them.
- **Keys, not accounts.** Your Ed25519 private key is generated locally
  and never transmitted. Losing it loses the pseudonym; stealing it
  steals the pseudonym. Guard it like a diary key.

## 2. What the system does

| Protection | How |
| ---------- | --- |
| No real-name link | No field for a name exists anywhere in the protocol. |
| No account to subpoena | There is no company and no user database. |
| No reader logs by default | Nodes log nothing: no IPs, no user agents, no access log. |
| Content integrity | Hash (CID) + Ed25519 signature; forgery is detectable by anyone. |
| No central takedown | No global delete switch exists to be pressured or seized. |
| Metadata minimisation | Posts carry only author key, title, body, tags, timestamp. No IP, no device info, no location. |
| Tor-friendly | Plain HTTP, no cookies, no fingerprinting headers; nodes can run as onion services. |

## 3. What the system does NOT protect against

Read this before relying on CypherStack for anything high-stakes.

- **Endpoint compromise.** If your device is seized or infected, your
  private key and drafts can be taken. No protocol survives a
  compromised endpoint. Use full-disk encryption, keep backups
  offline, and consider a dedicated device for sensitive publishing.
- **Writing-style fingerprinting (stylometry).** Your word choice,
  punctuation, and rhythm can identify you across pseudonyms. The
  protocol cannot fix how you write. If this matters, vary your
  style, keep posts short, or have someone else edit them.
- **Network observation (v0.1).** A node sees the IP that fetches or
  publishes a post over plain HTTP. An observer watching your network
  can see *that* you contacted a node. **Use Tor** (or a trusted VPN)
  when this matters: the protocol works unchanged over Tor, and nodes
  can run as onion services (see `docs/TOR.md`).
- **A global passive adversary.** No v0.1 system resists an adversary
  watching the whole internet. CypherStack raises the cost of
  identifying an author; it does not make it impossible.
- **Correlation by timing and content.** Publishing a post minutes
  after an event, about that event, narrows who you are. The
  protocol cannot hide *what* you know or *when* you knew it.
- **Key loss and theft.** There is no recovery. Back up the private
  key offline, on paper or in a password manager — never in a chat
  message or an email.
- **Malicious nodes.** A node can refuse to serve a post, or lie about
  what it holds. It cannot forge a post, alter one undetected, or
  learn who you are beyond the IP you connected from. Use several
  nodes; distrust each one individually.
- **Legal risk is yours to assess.** The project is designed to
  operate where anonymity is lawful and on volunteer infrastructure
  spread across many jurisdictions, with no single jurisdiction to
  capture it. It takes no position on any local law beyond that
  design. **Check your own law before publishing.** Anonymity is a
  shield the protocol offers; whether you may lawfully hold that
  shield where you live is a question for you and, if needed, a
  lawyer — not for this README.

## 4. Adversaries considered

| Adversary | Can they… | Mitigation |
| --------- | --------- | ---------- |
| A platform that wants to delete a post | No — no delete switch exists. | Replication across volunteers. |
| A government that seizes one node | Get public posts; learn nothing about authors or readers. | No logs, no accounts, many nodes, many countries. |
| A government that seizes ALL known nodes | Only if the network is tiny — run a node, grow the network. | Decentralization is a numbers game; help us win it. |
| A node operator who alters a post | No — verification rejects it everywhere. | Hash + signature, checked by every reader. |
| An attacker who forges a post as you | No — without your private key the signature fails. | Ed25519; keep the key safe. |
| An observer of your network traffic | See that you contacted a node (v0.1, plain HTTP). | Tor / VPN. |
| Someone who knows your writing style | Possibly identify you from the text itself. | Stylometry awareness; see §3. |

## 5. Practical guidance for authors at risk

1. Publish over Tor, from a device that is not your daily phone.
2. Never reuse a pseudonym across contexts that could be linked.
3. Never include identifying details in a post (names, places, dates
   only you would know).
4. Back up your private key offline. Test the backup.
5. Assume anything you publish is public forever. It is — that is
   the point. Write accordingly.

## 6. Responsible disclosure

If you find a flaw in this threat model or in the code, see
`SECURITY.md`. Reports are welcome, and honest limits are a feature:
if something here is wrong, we would rather fix the document than
keep a false promise.
