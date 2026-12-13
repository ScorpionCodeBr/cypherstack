# Jurisdiction Model

## 1. The core idea

Most publishing platforms are *somewhere*: a company, incorporated in
a country, with servers in a datacenter, subject to that country's
courts. That "somewhere" is the handle by which the platform is
grabbed — subpoenaed, fined, blocked, or shut down.

CypherStack is deliberately *nowhere in particular*:

- **No central company.** There is no legal entity that owns the
  network, employs its operators, or can be ordered to delete a post.
  The project is open-source code and a protocol; the network is
  whoever runs it.
- **No headquarters, no master server.** Volunteer nodes run in many
  countries, on hardware their operators control, under their own
  local law.
- **No single jurisdiction to capture.** Taking down the network would
  require coordinated action against independent volunteers across
  many legal systems at once — and any node that survives keeps
  serving every post.
- **Content-addressed replication.** A post is not "hosted in country
  X"; it is a hash that any node anywhere can hold. Jurisdiction
  attaches to *people and machines*, not to the content itself.

## 2. Where anonymity is lawful — and where it is not

Anonymity is lawful in many jurisdictions and restricted in others.
CypherStack is designed to operate **where anonymity is lawful**, and
on volunteer infrastructure that spans many jurisdictions, so that no
single country's rules decide what the whole world may read.

The project itself takes no position on any local law beyond that
design choice. It does not encourage breaking the law, and it does not
adjudicate it. **Users and node operators must check their own law:**

- As an **author**, confirm that publishing anonymously or
  pseudonymously is lawful where you are, and that the content you
  publish is lawful there.
- As a **node operator**, confirm that storing and serving public,
  user-signed text is lawful where your server runs. You are free to
  delete any post from *your own* disk if your law requires it — the
  network does not depend on your copy.

## 3. No global takedown switch

There is no mechanism — technical or organisational — by which any
person, company, or government can delete a post for all readers.
That is not an oversight; it is the point.

What *does* exist:

- **Local deletion.** A node operator can delete a post from their
  own disk at any time, for any reason, including a court order in
  their jurisdiction — and the deletion sticks: the node remembers
  the CID persistently (`--delete-cid`, see `docs/DELETION.md`), so
  gossip does not resurrect it on the next round. The post survives
  on every other node.
- **Client-side moderation.** Each reader chooses their own filters:
  block an author, hide keywords, follow only trusted publications.
  A reader's choice affects only their own feed — never anyone
  else's. See `docs/SPEC.md` §5 and the frontend's follow/block
  controls.

This split is the whole jurisdiction model: **law is enforced locally,
by the people it binds, on the machines they control — and nowhere
else.**

## 4. Illegal content

CypherStack is a publishing protocol. Like the printing press, the
postal service, and the internet itself, it is neutral infrastructure:
it carries what its users publish. The project does not host content,
does not curate a catalogue, and does not decide what is lawful — that
decision belongs to authors, operators, and readers under their own
law, as described above.

Practical consequences:

- Node operators who learn that a post violates *their* local law can
  remove it from their own node. Other nodes are unaffected.
- Readers who do not want to see something can block its author or
  filter its keywords, locally, in one click.
- The protocol will not gain a global blocklist, a central moderation
  queue, or a remote deletion command. Any of those would recreate
  the single point of control this project exists to remove.

## 5. What to do if you receive a legal demand

- **Node operators:** you control your own machine. Comply with the
  law that binds *you*, delete from *your* disk if required, and
  consider publishing a transparency note (a signed post, of course)
  saying what you removed and why. You cannot remove it from the
  network, and no one can order you to.
- **Authors:** the protocol cannot identify you to anyone, and there
  is no account to hand over. Keep it that way: do not attach your
  real name to a pseudonym you need to keep separate.
- **Everyone:** this document is not legal advice. For a real demand,
  consult a lawyer in your jurisdiction.

## 6. Why this model matters

Censorship usually arrives wearing a reasonable face: a court order, a
terms-of-service violation, a "safety" review. Centralized platforms
comply because they must — they are somewhere, and somewhere can be
reached. A network that is nowhere in particular cannot be reached in
one place. That does not make it lawless; it makes the law *local*,
as it should be: your law governs your machine, my law governs mine,
and the idea itself belongs to everyone.
