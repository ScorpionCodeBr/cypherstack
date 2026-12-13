"""End-to-end demo: anonymous publish -> replicate -> offline origin -> read.

Run:  .venv/bin/python scripts/demo.py

Proves, in one run:
  1. An anonymous author (keypair only, no name/email) publishes a post.
  2. The post replicates across 3 volunteer nodes.
  3. The author and the origin node go offline.
  4. A reader still reads the post from a surviving node.
  5. A fourth node that never saw the author still serves the post.
  6. A tampered copy is rejected everywhere it is offered.
  7. The author publishes a signed tip profile; it replicates, and a
     forged profile (address swapped after signing) is rejected.
  8. The author publishes an encrypted post; it replicates, a reader
     without the key reads nothing, and a reader with the key reads
     the body — decrypted locally.
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.identity import Identity
from cypherstack.post import Post
from cypherstack.node import VolunteerNode
from cypherstack.store import ContentStore
from cypherstack.sync import sync_network, sync_pair
from cypherstack.feed import Feed
from cypherstack.tips import TipProfile


def banner(text: str) -> None:
    print(f"\n=== {text} ===")


def main() -> int:
    print("CypherStack v0.1 — end-to-end demo")
    print("No accounts. No email. No central server. Just keys, hashes, volunteers.")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # -- 1. Anonymous author -------------------------------------------
        banner("1. Anonymous author creates an identity (locally, in seconds)")
        author = Identity.generate()
        print(f"   pseudonym: {author.pseudonym}")
        print(f"   public key: {author.public_key_hex[:32]}...")
        print("   name: (none)   email: (none)   account: (none)")

        # -- 2. Publish ------------------------------------------------------
        banner("2. Author publishes a signed post to one volunteer node")
        post = Post.create(
            author,
            "Ideas are not crimes",
            "No one should be attacked for an idea itself.\n\n"
            "Anonymity is a shield, not a mask to hide behind —\n"
            "it lets the idea be judged on its own merit.",
            tags=["manifesto", "freedom"],
        )
        print(f"   title: {post.title}")
        print(f"   CID:   {post.cid}")
        print(f"   signature valid: {post.verify()}")

        nodes = [VolunteerNode(f"node-{i}", root / f"node-{i}", port=18800 + i)
                 for i in range(3)]
        assert nodes[0].publish(post)
        print(f"   published to {nodes[0].name} (1 node holds it)")

        # -- 3. Replicate ----------------------------------------------------
        banner("3. Post replicates across 3 volunteer nodes (gossip sync)")
        created = sync_network(nodes)
        print(f"   copies created by gossip: {created}")
        for node in nodes:
            found = node.get_post(post.cid)
            print(f"   {node.name}: holds post = {found is not None}, "
                  f"signature valid = {found.verify() if found else False}")
            assert found is not None and found.verify()

        # -- 4. Author + origin go offline -----------------------------------
        banner("4. Author and origin node go offline")
        nodes[0].store = ContentStore(root / "node-0-wiped")
        print(f"   {nodes[0].name} wiped (simulating shutdown). "
              f"holds post = {nodes[0].get_post(post.cid) is not None}")
        print("   author is offline. There is no account to suspend, no server to seize.")

        # -- 5. Reader still reads -------------------------------------------
        banner("5. Reader still reads the post from a surviving node")
        reader = Feed()
        reader.follow(author.public_key_hex)
        for node in nodes[1:]:
            found = node.get_post(post.cid)
            reader.ingest(found)
            print(f"   read from {node.name}: {found.title!r} "
                  f"by {found.pseudonym} — verified: {found.verify()}")
        entries = reader.entries()
        assert len(entries) == 1 and entries[0].cid == post.cid
        print(f"   reader's feed: {len(entries)} post(s) from followed author")

        # -- 6. A node that never saw the author ----------------------------
        banner("6. A new node joins late — it never saw the author, yet serves the post")
        late = VolunteerNode("node-late", root / "node-late", port=18803)
        assert sync_pair(nodes[1], late) == 1
        served = late.get_post(post.cid)
        print(f"   node-late holds post = {served is not None}, "
              f"verified = {served.verify() if served else False}")

        # -- 7. Tampering is rejected ----------------------------------------
        banner("7. Tamper check: a forged copy is rejected by every node")
        forged = Post.from_dict({**post.to_dict(), "body": "We rewrote your idea."})
        print(f"   forged post verifies = {forged.verify()}")
        rejected = not late.publish(forged)
        print(f"   node-late refuses to store it = {rejected}")
        assert rejected

        # -- 8. Voluntary tips ----------------------------------------------
        banner("8. Voluntary tips: the author publishes signed payment addresses")
        tips = TipProfile.create(
            author,
            [{"network": "bitcoin",
              "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
              "label": "tips"},
             {"network": "ethereum",
              "address": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"}],
        )
        print(f"   profile: {tips.tid}")
        print(f"   signature valid: {tips.verify()}")
        assert nodes[1].publish_tips(tips)
        print(f"   published to {nodes[1].name} (no processor, no cut)")
        sync_network(nodes)
        assert nodes[2].get_tips(author.public_key_hex) is not None
        sync_pair(nodes[1], late)
        served_tips = late.get_tips(author.public_key_hex)
        print(f"   node-late holds tip profile = {served_tips is not None}, "
              f"verified = {served_tips.verify() if served_tips else False}")
        assert served_tips is not None and served_tips.verify()
        forged_tips = TipProfile.from_dict({
            **tips.to_dict(),
            "addresses": [{"network": "bitcoin",
                           "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}],
        })
        print(f"   forged tip profile verifies = {forged_tips.verify()}")
        rejected_tips = not late.publish_tips(forged_tips)
        print(f"   node-late refuses to store it = {rejected_tips}")
        assert rejected_tips

        # -- 9. Optional encrypted posts -------------------------------------
        banner("9. Optional encrypted post: the body is locked, the key is the author's to sell")
        from cypherstack.encrypted import EncryptedPost, parse_key
        sealed, key = EncryptedPost.create(
            author,
            "The sealed chapter",
            "Only key-holders read this.\n\nThe commons stays free — "
            "this body is the author's to sell, through their own channel.",
            tags=["sealed"],
        )
        print(f"   envelope: {sealed.cid}")
        print(f"   signature valid: {sealed.verify()}")
        assert key.hex() not in sealed.to_json()
        print("   key in the envelope JSON: no — the key never leaves the author")
        assert nodes[1].publish_encrypted(sealed)
        print(f"   published to {nodes[1].name} (the node never sees the body or the key)")
        sync_network(nodes)
        assert nodes[2].get_encrypted(sealed.cid) is not None
        sync_pair(nodes[1], late)
        served_sealed = late.get_encrypted(sealed.cid)
        print(f"   node-late holds envelope = {served_sealed is not None}, "
              f"verified = {served_sealed.verify() if served_sealed else False}")
        assert served_sealed is not None and served_sealed.verify()
        # A reader without the key reads nothing: the envelope holds
        # ciphertext, and a wrong key fails outright.
        wrong_key = bytes([key[0] ^ 1]) + key[1:]
        try:
            served_sealed.decrypt(wrong_key)
            reader_without_key = True
        except ValueError:
            reader_without_key = False
        print(f"   reader without the key can read it = {reader_without_key}")
        assert not reader_without_key
        # A reader with the key — shared here as the hex the author
        # would sell — reads the body, locally.
        assert served_sealed.decrypt_with_text(key.hex()) == \
            "Only key-holders read this.\n\nThe commons stays free — " \
            "this body is the author's to sell, through their own channel."
        assert parse_key(key.hex()) == key
        print("   reader with the key reads it = True (decrypted locally)")

    banner("DEMO PASSED")
    print("The idea outlived its author, its origin node, and a forgery attempt.")
    print("That is the whole point of CypherStack.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
