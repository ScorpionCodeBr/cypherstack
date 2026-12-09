"""CypherStack core package.

A publishing protocol with no center: pseudonymous Ed25519 identities,
signed content-addressed posts, and volunteer nodes that replicate them.

Nothing here phones home. Nothing here needs an account, an email, or a
name. A key is an identity; a signature is a byline; a hash is an address.
"""

__version__ = "0.1.0"
__all__ = ["identity", "post", "store", "node", "sync", "feed", "directory", "tls", "tor", "search", "publication"]
