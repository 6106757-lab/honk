Fixed

- REALITY nodes with an explicit `fp` once again retry a mask certificate with the opposite key shares, as in v0.2.1. This deliberately revises the v0.2.2-rc.2 design that withheld the retry from pinned fingerprints: a `fp=chrome` node retries X25519-only against a pre-MLKEM server, and a `fp=ios`/`safari`/`firefox` node retries hybrid against a server that requires the hybrid share.
