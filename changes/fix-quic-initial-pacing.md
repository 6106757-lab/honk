Changed
- Point quinn/quinn-proto at 6106757-lab/quinn (rev b0be9b27), which paces consecutive Initial datagrams at least 200µs apart so a cellular/NAT path does not drop the tail of a two-packet ClientHello micro-burst. The full ClientHello (including the post-quantum key share) is kept, so MASQUE tunnels are unaffected.
