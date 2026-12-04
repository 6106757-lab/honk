Fixed

- The real eBPF backend now starts on Linux 6.6.40 and newer instead of requiring 6.12.
- Trimmed the combined eBPF call-chain stack so the TC classifiers load on pre-6.12 kernels (512B limit).
- Split the WAN egress classifier into tail-called TCP/UDP handlers so it fits the pre-6.12 verifier instruction budget; the routing decision is evaluated at the TC entry and carried to the tail through scratch.
- The UDP receive trace now falls back to kprobe/kretprobe hooks when the kernel has no function tracer (common on router images), instead of staying unavailable.
- The WAN egress entry now evaluates routing for a UDP hit whose decision was never published (e.g. created by a reverse observation), instead of letting the tail apply a stale decision left in scratch by an earlier packet on the same CPU.
- Startup no longer stalls on UDP check DNS resolution: the health loop starts immediately and the check target resolves lazily on the first health cycle, so an unreachable DNS upstream cannot leave the engine stuck in Starting.
- Removed a leftover debug write that dumped the full verifier log to /tmp/honk_vlog.txt on TC program load failure (the 6.6 reference deleted it in its final state; the load error itself still propagates).
- Routing EXT attach failures now name the link target, and the routing test fixture asserts the two preloaded WAN egress tail programs.
- CI now runs the floor-kernel VM gate on Linux 6.6.163 as well (lane floor_66), alongside the existing 6.12 floor.
- The documented kernel floor is now Linux 6.6.40+ everywhere (guides, design docs, README, agent rules, feature comment, VM-test ignore strings); the lowest kernel verified so far is 6.6.122.
- Startup no longer stalls on the HTTP check URL DNS resolution either: resolving the default `https://www.gstatic.com/generate_204` hostname is now bounded to 5s, so a stalled resolver cannot hold the health loop (and the engine's Running phase) forever; on timeout the check URL keeps only its literal fallback IPs.
- A regression test now pins the WAN egress split's freplace placement: the routing slot is only reachable from the TC entry classifiers, never from the tail-call targets (a tail-call target cannot take an EXT link, CVE-2024-47794); this also documents that the split works on aya 0.16 and needs no rollback to 0.14.
