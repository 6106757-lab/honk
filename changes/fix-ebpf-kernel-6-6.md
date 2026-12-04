Fixed

- The real eBPF backend now starts on Linux 6.6.40 and newer instead of requiring 6.12.
- Trimmed the combined eBPF call-chain stack so the TC classifiers load on pre-6.12 kernels (512B limit).
- Split the WAN egress classifier into tail-called TCP/UDP handlers so it fits the pre-6.12 verifier instruction budget; the routing decision is evaluated at the TC entry and carried to the tail through scratch.
