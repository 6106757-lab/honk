Fixed

- The real eBPF backend now starts on Linux 6.6.40 and newer instead of requiring 6.12.
- Trimmed the combined eBPF call-chain stack so the TC classifiers load on pre-6.12 kernels (512B limit).
