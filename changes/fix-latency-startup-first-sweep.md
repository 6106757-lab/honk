Fixed

- The full latency sweep now runs once at startup, so nodes that only belong to URLTest groups gain a latency record immediately after a restart instead of showing blank until one whole `latency_check_interval` (default 300s) has passed. Later sweeps keep the configured cadence.
