Fixed

- Nodes shared with any non-URLTest automatic group are now probed unconditionally every health cycle instead of being suspended while their groups are idle, so their latency stays fresh for comparison and switching.
- Periodic HTTP probes now ride a node's own `dialer-proxy` front, so nodes reachable only through their front are measured on their real path instead of recording unavailable every cycle.
- A new `global.latency_check_interval` (default `300s`, restart-required) sweeps every registered node on TCP regardless of suspension, and refreshes group observations for groups whose flows ride a front.
- Clash group delay no longer records a measurement taken through a group front into the node's latency history; the delay is still returned to the caller, and direct group measurements still record.
- A completed manual native probe now records into the node's latency history and the node list when the measurement is direct or rode only the node's own front; group-front measurements stay in group observations only, a dead node still needs two consecutive successes before its moving average moves, and manual-probe retention now survives a reload.
