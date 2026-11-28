Fixed

- A node whose detour names its own group no longer fails config loading when the group can select another member, nested group, fallback, or detour outside the chain; the config loads and only a dial that keeps landing on chain nodes fails at the 4-hop cap.
- Member-based detour-cycle rejection is deferred while subscriptions are unexpanded and re-checked strictly once the assembled membership is rebuilt.
