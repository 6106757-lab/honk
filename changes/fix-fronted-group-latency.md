Fixed

- The front-group refresh now measures with warm probes, so a fronted group's latency matches a manual warm probe and the node's own slow refresh instead of reporting the full dial-plus-TLS cost of a fresh connection.
- Group health now prefers a group's own observations over its members' node rows for the same transport, purpose, measurement and family, so a direct node latency no longer shadows the fronted latency shown for a fronted group; the direct value is only a fallback when the group has no fronted record.
- Nodes that belong to no group are now registered for health checks and covered by the latency sweep, so they show a latency (or unavailable) in the panel instead of a blank value; the periodic health check still only probes nodes that belong to a group.
- Invalid probe nodes now record an unavailable observation instead of keeping a stale latency.
- When check-URL refresh is locally refused, health checks keep the last resolved addresses unless literal fallbacks exist, and log a warning instead of silently freezing.
- A panicking probe task no longer stops the whole health loop.
- Health-check cycles now stop at a total deadline instead of running unbounded.
- Groups with a custom check URL are now probed even when no global check URL is configured.
- A locally refused probe no longer skips the other address family.
