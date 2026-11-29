Fixed

- The front-group refresh now measures with warm probes, so a fronted group's latency matches a manual warm probe and the node's own slow refresh instead of reporting the full dial-plus-TLS cost of a fresh connection.
- Group health now prefers a group's own observations over its members' node rows for the same transport, purpose, measurement and family, so a direct node latency no longer shadows the fronted latency shown for a fronted group; the direct value is only a fallback when the group has no fronted record.
