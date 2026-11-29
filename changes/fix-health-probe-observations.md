Fixed

- The health cycle no longer writes group observations for a fronted group that has a custom check URL, so a direct dial cannot land in such a group's observations; the front-group refresh is their only automatic writer.
- An automatic health probe whose session warmup fails now records an unavailable observation for the node, so unreachable nodes show as unavailable in the panel instead of a blank latency.
