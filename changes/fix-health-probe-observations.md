Fixed

- The health cycle no longer writes group observations for groups whose traffic rides a front, so a direct dial can no longer shadow the fronted latency shown for such a group; the front-group refresh is their only automatic writer.
- An automatic health probe whose session warmup fails now records an unavailable observation for the node, so unreachable nodes show as unavailable in the panel instead of a blank latency.
