### Fixed

- **drbd**: An empty `node_id` or `peer_node_id` now counts as not given. An empty value beside a set one was silently read as node id 0 and is now refused, and two empty values derive the ids from the node names. ([#134](../../issues/134))
