# Vendored OpenGraph schemas

Fetched 01/12/2026 from the SpecterOps BloodHound documentation:

- `opengraph-node.json`: https://bloodhound.specterops.io/opengraph/developer/nodes.md
- `opengraph-edge.json`: https://bloodhound.specterops.io/opengraph/developer/edges.md

They are copied verbatim. Only the description text of the edge `value`
property was edited, replacing an em dash with a hyphen to keep the house
rule; no constraint changed. Re-fetch and diff before relying on them for a
newer BloodHound release.

The payload envelope is not published as a JSON schema. It is documented at
https://bloodhound.specterops.io/opengraph/developer/graph-data.md as:

```json
{"metadata": {"source_kind": "..."}, "graph": {"nodes": [], "edges": []}}
```

`metadata` is optional, accepts only `source_kind`, and `graph` requires both
arrays. `bh_adcs_graph.validate.validate_payload` enforces that envelope plus
the node and edge schemas.
