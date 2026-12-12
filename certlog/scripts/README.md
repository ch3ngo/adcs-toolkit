# certlog scripts

Helper scripts for certlog: one collects the Windows events that `certlog reconcile` compares against the CA database, the other builds the test fixtures.

| File | Description |
|---|---|
| `Export-AdcsEvents.ps1` | Exports 4886/4887 from the CA and 4768 from a DC into the two CSVs certlog reconcile expects. |
| `make_fixtures.py` | Generates the clean and vulnerable certlog fixtures: JSON shaped like the CA database, with real DER certificates. |
