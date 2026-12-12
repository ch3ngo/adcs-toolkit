# Detection pack: scripts

PowerShell helpers that make the detection pack work on a real estate: check which audit events the CA and DCs will actually emit, enable the missing settings with a rollback file, prove that template changes are logged, and turn captured events into fixtures for the rule tests. Windows PowerShell 5.1 compatible.

| File | Description |
|---|---|
| `AdcsAudit.Common.ps1` | Shared helpers and constants, dot-sourced by the other scripts; read-only except the audit policy setter. |
| `Get-AdcsAuditReadiness.ps1` | Reports, without changing anything, which AD CS and directory audit events the estate will produce. |
| `Enable-AdcsAudit.ps1` | Enables EDITF_AUDITCERTTEMPLATELOAD, the CA AuditFilter and the auditpol subcategories, with -Rollback. |
| `Test-AdcsTemplateAudit.ps1` | Changes a disposable template and proves 4899 (CA) and 5136 (DC) are produced, measuring latency. |
| `Convert-AdcsEventToFixture.ps1` | Converts a captured event into a detection-pack fixture JSON with the synthetic fixture field names. |
