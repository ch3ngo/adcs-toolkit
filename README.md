<p align="center"><img src="assets/logo.png" alt="adcs-toolkit" width="560"></p>

<p align="center"><b>Companion tooling, lab scripts and detections for the AD CS attack and detection series.</b></p>

- 12 tools for AD CS auditing, BloodHound OpenGraph export, CA database forensics and relay mapping.
- Sigma and KQL detections, tested against lab fixtures.
- Scripts that build the deliberately vulnerable lab used in the series. Isolated networks only.
- Apache 2.0 licensed.

Series: [AD CS attack and detection](https://chengo.dev/blog/adcs-00-overview/)

Companion code for the AD CS attack and detection blog series at
https://chengo.dev/blog/adcs-00-overview/. Each directory is a standalone tool
with its own README, tests and run book.

| Tool | What it does |
|---|---|
| `escaudit` | Full-surface AD CS auditor. Reads every AD CS object LDAP exposes plus the CA-side registry configuration, and runs one rule per ESC1-ESC17. |
| `bh-adcs-graph` | Converts an `escaudit` collection into BloodHound OpenGraph payloads for the AD CS edges BloodHound does not model: `ADCSESC2`, `ADCSESC5`, `ADCSESC17` and four CA-side edges. |
| `mockksp` | CNG Key Storage Provider that forwards to the Microsoft Software Key Storage Provider without enforcing the per-key access check, so ESC12 can be demonstrated without HSM hardware. |
| `certlog` | Parser and reconciler for the CA database (`<CA>.edb`): what the CA issued, which issued certificates look wrong, and which authentications the database cannot explain. |
| `detections` | Detection pack: audit readiness and enabling scripts, Sigma rules, Sentinel/Defender KQL and fixtures. |
| `caacldiff` | Compares the registry copy of the CA security descriptor with the AD copy and reports registry-only rights divergences. |
| `oidlink` | ESC13 amplification checker over issuance policy OIDs: template policy lists, `msPKI-Enterprise-Oid` objects, group links and the CA certificate policies. |
| `krarecover` | Key archival automation: retrieve an archived key blob with `certutil -getkey`, decrypt it with `certutil -recoverkey`, and audit the KRA container ACL. |
| `intunehunt` | Intune and NDES certificate configuration audit: ESC1 template shape, SAN format, connector account rights and an anonymous NTLM probe of `mscep_admin`. |
| `cesmap` | CEP/CES enumerator: MS-XCEP client, MS-WSTEP enroller, `ntlmrelayx` plugin and rogue policy/enrollment server. |
| `sidext` | Decodes and compares the strong-certificate-binding SID extension (`szOID_NTDS_CA_SECURITY_EXT`, `1.3.6.1.4.1.311.25.2`). Offline, read-only. |
| `postlint` | Publish-readiness linter for the blog series. Read-only, reports only. |

`lab/` holds the scripts that build the lab used in the series.

The lab scripts build a deliberately vulnerable AD CS environment. Run them only on an isolated network.

## Related

- Certipy upstream pull requests, the canonical source for the `certipy-ext`
  changes: [#396](https://github.com/ly4k/Certipy/pull/396),
  [#397](https://github.com/ly4k/Certipy/pull/397),
  [#398](https://github.com/ly4k/Certipy/pull/398).
- Detection contributions: Splunk ESCU
  [#4513](https://github.com/splunk/security_content/pull/4513) and SigmaHQ
  [#6760](https://github.com/SigmaHQ/sigma/pull/6760).

## License

Apache 2.0, see [LICENSE](LICENSE).
