# Example configuration

Synthetic values only. The addresses are from the documentation range, the host name uses the reserved `.invalid`
domain, the fingerprint is a placeholder and the SIDs are not real. Nothing here is deployed configuration.

| File | Goes beside | Notes |
|---|---|---|
| `broker.example.json` | `piratebrig-broker.exe` as `broker.json` | Paths, pipe names and the identities allowed on each channel. No secrets, endpoints or policy |
| `adapter.example.json` | `piratebrig-mcp.exe` as `adapter.json` | Pipe name and the SID that must own the pipe |
| `admin.example.json` | `piratebrig-admin.exe` as `admin.json` | Same, for the administrative pipe |
| `inventory.example.json` | imported with `piratebrig-admin inventory import` | The credential reference must already be registered; the import is rejected otherwise |

An identity may not appear in both `AgentSids` and `AdminSids` unless `InsecureDevelopmentMode` is true. In that mode
the broker reports itself as not isolated and approves only plans whose targets are synthetic.
