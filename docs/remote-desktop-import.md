# Remote desktop inventory

Open **Investigate → Remote desktop** to review RDP and VNC observations. Filter by scan task, protocol, source or screenshot status. Expand **Recorded security evidence** to inspect the recorded protocol exchange, or use **Inspect port** for the asset and certificate details. The RDP and VNC gallery buttons open the corresponding screenshot tabs. Cumo captures use the existing screenshot viewer and comparison history.

## Import a report

Choose **Import desktop report** and select the tool that produced the JSON file.

- **rdpshot** accepts the `hosts.json` array from an evidence archive, or the equivalent host-list JSON. Cumo records open endpoints with a recognized RDP security selection or a negotiation rejection. Available evidence includes the reported NLA requirement and TLS metadata.
- **vncshot** accepts the JSON results report with `tool: "vncshot"`. Cumo records open endpoints marked as RFB, with available security advertisements, reported access outcome, TLS metadata and dimensions.

Each file can contain up to 1,024 rows. Only literal unicast addresses and valid TCP ports are accepted. Closed, invalid and duplicate rows count as skipped. For duplicate endpoints, the latest valid source timestamp is used. Import does not connect to any endpoints. Screenshot files, paths, account data and credentials are outside the import format.

Imported tasks are historical and are ineligible for reruns or recurring monitoring. Reported certificate fingerprints and validity dates are available in the endpoint evidence. They do not trigger expiry notifications or establish trust in the current configuration.

## API

Send `POST /api/import/remote-desktop` with a JSON body up to 4 MiB. `source` is `rdpshot` or `vncshot`, and `document` is the parsed report. The response contains `task_id`, `imported` and `skipped`. For example, this request imports a synthetic RDP observation.

```json
{
  "source": "rdpshot",
  "document": [
    {
      "endpoint": { "address": "192.0.2.10", "port": 3389 },
      "state": "open",
      "service": { "negotiated_protocol": 2, "nla_required": true }
    }
  ]
}
```

`src/desktop_import.rs` converts the two report formats into Cumo's existing task, asset and service evidence model. `src/remote_rdp.rs` and `src/remote_vnc.rs` supply evidence from Cumo's native captures. The integration has no runtime dependency on either external tool.
