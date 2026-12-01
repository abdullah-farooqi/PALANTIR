# PALANTIR: feature-to-UI coverage

Generated from the source on this branch: every route in `backend/api/v1/` (plus `/metrics` and `/internal/alert`), matched to the `frontend/src/api.js` method that calls it and the component that uses that method. "Test" lists backend test files whose text contains the route path. A listed file shows the path is exercised, not that every behaviour is. "No direct test found" means the text search found nothing; the code may still be covered through services.

**Roles.** `read` accepts the read or admin token; `admin` needs the admin token; the server enforces this. The UI also hides write controls for the read role (`CAN_WRITE`), which is a convenience, not the protection.

**Data connectivity.** "UI" = a screen calls it with live data. "covered" = no screen calls it because another route gives the same information. "machine" = not meant for a person.

## Collector capabilities

| Collector capability (`agent/`) | Master path | UI |
| --- | --- | --- |
| Telemetry snapshots: system, storage, network, services, processes, connections, containers, vms (`schemas/agent/*.schema.json`) | metrics worker, then `/nodes/{id}/metrics/{category}/series` | Host Overview, Host Inventory, Fleet |
| Per-second CPU samples | metrics worker | Host Overview CPU chart |
| Logs | metrics worker, then `/logs` | Logs |
| Process terminate | `/nodes/{id}/processes/{pid}/kill` | Host Overview > processes |
| Container stop, start, restart, logs | `/nodes/{id}/containers/...` | Host Inventory > Containers |
| VM stop, start, restart (libvirt, VirtualBox, Proxmox) | `/nodes/{id}/vms/...` | Host Inventory > Virtual machines |
| Capture status, start, stop | `/nodes/{id}/capture/...` | Network Evidence |
| Capture history (full and trimmed layers), snapshot window | `/investigations/{id}/evidence/capture?history_minutes=` | Network Evidence |
| Address-change heartbeat | `/nodes/heartbeat` | none (machine) |

## Route matrix

| Route | Role | Parameters | Coverage | UI location | Refresh · loading · empty · error | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `GET /api/v1/nodes/{node_id}/alerts` | read | node_id,limit | covered | covered: Alerts & Events uses the paged /events feed | - | api |
| `GET /api/v1/nodes/{node_id}/alerts/active` | read | node_id | UI | Host Overview / Inventory / Alerts | poll: refresh interval, only while those screens are open · loading: spinner · empty: per-panel 'no data' · error: error line | api |
| `GET /api/v1/nodes/{node_id}/anomalies` | read | node_id,limit | covered | covered: Alerts & Events uses the paged /events feed | - | api |
| `GET /api/v1/metrics/schema` | read | - | machine | developer reference; no operator task needs it | - | pcap_forensics |
| `GET /api/v1/copilot/presets` | read | - | UI | Query Console | presets once; query on submit · loading: spinner · empty: prompt hint · error: error line / toast | no direct test found |
| `POST /api/v1/copilot/query` | read | req | UI | Query Console | presets once; query on submit · loading: spinner · empty: prompt hint · error: error line / toast | copilot_routing, ui_truth |
| `GET /api/v1/events` | read | event_type,node_id,severity,min_score,since,until,limit,cursor | UI | Alerts & Events; Fleet Overview | usePolling: interval; cursor 'Load older' · loading: spinner · empty: explained empty state · error: error line | ui_truth |
| `GET /api/v1/events/rules` | read | - | UI | Alerts > Rules dialog | on open · loading: text · empty: text · error: toast | ui_truth |
| `POST /api/v1/events/acknowledge` | admin | req | UI | Alerts & Events | usePolling: interval; cursor 'Load older' · loading: spinner · empty: explained empty state · error: error line | ui_truth |
| `GET /api/v1/events/export` | read | format_type | UI | Alerts & Events; shell actions | usePolling: interval; cursor 'Load older' · loading: spinner · empty: explained empty state · error: error line | ui_truth |
| `GET /api/v1/fleet/summary` | read | - | UI | shell (all screens) | poll: refresh interval · loading: spinner 'connecting' · empty: per-panel text · error: full-screen error on first load | no direct test found |
| `GET /api/v1/fleet/telemetry` | read | limit | UI | Fleet Overview | usePolling: interval · loading: text · empty: text · error: inline error | api |
| `POST /api/v1/fleet/refresh` | admin | - | UI | shell actions | on action · loading: - · empty: - · error: toast | api |
| `GET /api/v1/logs` | read | node_id,q,service,pid,source,severity,since,until,limit,cursor | UI | Logs | own live poll; cursor paging · loading: spinner · empty: explained empty state · error: error line | priority_api_contracts |
| `GET /api/v1/health/operations` | read | - | UI | shell (all screens) | poll: refresh interval · loading: spinner 'connecting' · empty: per-panel text · error: full-screen error on first load | priority_api_contracts |
| `POST /internal/alert` | none | payload,x_palantir_secret | machine | machine interface (webhook, shared secret) | - | api |
| `GET /api/v1/investigations` | read | limit | covered | covered: screens use /investigations/search | - | api, pcap_forensics, priority_api_contracts |
| `GET /api/v1/investigations/search` | read | node_id,status_filter,trigger_type,has_evidence,q,since,until,limit,cursor | UI | Fleet Overview; Investigations; Network Evidence | usePolling: interval · loading: text · empty: text · error: inline error | investigation_truth, pcap_forensics, priority_api_contracts |
| `GET /api/v1/investigations/{investigation_id}/timeline` | read | investigation_id | UI | Network Evidence > Timeline | usePolling 20 s · loading: spinner · empty: text · error: error line | capture_history |
| `GET /api/v1/investigations/{investigation_id}/evidence` | read | investigation_id | UI | Network Evidence > Analysis; Network Evidence > evidence table | runs: 5 s; detail while active · loading: spinner · empty: edge-state panels · error: error line / toast | api |
| `POST /api/v1/investigations/{investigation_id}/evidence/capture` | admin | investigation_id,history_minutes | UI | Network Evidence > evidence table | evidence: interval; capture status: 10 s · loading: spinner · empty: next step shown · error: inline error | api |
| `POST /api/v1/investigations/{investigation_id}/evidence/{file_id}/retry` | admin | investigation_id,file_id | UI | Network Evidence > evidence table | evidence: interval; capture status: 10 s · loading: spinner · empty: next step shown · error: inline error | api |
| `GET /api/v1/investigations/{investigation_id}/evidence/{file_id}/download` | read | investigation_id,file_id | UI | Network Evidence > evidence table | evidence: interval; capture status: 10 s · loading: spinner · empty: next step shown · error: inline error | api |
| `GET /api/v1/investigations/{investigation_id}/analysis` | read | investigation_id | UI | Network Evidence > Analysis | runs: 5 s; detail while active · loading: spinner · empty: edge-state panels · error: error line / toast | api |
| `GET /api/v1/investigations/{investigation_id}/analysis/{run_id}` | read | investigation_id,run_id,include_records | UI | Network Evidence > Analysis | runs: 5 s; detail while active · loading: spinner · empty: edge-state panels · error: error line / toast | api, investigation_truth, pcap_forensics |
| `GET /api/v1/investigations/{investigation_id}/analysis/{run_id}/http` | read | investigation_id,run_id,q,view,include_internal,limit,offset | UI | Analysis > HTTP & Files | usePolling while run active · loading: spinner · empty: text · error: error line | pcap_visibility |
| `GET /api/v1/investigations/{investigation_id}/analysis/{run_id}/connections` | read | investigation_id,run_id,q,include_internal,problems_only,limit,offset | UI | Analysis > Connections | usePolling while run active · loading: spinner · empty: text · error: error line | no direct test found |
| `GET /api/v1/investigations/{investigation_id}/analysis/{run_id}/collections/{collection}` | read | investigation_id,run_id,collection,q,protocol,state,confidence,artifact_type,ioc_type,is_allowlisted,severity,limit,cursor | UI | Network Evidence > Analysis | runs: 5 s; detail while active · loading: spinner · empty: edge-state panels · error: error line / toast | api, pcap_forensics |
| `POST /api/v1/investigations/{investigation_id}/analysis/trigger` | admin | investigation_id,evidence_id,force | UI | Network Evidence > Analysis; Network Evidence > evidence table | runs: 5 s; detail while active · loading: spinner · empty: edge-state panels · error: error line / toast | api |
| `GET /api/v1/investigations/{investigation_id}/analysis/{run_id}/artifacts/{artifact_id}/download` | read | investigation_id,run_id,artifact_id | UI | Network Evidence > Analysis | runs: 5 s; detail while active · loading: spinner · empty: edge-state panels · error: error line / toast | api, pcap_forensics |
| `POST /api/v1/investigations` | admin | req | UI | shell actions; Investigations | on action · loading: - · empty: - · error: toast | api, pcap_forensics, priority_api_contracts |
| `DELETE /api/v1/investigations/{investigation_id}` | admin | investigation_id | UI | Delete dialog; Investigations | on action · loading: button state · empty: - · error: toast | api, capture_history, investigation_truth |
| `GET /api/v1/investigations/allowlist` | read | - | UI | Settings > IOC allowlist | on open and after changes · loading: spinner · empty: explained empty state · error: error line with retry | ui_truth |
| `POST /api/v1/investigations/allowlist` | admin | req | UI | Settings > IOC allowlist | on open and after changes · loading: spinner · empty: explained empty state · error: error line with retry | ui_truth |
| `DELETE /api/v1/investigations/allowlist/{allowlist_id}` | admin | allowlist_id | UI | Settings > IOC allowlist | on open and after changes · loading: spinner · empty: explained empty state · error: error line with retry | ui_truth |
| `GET /api/v1/investigations/{investigation_id}` | read | investigation_id | covered | covered: search results carry the same fields | - | api, capture_history, investigation_truth |
| `GET /api/v1/investigations/forensics/pivot` | read | query,ioc_type,run_id,investigation_id | UI | Pivot drawer | on open · loading: spinner · empty: per-section text · error: toast | pcap_forensics |
| `GET /api/v1/investigations/{investigation_id}/export` | read | investigation_id,format_type | UI | Network Evidence > Analysis | runs: 5 s; detail while active · loading: spinner · empty: edge-state panels · error: error line / toast | no direct test found |
| `GET /api/v1/nodes/{node_id}/logs` | read | node_id,since,until,severity,source,limit,offset | covered | covered: Logs uses the paged /logs search with a host filter | - | no direct test found |
| `GET /api/v1/nodes/{node_id}/metrics` | none | node_id | covered | covered: screens use /series (this one is too heavy to poll) | - | api |
| `GET /api/v1/nodes/{node_id}/metrics/{category}` | none | node_id,category,limit | covered | covered: screens use /series with limit=1 | - | api |
| `GET /api/v1/nodes/{node_id}/metrics/{category}/series` | none | node_id,category,since,until,source,limit,cursor,bucket_seconds,kind | UI | Host Overview / Inventory / Alerts | poll: refresh interval, only while those screens are open · loading: spinner · empty: per-panel 'no data' · error: error line | no direct test found |
| `GET /api/v1/nodes` | read | active_only | UI | shell (all screens) | poll: refresh interval · loading: spinner 'connecting' · empty: per-panel text · error: full-screen error on first load | api |
| `GET /api/v1/nodes/search` | read | q,active,os_type,reachability,capability_key,capability_value,category,category_status,source,limit,cursor | covered | covered: Hosts filters the loaded list; needed only for very large fleets | - | priority_api_contracts |
| `POST /api/v1/nodes` | admin or enroll | req,api_role | UI | Register host dialog | on submit · loading: button state · empty: - · error: inline error | api |
| `POST /api/v1/nodes/heartbeat` | read | report | machine | machine interface (collector address report, HMAC-signed) | - | heartbeat, pcap_forensics |
| `GET /api/v1/nodes/{node_id}` | read | node_id | covered | covered: the node list carries the same fields | - | api, heartbeat, investigation_truth |
| `GET /api/v1/nodes/{node_id}/capabilities` | read | node_id | covered | covered: Inventory > Capabilities shows them from collected telemetry | - | no direct test found |
| `GET /api/v1/nodes/{node_id}/collection-status` | read | node_id | UI | Host Overview / Inventory / Alerts | poll: refresh interval, only while those screens are open · loading: spinner · empty: per-panel 'no data' · error: error line | no direct test found |
| `DELETE /api/v1/nodes/{node_id}` | admin | node_id | UI | shell actions | on action · loading: - · empty: - · error: toast | api, heartbeat, investigation_truth |
| `POST /api/v1/nodes/{node_id}/processes/{pid}/kill` | admin | node_id,pid,signal_type | UI | Host Overview > processes | on action · loading: button state · empty: - · error: toast | no direct test found |
| `GET /api/v1/nodes/{node_id}/capture/status` | read | node_id | UI | Network Evidence > evidence table | evidence: interval; capture status: 10 s · loading: spinner · empty: next step shown · error: inline error | investigation_truth |
| `GET /api/v1/nodes/{node_id}/capture/files` | read | node_id,snapshot_id | covered | covered: Network Evidence shows retained history and each snapshot's files | - | no direct test found |
| `POST /api/v1/nodes/{node_id}/capture/start` | admin | node_id | UI | Network Evidence > evidence table | evidence: interval; capture status: 10 s · loading: spinner · empty: next step shown · error: inline error | no direct test found |
| `POST /api/v1/nodes/{node_id}/capture/stop` | admin | node_id | UI | Network Evidence > evidence table | evidence: interval; capture status: 10 s · loading: spinner · empty: next step shown · error: inline error | no direct test found |
| `POST /api/v1/nodes/{node_id}/containers/{container_id}/stop` | admin | node_id,container_id,timeout_seconds | UI | Host Inventory | on action · loading: button state · empty: - · error: toast | no direct test found |
| `POST /api/v1/nodes/{node_id}/vms/{vm_id}/stop` | admin | node_id,vm_id,force | UI | Host Inventory; VM stop dialog | on action · loading: button state · empty: - · error: toast | no direct test found |
| `POST /api/v1/nodes/{node_id}/containers/{container_id}/start` | admin | node_id,container_id | UI | Host Inventory | on action · loading: button state · empty: - · error: toast | no direct test found |
| `POST /api/v1/nodes/{node_id}/containers/{container_id}/restart` | admin | node_id,container_id,timeout_seconds | UI | Restart dialog; Host Inventory | on action · loading: button state · empty: - · error: toast | no direct test found |
| `GET /api/v1/nodes/{node_id}/containers/{container_id}/logs` | admin | node_id,container_id,tail | UI | Host Inventory | on action · loading: button state · empty: - · error: toast | no direct test found |
| `POST /api/v1/nodes/{node_id}/vms/{vm_id}/start` | admin | node_id,vm_id | UI | Host Inventory | on action · loading: button state · empty: - · error: toast | no direct test found |
| `POST /api/v1/nodes/{node_id}/vms/{vm_id}/restart` | admin | node_id,vm_id,force | UI | Host Inventory | on action · loading: button state · empty: - · error: toast | no direct test found |
| `GET /metrics` | read | - | machine | machine interface (Prometheus) | - | api, threat_feeds |
| `GET /api/v1/settings/thresholds` | read | - | UI | Settings | on open · loading: spinner · empty: text · error: toast | ui_truth |
| `PUT /api/v1/settings/thresholds/{threshold_id}` | admin | threshold_id,payload | UI | Settings | on open · loading: spinner · empty: text · error: toast | ui_truth |

**Totals now (65 routes):** 50 with UI, 11 covered by another route, 4 machine or developer, **0 missing**. Before this round: 47, 11, 4 and 3 missing (the IOC allowlist routes). The JSON investigation export now has its own button.
