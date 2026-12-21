# SYN Flood & Port Scan Triage
MITRE ATT&CK: T1498 (Network Denial of Service), T1046 (Network Service Discovery)

## Indicators
- High volume of `SYN_RECV` sockets from a single IP or `/24` prefix.
- Sudden spike in connection failures across multiple destination ports.

## Investigation Steps
1. Query `events` grouped by `src_ip` and `dst_port` with a strict row limit.
2. Check optional DevDesk NetWatch socket snapshot for current listener pressure.
3. Use `py_analyze` to calculate top source IP frequencies.

## Containment (Requires MRTR Approval)
- Propose `block_ip` for the offending non-loopback source IP or CIDR prefix.
