# Reverse Shell / Outbound Port 4444 Triage
MITRE ATT&CK: T1059 (Command and Scripting Interpreter), T1071 (Application Layer Protocol)

## Indicators
- Outbound TCP socket from `python3`, `bash`, `nc`, or `socat` to port `4444`, `5555`, `1337`, or `31337`.
- Process spawned from `/tmp`, `/dev/shm`, or hidden cache directories.

## Investigation Steps
1. Query `events` for `dst_port = 4444` and capture `pid`, `src_ip`, `raw_message`, and `ts`.
2. Correlate `pid` with `proc` events to check command line, executable path, and CPU spikes.
3. Run `py_analyze` on the evidence envelope to aggregate event counts and byte totals.

## Containment (Requires MRTR Approval)
- Propose `kill_pid` targeting the verified offending PID (never PID 1).
- Propose `block_ip` targeting the remote C2 IPv4/IPv6 address if persistent.
