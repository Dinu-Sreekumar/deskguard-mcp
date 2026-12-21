# Runaway PID / High CPU Investigation
MITRE ATT&CK: T1496 (Resource Hijacking)

## Indicators
- Process consuming > 80% CPU continuously for more than 5 minutes.
- Unexpected worker binaries running from temporary directories.

## Investigation Steps
1. Query `events` where `source = 'proc'` ordered by `ts DESC`.
2. Verify PID ownership and whether the process is a legitimate batch job or service.

## Containment (Requires MRTR Approval)
- Propose `kill_pid` for verified runaway non-critical processes.
- Propose `restart_service` only if the service is on `policy.yaml`'s `service_allowlist`.
