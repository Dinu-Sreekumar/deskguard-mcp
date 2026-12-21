# SSH Brute Force Investigation
MITRE ATT&CK: T1110 (Brute Force)

## Indicators
- Repeated `Failed password` or `invalid user` entries in `auth.log` targeting port `22`.
- Multiple usernames attempted rapidly from the same `src_ip`.

## Investigation Steps
1. Query `events` where `dst_port = 22 OR source = 'auth.log'`.
2. Count distinct source IPs and failure velocity using `py_analyze`.

## Containment (Requires MRTR Approval)
- Propose `block_ip` for verified attacking external IP addresses.
- Avoid blocking loopback (`127.0.0.1`) or internal management subnets.
