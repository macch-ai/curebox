# Linux reference pilot: DINAX HI3798MV310 400M family

Date started: 2026-08-29 (America/Argentina/Tucuman)

## Current outcome

The first seven-day Internet-exposed pilot is running on the reference x230
station. This is an in-progress result, not a cure pass. The station remains
authoritative and will quarantine locally without Codex or network access to
the station.

- Run: `soak-20260829t184848z-7768072d`
- Enrolled MAC: `a6:4a:ac:71:9a:39`
- Bundle: `dinax-hi3798mv310-family-400m-v1`
- Receipt: `dinax-hi3798mv310-family-400m-v1-20260828`
- Receipt SHA-256: `2b0e815385efe2434fc477a9a483aa24b7375462639aba822a238e9e524c1d19`
- Initial TCP checks: 3232 open; 3222, 40000, and 5555 closed
- Initial acceptance: `IN_PROGRESS`, with no acceptance warning or quarantine

The hourly task-attached heartbeat reads only versioned `status` and `report`
output with an evidence cursor. Reference-host access remains deployment-only;
the repository implementation has no x230 address, hostname, or interface
default.

## Identity and repair correction

The box previously carried an exact-specimen receipt even though authenticated
recovery evidence proved it belonged to the registered 400M family. The first
attempt to apply an exact-specimen publisher correction compared the immutable
partition hashes and refused before writing. A second package pinned the
observed immutable hashes, wrote only the family vendor target, and required
full readback before reporting success.

The corrected publisher retries only `EADDRNOTAVAIL` while waiting for its fixed
IPv4 address. Signature validation, exact-address binding, bundle policy, and
other listener failures remain fail-closed.

## Cleanup and delayed-network proof

The one-shot recovery installer was a privileged data application and was not
accepted as part of the cured steady state. Before Internet exposure, an
operator-approved factory reset erased the data partition. The immutable signed
mark survived.

The reset boot completed while the station intentionally provided no DHCP.
Only afterward did generic Linux enrollment provide a lease and retrieve the
same signed receipt. This proves that receipt publication recovers when the
publisher starts before the configured IPv4 address exists.

## Quarantine sensitivity and false-positive correction

A separate controlled run copied the valid enrollment but replaced only its
expected receipt digest with zeros. The box returned its genuine signed receipt
and the station immediately entered `QUARANTINED` with
`preflight-receipt-bytes-changed`. It removed the egress veth and retained the
physical interface in the sealed namespace until explicit `stop` cleanup.

The first nominal run later quarantined on a packet to `192.168.77.3:853`.
Packet-capture inspection proved this was Android trying DNS-over-TLS against
the station address advertised as its DNS resolver. The port was closed and the
station returned RST; the packet never targeted or traversed the developer LAN.
The monitor now exempts only station-local TCP DNS and DNS-over-TLS from the
private-destination trigger. Other station ports and all private, LAN, CGNAT,
VPN, forbidden-UDP, scan, rate, receipt, listener, and MAC triggers remain
unchanged.

## Remaining acceptance work

The run must complete seven days with continuous attributable evidence. On day
six it still requires the planned factory-reset checkpoint and at least 24
post-reset hours. A final pass additionally requires an unchanged valid receipt,
healthy TCP/3232, forbidden ports closed, no unexplained monitoring gap over
five minutes, no quarantine, and no idle upload, flood, scan, or reprovisioning
pattern.

Safety filtering and shaping are laboratory controls, not evidence that the
firmware cure worked. The strongest possible conclusion remains remediated with
residual risk, not permanent tamper-proof certification.
