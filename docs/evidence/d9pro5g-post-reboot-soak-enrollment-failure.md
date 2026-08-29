# Post-reboot soak enrollment failure (identity corrected)

Date: 2026-08-29 (America/Argentina/Tucuman)

> Correction: later authenticated recovery evidence and the passive signed
> receipt proved that MAC `a6:4a:ac:71:9a:39` is a member of the registered
> DINAX HI3798MV310 400M family, not the D9PRO5G exact specimen. The original
> failure below remains useful evidence for the publisher/DHCP race, but its
> initial product attribution was wrong. The successful correction and pilot
> start are recorded in
> [linux-reference-family-400m-soak-pilot.md](linux-reference-family-400m-soak-pilot.md).

## Outcome

The first generic Linux soak reference deployment correctly refused to start a
seven-day run for a box initially believed to be a cured D9PRO5G profile-2 box. The box eventually
accepted the fixed IPv4 lease, but its signed receipt publisher was no longer
listening after a reboot that occurred without an IPv4 lease already present.

This is a failed cure acceptance check, not a station pass. No Internet-exposed
pilot was started, and no safety control is being counted as cure evidence.

## Station safety gate

Before the physical enrollment attempt, the root Linux namespace integration
proved the following on the reference x230 deployment:

- public HTTP traversed the isolated namespace;
- private/LAN traffic and unapproved public TCP were blocked;
- the run-scoped nftables policy coexisted with Docker's `FORWARD` policy;
- upload shaping, DNS evidence, packet capture, and cleanup worked; and
- the host Wi-Fi default route and Tailscale interface remained present.

The repository implementation and configuration remain host-neutral. The x230
is reference evidence only.

## Physical evidence

The connected peer MAC was `a6:4a:ac:71:9a:39`. An earlier CureBox DHCP log on
the development Mac records the same MAC receiving `192.168.77.2`. Associating
that observation with a D9 cure job was later disproved by authenticated live
evidence; MAC and DHCP history alone were not sufficient product identity.

The first enrollment attempt timed out without an IPv4 DHCP request. A passive
capture around an ordinary reboot recorded only IPv6 neighbor discovery,
router solicitations, and DHCPv6 solicitations from that MAC. A subsequent
isolated fixed-address probe from `192.168.77.3` received no ARP response from
`192.168.77.2`.

On the clean post-reboot retry, the box did complete IPv4 DHCP:

```text
vendor class: android-dhcp-12.1
DHCPDISCOVER(eno0) a6:4a:ac:71:9a:39
DHCPOFFER(eno0) 192.168.77.2 a6:4a:ac:71:9a:39
DHCPREQUEST(eno0) 192.168.77.2 a6:4a:ac:71:9a:39
DHCPACK(eno0) 192.168.77.2 a6:4a:ac:71:9a:39
```

Immediately afterward, the required request to
`192.168.77.2:3232/.well-known/curebox/v1/receipt` failed with TCP connection
refused. Enrollment stopped and the namespace was cleaned up.

## Root cause

The RC8, 400M-family, and D9 receipt publishers all performed one immediate
`ListenAndServe` on the exact fixed address. If the publisher starts before
DHCP assigns `192.168.77.2`, the bind returns `EADDRNOTAVAIL` and the publisher
process exits. Previous live validation rebooted with the station DHCP service
already present, which did not exercise this ordering.

The source fix retains the exact-address bind and all fail-closed receipt
validation, but retries only `EADDRNOTAVAIL` every two seconds. Other listener
errors remain fatal. Unit tests cover the retry boundary for every publisher,
and all three build successfully as deterministic ARMv7 binaries with the
mandatory Go 1.24.13 toolchain.

## Remediation status

A signed family repair subsequently installed the corrected publisher through
the normal immutable-partition hash gates and readback verification. The first
exact-specimen package safely refused the family member before writing, which
was the intended fail-closed behavior.

After a cleanup factory reset, the box booted while the station offered no DHCP.
Enrollment then supplied the later lease and verified the unchanged signed
family receipt, satisfying this delayed-network recovery gate before the
seven-day run started.
