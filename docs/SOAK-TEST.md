# Generic Linux CureBox soak station

The soak station is a Linux capability for validating cured boxes over time. It
is not tied to a particular laptop, hostname, VPN, distribution, or interface
name. The first x230 deployment is reference evidence only.

The station tests the original failure mode: unexplained idle upload and the
reappearance or use of the factory remote-management/root surface. It does not
turn filtering or traffic shaping into evidence of cure. The strongest honest
result remains **remediated with residual risk** because the target hardware has
no verified-boot root.

## Interface

From the repository:

```sh
bin/curebox-soak doctor --json
sudo bin/curebox-soak enroll --config /path/to/config.json
sudo bin/curebox-soak start --config /path/to/config.json
bin/curebox-soak status --data-directory /var/lib/curebox-soak --json
bin/curebox-soak report --data-directory /var/lib/curebox-soak --cursor 0 --json
sudo bin/curebox-soak quarantine --data-directory /var/lib/curebox-soak --reason operator-request
sudo bin/curebox-soak stop --data-directory /var/lib/curebox-soak
sudo bin/curebox-soak uninstall --data-directory /var/lib/curebox-soak
```

`start` runs in the foreground. The optional systemd installation wraps the
same command and deliberately does not enable or start it:

```sh
sudo bin/curebox-soak install-systemd --config /path/to/config.json
sudo curebox-soak doctor --config /etc/curebox-soak/config.json --json
sudo systemctl enable --now curebox-soak.service
```

Review `doctor` as root before enrollment; non-root runs still report
capabilities but set `ready` to false and explain the privilege requirement.
Never work around a refused physical
interface, missing capability, ambiguous interface selection, or forwarding
policy.

## Configuration

Copy `tools/curebox_soak/config.example.json` outside the repository and set:

- `boxInterface`: the dedicated physical Ethernet interface connected only to
  the TV box;
- `uplinkInterface`: the station's existing Internet uplink;
- `dataDirectory`: durable evidence storage;
- `exposurePolicy`: `controlled-internet-idle` or `isolated`;
- `expectedBundleIds`: the only signed cure bundles accepted during enrollment;
- DNS, upload cap, detection thresholds, and packet-retention limits.
- `acceptance`: whether a factory-reset checkpoint is required, the minimum
  post-reset observation (24 hours in the pilot), and the maximum monitoring
  gap (five minutes in the pilot).
- `observerGroup`: an optional existing Linux group whose members may read
  evidence and run non-mutating `status`/`report` checks without sudo. `null`
  keeps evidence root-only.

`allowHostForwardingChange` defaults to `false`. If IPv4 forwarding is disabled,
controlled exposure refuses to start rather than silently changing a global
kernel setting. Explicitly setting it to `true` authorizes the station to enable
forwarding for the run and restore the exact prior value during clean teardown.

All JSON interfaces are versioned under `tools/curebox_soak/schemas/`.

## Network safety

For each run, the Linux adapter creates names derived from a random run ID:

- one network namespace containing the box-facing interface;
- one veth pair to the host when controlled exposure is enabled;
- one uniquely named nftables table;
- one upload traffic-control queue;
- one dnsmasq process pinned to the enrolled MAC;
- one rotating tcpdump capture.

The adapter never flushes an nftables ruleset. Completion, quarantine, or a
worker crash removes the run's nftables/veth egress, restores the recorded
forwarding value, and seals the physical box interface down inside its namespace.
An explicit `stop` returns that interface to the host, still down, and is
required before another run. This prevents a foreground run from silently
restoring broader connectivity at its terminal boundary.

Controlled exposure permits public DNS, NTP, HTTP/HTTPS, and QUIC only. Private,
LAN, CGNAT/VPN, inbound, lateral, arbitrary UDP, and scanning traffic are
blocked. Upload is capped at 2 Mbit/s after the sensor observes it, so the cap
protects others without hiding attempted flood traffic.

## Evidence and quarantine

Each run writes immutable metadata, the exact configuration and enrollment,
append-only `events.jsonl`, `samples.jsonl`, and `flows.jsonl`, atomic
`state.json`, rotating compressed packet captures, and generated JSON/Markdown
reports. Packet captures retain only the configured snapshot length and are
bounded by the configured byte ceiling.

`report` is read-only by default for heartbeats. A terminal `start` persists
the final JSON/Markdown reports automatically; an operator can explicitly
refresh them with `sudo curebox-soak report ... --persist`.

The monitor samples interface counters every second, persists ten-second
samples, validates the signed receipt every minute, and probes TCP/3232, 3222,
40000, and 5555 every five minutes. It quarantines locally when:

- the signed receipt changes or becomes cryptographically invalid, or repeated
  network failures make it unavailable;
- a frame arrives from a MAC other than the enrolled box;
- TCP/3222, TCP/40000, or TCP/5555 opens;
- private/lateral or forbidden UDP traffic is attempted;
- scanning exceeds the configured destination or flow thresholds;
- upload exceeds the configured bit or packet rate window; or
- the monitor itself crashes.

The foreground supervisor also quarantines if dnsmasq or tcpdump exits, so a
box is never left connected after its DHCP/DNS boundary or packet evidence
capture disappears.

Queries such as `eth.drpc.org` are recorded as high-severity hunting signals,
not attribution on their own.

## Seven-day pilot

1. Keep box Wi-Fi disabled and connect the box directly to the selected Ethernet
   interface.
2. Run `doctor`, then `enroll`. Enrollment has no Internet route; it pins the
   first MAC and verifies the exact signed receipt.
3. Run a controlled low-threshold sensor test, stop it, discard that evidence,
   restore production thresholds, and start the clean seven-day run.
4. Review `status` and cursor-based `report` hourly. The station quarantines
   independently of Codex or the review machine.
5. Near day six, open a bounded evidence checkpoint immediately before the
   agreed normal factory reset:

   ```sh
   sudo bin/curebox-soak checkpoint --data-directory /var/lib/curebox-soak \
     --kind factory-reset --duration-seconds 600
   ```

   Confirm Wi-Fi remains disabled. Only receipt/TCP-3232 unavailability is
   tolerated inside this recorded window; a changed receipt, unexpected MAC,
   forbidden listener, or suspicious traffic still quarantines immediately.
   The exact enrolled receipt must be back when the ten-minute window expires.
   Collect at least 24 post-reset hours.
6. Generate the final report and separately list verified results, suspicious
   but unattributed indicators, blocked attempts, monitoring gaps, residual
   risk, and physical tests not performed.

Do not claim fresh HDMI, remote, audio, playback, USB, or suspend/wake acceptance
from an unattended network soak.

## Verification

```sh
npm run soak:test
npm test
npm run lint
```

The root-only namespace integration test is opt-in because it creates temporary
network namespaces, veth interfaces, nftables state, and temporarily enables
IPv4 forwarding when needed:

```sh
sudo env PYTHONPATH="$PWD" CUREBOX_SOAK_INTEGRATION=1 \
  python3 tools/curebox_soak/tests/integration_linux.py
```

It uses only uniquely named temporary state and restores the original forwarding
value during cleanup.
