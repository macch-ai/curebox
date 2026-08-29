# Security policy

## Scope

CureBox is safety-critical firmware-remediation software. Reports about host
privilege boundaries, DHCP isolation, profile matching, bundle verification,
recovery execution, receipt forgery, credential exposure, or unintended device
access are security reports.

Do not attach a real device credential, private signing key, customer data, or
proprietary firmware image to a public issue. Contact Macch privately through
the security contact listed on the Macch GitHub organization and include only
the minimum reproducible evidence.

## Product boundary

- A cure is allowed only for a matching hardware-family plan with a signed,
  fixed target bundle.
- Unknown recovery layout, signer, partition geometry, or hardware is a safe
  refusal.
- The station link supplies neither a router nor DNS and must not forward
  traffic.
- Public bundles contain no reusable maintenance credential or private key.
- The post-cure network surface is the read-only signed-receipt endpoint; ADB
  over the network is disabled.
- A cure mark records that the process completed. On hardware without verified
  boot it does not prove that the device has remained tamper-free forever.

The prerelease desktop packages are unsigned engineering previews. Do not treat
operating-system trust warnings as proof of package authenticity; verify the
published SHA-256 checksums before use.
