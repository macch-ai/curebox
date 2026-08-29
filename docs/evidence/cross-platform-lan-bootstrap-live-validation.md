# Cross-platform LAN bootstrap live validation

Date: 2026-08-28

Scope: native host validation of the Linux and Windows station-network helpers
and packaged applications. The cured TV box was connected directly to the Linux
host and completed receipt discovery. The Windows VM has no physical Ethernet
path to the box, so Windows receipt discovery remains outside this run.

## Linux Mint x86_64

The target was the configured `x230`, running Linux Mint 22.3 on x86_64.

- The exact transferred `resources/curebox-dhcp.py` had SHA-256
  `fbe808fac3633f499048f8d8b7721c9aeea279a352fcc38aadfd3e45582eadad`.
- `python3 -m py_compile` passed.
- The native packet-policy self-test reported
  `SELFTEST PASS packet-policy=link-only`.
- An unprivileged real invocation refused with `ERROR privilege-required` and
  exit status 77.
- All 16 application tests, lint, and the native Linux x64 package completed.
  The packaged Python and PowerShell helpers matched the source hashes.
- The packaged Linux application ran on the physical desktop and displayed
  `RED AISLADA REVISAR`. It correctly refused to prepare Ethernet while IPv4
  forwarding was enabled on the host.
- With `eno0` connected directly to the box and host forwarding temporarily
  disabled, the packaged app presented its normal Polkit authorization. After
  approval, the helper bound UDP/67 only to `eno0`, assigned
  `192.168.77.3/24`, pinned the single client MAC, and issued
  `192.168.77.2`.
- The box's cure-mark endpoint returned HTTP 200, 974 bytes, the exact receipt
  media type, and SHA-256
  `813b6df3d0458bffd74d3985e2ceae0db872328dc1b1f9041e0f807440e5797c`.
- The packaged Linux UI displayed `BOX CONECTADA`, `RECIBO LAN`,
  `YA REPARADO`, and receipt ID
  `dinax-exact-specimen-v13-rc8-20260828`.
- Exiting the app removed `192.168.77.3/24` and the UDP/67 listener. The x230's
  original IPv4 forwarding value was restored to `1`.

## Windows 11 ARM64

The target was the local UTM guest running Windows 11 Pro ARM64, build 26200.
The initial native Windows ARM64 package completed with executable SHA-256
`8add416b6c8d3c75352b4bcd5b53b7707ae20aa773252cbdafaa331c2b60fcdd`.

The first privileged helper lifecycle exposed two defects:

- `Socket.ReceiveMessageFrom` received `SocketFlags` by value instead of by
  reference and stopped with `MethodException`.
- `New-NetIPAddress` disabled DHCP, but cleanup did not restore the interface's
  prior DHCP mode.

The helper now passes `SocketFlags` by reference, captures the original DHCP
state before assigning `192.168.77.3/24`, and restores DHCP on exit. The helper
used for the privileged lifecycle had SHA-256
`7e9f18666a28e0b12dee55b439c5c617c72b464fbd3ce1eebeae1352c9eeca54`.
The final source and packaged helper add only an explanatory comment, have
SHA-256 `69d4a4e800e72c7a47e7a8668b1476d4cebe19cf3fa7ab7b1ccc67557fa73413`,
and passed the native Windows packet-policy self-test again.

The VM baseline had `EnableLUA=0`, so it could not exercise a real secure-desktop
consent prompt. UAC was enabled temporarily and the guest rebooted. Accepting the
first real prompt exposed a third defect: PowerShell `Start-Process` flattened
the raw helper argument array, so helper and log paths containing spaces lost
their boundaries. The app now puts the controlled helper invocation in a nested
UTF-16LE `EncodedCommand`; the outer elevated command contains only arguments
without spaces. A regression test covers both paths.

The corrected Windows ARM64 package completed after all 17 application tests
and lint passed. Its executable SHA-256 was
`02c471fe9415f4ac6a3d87c6833fb2e49b5c4e5f7506aeaf2c8a9ac578d9bfd8`.

Native validation of the fixed helper proved:

- the packet-policy self-test reported
  `SELFTEST PASS packet-policy=link-only`;
- the elevated helper stayed running with UDP/67 bound, address
  `192.168.77.3/24` assigned, and firewall rule `CureBox-DHCP-6100` present;
- terminating its owner produced `EVENT owner-exited` followed by `STOPPED`;
- after cleanup, DHCP was enabled again, the guest reacquired `192.168.64.2`,
  and no `192.168.77.3` address, UDP/67 listener, or CureBox firewall rule
  remained.

The corrected packaged GUI then passed the normal desktop launch path. Windows
showed a secure-desktop UAC prompt for the Microsoft-published PowerShell host;
after interactive approval, the app displayed `RED AISLADA: ESPERANDO BOX`, the
helper assigned `192.168.77.3/24`, and UDP/67 was active. A separate broad
Windows Firewall prompt for PowerShell was declined because the helper already
owns a narrow, interface-specific UDP/67 rule.

Exiting the packaged app terminated all Electron processes. The helper logged
`EVENT owner-exited` and `STOPPED`, restored DHCP, removed the CureBox firewall
rule, and exited. The VM's original `EnableLUA=0` setting was then restored and
the guest rebooted; it reacquired its baseline `192.168.64.2` address. The test
payloads, scheduled launch task, temporary port proxy, and temporary firewall
rule were removed.

A DHCP exchange and cure-receipt discovery with a physical TV box remain
outside the VM's virtual-NIC topology. The Windows packaged GUI, real UAC path,
privileged helper lifecycle, and owner-exit cleanup all passed.
