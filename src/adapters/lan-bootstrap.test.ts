import { describe, expect, it } from 'vitest';
import {
  buildWindowsHelperLaunchScriptForTest,
  chooseMacInterfaceForTest,
  parseEthernetPortsForTest,
} from './lan-bootstrap';

describe('macOS Ethernet port parsing', () => {
  it('keeps Ethernet devices and excludes Wi-Fi', () => {
    const output = `Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb:cc:dd:ee:ff\n\nHardware Port: USB 10/100/1000 LAN\nDevice: en7\nEthernet Address: 00:11:22:33:44:55\n`;
    expect(parseEthernetPortsForTest(output)).toEqual([
      { name: 'USB 10/100/1000 LAN', device: 'en7' },
    ]);
  });

  it('rejects unexpected device identifiers', () => {
    const output = 'Hardware Port: Ethernet\nDevice: en7;touch /tmp/nope\n';
    expect(parseEthernetPortsForTest(output)).toEqual([]);
  });

  it('selects one named USB LAN adapter before carrier among generic Apple adapters', () => {
    expect(chooseMacInterfaceForTest([
      { port: { name: 'Ethernet Adapter (en4)', device: 'en4' }, ownsStationIp: false, active: false },
      { port: { name: 'Ethernet Adapter (en5)', device: 'en5' }, ownsStationIp: false, active: false },
      { port: { name: 'SZNX LAN 100M', device: 'en7' }, ownsStationIp: false, active: false },
    ])).toEqual({ name: 'SZNX LAN 100M', device: 'en7' });
  });

  it('still refuses two equally plausible named adapters without carrier', () => {
    expect(chooseMacInterfaceForTest([
      { port: { name: 'USB LAN', device: 'en7' }, ownsStationIp: false, active: false },
      { port: { name: 'Dock LAN', device: 'en8' }, ownsStationIp: false, active: false },
    ])).toBeNull();
  });
});

describe('Windows elevated helper launch', () => {
  it('keeps paths with spaces inside the encoded helper command', () => {
    const powershell = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
    const helper = 'C:\\Program Files\\CureBox\\curebox-dhcp.ps1';
    const log = 'C:\\Users\\Test User\\AppData\\Roaming\\Macch - CureBox\\lan-bootstrap\\dhcp.log';
    const helperCommand = `& '${helper}' -InterfaceIndex 4 -OwnerPid 1234 -LogPath '${log}'`;
    const encodedHelper = Buffer.from(helperCommand, 'utf16le').toString('base64');

    const launch = buildWindowsHelperLaunchScriptForTest(
      powershell,
      helper,
      log,
      '4',
      1234,
    );

    expect(launch).toContain(`'-EncodedCommand','${encodedHelper}'`);
    expect(launch).not.toContain(helper);
    expect(launch).not.toContain(log);
    expect(launch).toContain(`Start-Process -FilePath '${powershell}' -Verb RunAs`);
  });
});
