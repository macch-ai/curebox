import { app } from 'electron';
import { execFile, spawn } from 'node:child_process';
import { mkdir, open, readFile, readdir, realpath, rm, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { LanBootstrapStatus } from '../shared/contracts';

const execFileAsync = promisify(execFile);
const SERVER_IP = '192.168.77.3';
const CLIENT_IP = '192.168.77.2';
const INTERFACE_PATTERN = /^en[0-9]+$/;
const LINUX_INTERFACE_PATTERN = /^[A-Za-z0-9_.-]{1,15}$/;

const appleScriptString = (value: string): string => `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
const shellQuote = (value: string): string => `'${value.replace(/'/g, `'"'"'`)}'`;
const powershellQuote = (value: string): string => `'${value.replace(/'/g, "''")}'`;
const encodePowerShellCommand = (value: string): string => Buffer.from(value, 'utf16le').toString('base64');

const buildWindowsHelperLaunchScript = (
  powershell: string,
  helperPath: string,
  logPath: string,
  interfaceIndex: string,
  ownerPid: number,
): string => {
  // Start-Process joins an ArgumentList array with spaces. Keep paths out of
  // that boundary by putting the controlled helper invocation in EncodedCommand.
  const helperCommand = [
    '&',
    powershellQuote(helperPath),
    '-InterfaceIndex',
    interfaceIndex,
    '-OwnerPid',
    String(ownerPid),
    '-LogPath',
    powershellQuote(logPath),
  ].join(' ');
  const helperArguments = [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-EncodedCommand',
    encodePowerShellCommand(helperCommand),
  ];
  return `$arguments = @(${helperArguments.map(powershellQuote).join(',')}); `
    + `Start-Process -FilePath ${powershellQuote(powershell)} -Verb RunAs -WindowStyle Hidden `
    + '-ArgumentList $arguments | Out-Null';
};

interface EthernetPort {
  name: string;
  device: string;
}

interface InspectedEthernetPort {
  port: EthernetPort;
  ownsStationIp: boolean;
  active: boolean;
}

const GENERIC_APPLE_ETHERNET = /^Ethernet Adapter \(en[0-9]+\)$/i;

const chooseMacInterface = (inspected: InspectedEthernetPort[]): EthernetPort | null => {
  const owning = inspected.filter((entry) => entry.ownsStationIp);
  if (owning.length === 1) return owning[0].port;
  const active = inspected.filter((entry) => entry.active);
  if (active.length === 1) return active[0].port;
  if (inspected.length === 1) return inspected[0].port;
  const namedAdapters = inspected.filter((entry) => !GENERIC_APPLE_ETHERNET.test(entry.port.name));
  return namedAdapters.length === 1 ? namedAdapters[0].port : null;
};

const parseEthernetPorts = (output: string): EthernetPort[] => {
  const ports: EthernetPort[] = [];
  let name = '';
  output.split(/\r?\n/).forEach((line) => {
    if (line.startsWith('Hardware Port: ')) name = line.slice('Hardware Port: '.length).trim();
    if (line.startsWith('Device: ')) {
      const device = line.slice('Device: '.length).trim();
      if (/ethernet|lan/i.test(name) && INTERFACE_PATTERN.test(device)) ports.push({ name, device });
    }
  });
  return ports;
};

const pythonHelperPath = (): string => app.isPackaged
  ? path.join(process.resourcesPath, 'curebox-dhcp.py')
  : path.join(app.getAppPath(), 'resources', 'curebox-dhcp.py');

const powershellHelperPath = (): string => app.isPackaged
  ? path.join(process.resourcesPath, 'curebox-dhcp.ps1')
  : path.join(app.getAppPath(), 'resources', 'curebox-dhcp.ps1');

const platformSupported = process.platform === 'darwin'
  || process.platform === 'linux'
  || process.platform === 'win32';

export class LanBootstrapController {
  private state: LanBootstrapStatus = {
    state: platformSupported ? 'NOT_STARTED' : 'UNSUPPORTED',
    serverIp: SERVER_IP,
    clientIp: CLIENT_IP,
    detail: platformSupported
      ? 'La red aislada todavía no fue preparada.'
      : 'Esta plataforma no tiene un helper de red compatible.',
  };

  private startPromise: Promise<LanBootstrapStatus> | null = null;

  private readonly runtimeDirectory = path.join(app.getPath('userData'), 'lan-bootstrap');

  private readonly logPath = path.join(this.runtimeDirectory, 'dhcp.log');

  async status(): Promise<LanBootstrapStatus> {
    if (this.state.state === 'RUNNING' || this.state.state === 'LEASED') {
      try {
        const log = await readFile(this.logPath, 'utf8');
        const lease = [...log.matchAll(/^LEASED mac=([0-9a-f:]{17}) address=192\.168\.77\.2$/gm)].pop();
        if (lease) {
          this.state = {
            ...this.state,
            state: 'LEASED',
            clientMac: lease[1],
            detail: 'Red aislada lista y TV box conectada.',
          };
        } else if (/^(ERROR |STOPPED$)/m.test(log)) {
          this.state = {
            ...this.state,
            state: 'FAILED',
            detail: 'El servicio DHCP se detuvo de forma segura. Revisá el registro de la estación.',
          };
        }
      } catch {
        // The helper may still be creating its root-owned log.
      }
    }
    return this.state;
  }

  async prepare(): Promise<LanBootstrapStatus> {
    if (this.startPromise) return this.startPromise;
    if (this.state.state === 'RUNNING' || this.state.state === 'LEASED') return this.status();
    const start = process.platform === 'darwin'
      ? this.startMac()
      : process.platform === 'linux'
        ? this.startLinux()
        : process.platform === 'win32'
          ? this.startWindows()
          : Promise.resolve(this.state);
    this.startPromise = start.finally(() => {
      this.startPromise = null;
    });
    return this.startPromise;
  }

  private async selectMacInterface(): Promise<EthernetPort> {
    const { stdout } = await execFileAsync('/usr/sbin/networksetup', ['-listallhardwareports'], {
      encoding: 'utf8',
      timeout: 5_000,
      shell: false,
    });
    const ports = parseEthernetPorts(stdout);
    if (ports.length === 0) throw new Error('No se encontró un adaptador Ethernet.');
    const inspected = await Promise.all(ports.map(async (port) => {
      const result = await execFileAsync('/sbin/ifconfig', [port.device], {
        encoding: 'utf8',
        timeout: 5_000,
        shell: false,
      });
      return {
        port,
        ownsStationIp: result.stdout.includes(`inet ${SERVER_IP} `),
        active: result.stdout.includes('status: active'),
      };
    }));
    const selected = chooseMacInterface(inspected);
    if (selected) return selected;
    throw new Error('Hay más de un adaptador Ethernet posible; desconectá los que no pertenecen a CureBox.');
  }

  private async assertMacForwardingDisabled(): Promise<void> {
    const [ipv4, ipv6] = await Promise.all([
      execFileAsync('/usr/sbin/sysctl', ['-n', 'net.inet.ip.forwarding'], { encoding: 'utf8', shell: false }),
      execFileAsync('/usr/sbin/sysctl', ['-n', 'net.inet6.ip6.forwarding'], { encoding: 'utf8', shell: false }),
    ]);
    if (ipv4.stdout.trim() !== '0' || ipv6.stdout.trim() !== '0') {
      throw new Error('El reenvío de red del host está activo. CureBox se negó a preparar la LAN.');
    }
  }

  private async selectLinuxInterface(): Promise<EthernetPort> {
    const names = (await readdir('/sys/class/net')).filter((name) => LINUX_INTERFACE_PATTERN.test(name));
    const candidates: Array<EthernetPort & { active: boolean; ownsStationIp: boolean }> = [];
    for (const device of names) {
      const root = `/sys/class/net/${device}`;
      try {
        const [resolved, type, state, addresses] = await Promise.all([
          realpath(root),
          readFile(`${root}/type`, 'utf8'),
          readFile(`${root}/operstate`, 'utf8'),
          execFileAsync('/usr/sbin/ip', ['-4', '-o', 'address', 'show', 'dev', device], {
            encoding: 'utf8',
            timeout: 5_000,
            shell: false,
          }),
        ]);
        if (resolved.includes('/virtual/') || type.trim() !== '1') continue;
        try {
          await stat(`${root}/wireless`);
          continue;
        } catch (error) {
          const code = error && typeof error === 'object' && 'code' in error ? error.code : '';
          if (code !== 'ENOENT') continue;
        }
        candidates.push({
          name: device,
          device,
          active: state.trim() === 'up',
          ownsStationIp: addresses.stdout.includes(` ${SERVER_IP}/24 `),
        });
      } catch {
        // Interfaces can disappear while enumerating; ignore the stale entry.
      }
    }
    const owning = candidates.filter((entry) => entry.ownsStationIp);
    if (owning.length === 1) return owning[0];
    const active = candidates.filter((entry) => entry.active);
    if (active.length === 1) return active[0];
    if (candidates.length === 1) return candidates[0];
    if (candidates.length === 0) throw new Error('No se encontró un adaptador Ethernet físico.');
    throw new Error('Hay más de un adaptador Ethernet posible; desconectá los que no pertenecen a CureBox.');
  }

  private async assertLinuxForwardingDisabled(): Promise<void> {
    const [ipv4, ipv6] = await Promise.all([
      readFile('/proc/sys/net/ipv4/ip_forward', 'utf8'),
      readFile('/proc/sys/net/ipv6/conf/all/forwarding', 'utf8'),
    ]);
    if (ipv4.trim() !== '0' || ipv6.trim() !== '0') {
      throw new Error('El reenvío de red del host está activo. CureBox se negó a preparar la LAN.');
    }
  }

  private async waitForHelper(): Promise<void> {
    for (let attempt = 0; attempt < 1_200; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      try {
        const log = await readFile(this.logPath, 'utf8');
        if (/^READY /m.test(log)) return;
        const failure = log.match(/^ERROR ([^\n]+)$/m);
        if (failure) throw new Error(`El helper DHCP se negó a iniciar: ${failure[1]}.`);
        if (/dismissed|not authorized|authentication failure/i.test(log)) {
          throw new Error('Permiso cancelado.');
        }
      } catch (error) {
        if (error instanceof Error && error.message.startsWith('El helper')) throw error;
      }
    }
    throw new Error('El helper DHCP no confirmó su inicio.');
  }

  private runningState(port: EthernetPort): LanBootstrapStatus {
    return {
      state: 'RUNNING',
      interfaceId: port.device,
      interfaceName: port.name,
      serverIp: SERVER_IP,
      clientIp: CLIENT_IP,
      detail: 'Red aislada lista. Ahora conectá LAN y encendé la TV box.',
    };
  }

  private failedState(error: unknown): LanBootstrapStatus {
    const detail = error instanceof Error ? error.message : String(error);
    const denied = /User canceled|(-128)|cancel|dismissed|not authorized/i.test(detail);
    return {
      ...this.state,
      state: denied ? 'NOT_STARTED' : 'FAILED',
      detail: denied ? 'Permiso cancelado. La red aislada no se inició.' : detail,
    };
  }

  private async startMac(): Promise<LanBootstrapStatus> {
    this.state = {
      ...this.state,
      state: 'NEEDS_PRIVILEGE',
      detail: 'Aprobá el permiso del sistema para preparar la red aislada.',
    };
    try {
      await this.assertMacForwardingDisabled();
      const port = await this.selectMacInterface();
      await mkdir(this.runtimeDirectory, { recursive: true, mode: 0o700 });
      await rm(this.logPath, { force: true });
      const command = [
        '/usr/bin/python3',
        shellQuote(pythonHelperPath()),
        '--interface',
        shellQuote(port.device),
        '--server-ip',
        SERVER_IP,
        '--client-ip',
        CLIENT_IP,
        '--owner-pid',
        String(process.pid),
        '--log-path',
        shellQuote(this.logPath),
        '--log-uid',
        String(process.getuid?.() ?? -1),
        '--log-gid',
        String(process.getgid?.() ?? -1),
      ].join(' ');
      const detached = `${command} </dev/null >/dev/null 2>&1 &`;
      const script = `do shell script ${appleScriptString(detached)} with administrator privileges`;
      await execFileAsync('/usr/bin/osascript', ['-e', script], {
        encoding: 'utf8',
        timeout: 120_000,
        shell: false,
        windowsHide: true,
      });

      await this.waitForHelper();
      this.state = this.runningState(port);
    } catch (error) {
      this.state = this.failedState(error);
    }
    return this.state;
  }

  private async startLinux(): Promise<LanBootstrapStatus> {
    this.state = {
      ...this.state,
      state: 'NEEDS_PRIVILEGE',
      detail: 'Aprobá el permiso del sistema para preparar la red aislada.',
    };
    try {
      await this.assertLinuxForwardingDisabled();
      const port = await this.selectLinuxInterface();
      await mkdir(this.runtimeDirectory, { recursive: true, mode: 0o700 });
      await rm(this.logPath, { force: true });
      const log = await open(this.logPath, 'a', 0o600);
      try {
        const child = spawn('/usr/bin/pkexec', [
          '/usr/bin/python3',
          pythonHelperPath(),
          '--interface',
          port.device,
          '--server-ip',
          SERVER_IP,
          '--client-ip',
          CLIENT_IP,
          '--owner-pid',
          String(process.pid),
        ], {
          detached: false,
          shell: false,
          stdio: ['ignore', log.fd, log.fd],
        });
        await new Promise<void>((resolve, reject) => {
          child.once('spawn', resolve);
          child.once('error', reject);
        });
        child.unref();
      } finally {
        await log.close();
      }
      await this.waitForHelper();
      this.state = this.runningState(port);
    } catch (error) {
      this.state = this.failedState(error);
    }
    return this.state;
  }

  private async selectWindowsInterface(powershell: string): Promise<EthernetPort> {
    const command = [
      'Get-NetAdapter -Physical',
      "Where-Object { $_.InterfaceType -ne 71 }",
      `ForEach-Object { [pscustomobject]@{ name=$_.Name; device=[string]$_.ifIndex; active=($_.Status -eq 'Up'); owns=[bool](Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq '${SERVER_IP}') } }`,
      'ConvertTo-Json -Compress',
    ].join(' | ');
    const result = await execFileAsync(powershell, ['-NoProfile', '-Command', command], {
      encoding: 'utf8',
      timeout: 10_000,
      shell: false,
      windowsHide: true,
    });
    const parsed = JSON.parse(result.stdout || '[]') as Record<string, unknown> | Array<Record<string, unknown>>;
    const values = Array.isArray(parsed) ? parsed : [parsed];
    const ports = values.filter((value) => typeof value.name === 'string' && /^\d+$/.test(String(value.device)));
    const owning = ports.filter((value) => value.owns === true);
    const active = ports.filter((value) => value.active === true);
    const selected = owning.length === 1 ? owning[0] : active.length === 1 ? active[0] : ports.length === 1 ? ports[0] : null;
    if (!selected) {
      if (ports.length === 0) throw new Error('No se encontró un adaptador Ethernet físico.');
      throw new Error('Hay más de un adaptador Ethernet posible; desconectá los que no pertenecen a CureBox.');
    }
    return { name: String(selected.name), device: String(selected.device) };
  }

  private async startWindows(): Promise<LanBootstrapStatus> {
    this.state = {
      ...this.state,
      state: 'NEEDS_PRIVILEGE',
      detail: 'Aprobá el permiso de Windows para preparar la red aislada.',
    };
    try {
      const windowsRoot = process.env.SystemRoot || 'C:\\Windows';
      const powershell = path.join(windowsRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
      const port = await this.selectWindowsInterface(powershell);
      await mkdir(this.runtimeDirectory, { recursive: true, mode: 0o700 });
      await rm(this.logPath, { force: true });
      const argumentsScript = buildWindowsHelperLaunchScript(
        powershell,
        powershellHelperPath(),
        this.logPath,
        port.device,
        process.pid,
      );
      const encoded = encodePowerShellCommand(argumentsScript);
      await execFileAsync(powershell, ['-NoProfile', '-EncodedCommand', encoded], {
        encoding: 'utf8',
        timeout: 120_000,
        shell: false,
        windowsHide: true,
      });
      await this.waitForHelper();
      this.state = this.runningState(port);
    } catch (error) {
      this.state = this.failedState(error);
    }
    return this.state;
  }
}

export const parseEthernetPortsForTest = parseEthernetPorts;
export const chooseMacInterfaceForTest = chooseMacInterface;
export const buildWindowsHelperLaunchScriptForTest = buildWindowsHelperLaunchScript;
