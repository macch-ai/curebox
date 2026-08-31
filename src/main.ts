import { app, BrowserWindow, ipcMain, type IpcMainInvokeEvent } from 'electron';
import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';
import started from 'electron-squirrel-startup';
import type { DeviceCandidate, DiscoveredCureMark, ScanProgress, ScanResult, StationStatus } from './shared/contracts';
import { TRUSTED_CURE_MARK_KEYS } from './engine/trusted-cure-mark-keys';
import { discoverCureMarks } from './adapters/cure-mark-discovery';
import { adbExecutable } from './adapters/adb-executable';
import { isolatedAdbArgs, isolatedAdbEnvironment } from './adapters/isolated-adb';
import { LanBootstrapController } from './adapters/lan-bootstrap';
import { SourceBoundTcpRelay } from './adapters/source-bound-tcp-relay';
import { CureEngine } from './engine/cure-engine';
import { createProfileCatalog } from './profiles/catalog';

const execFileAsync = promisify(execFile);
const ADB_TIMEOUT_MS = 8_000;
const lanBootstrap = new LanBootstrapController();
const lanAdbRelays = [
  {
    remotePort: 3222,
    role: 'maintenance' as const,
    relay: new SourceBoundTcpRelay({
      remoteHost: '192.168.77.2',
      remotePort: 3222,
      localAddress: '192.168.77.3',
    }),
  },
  {
    remotePort: 5555,
    role: 'factory' as const,
    relay: new SourceBoundTcpRelay({
      remoteHost: '192.168.77.2',
      remotePort: 5555,
      localAddress: '192.168.77.3',
    }),
  },
];
let cureEngine: CureEngine | null = null;

if (started) app.quit();

const isTrustedSender = (url: string): boolean => {
  if (MAIN_WINDOW_VITE_DEV_SERVER_URL) {
    return url.startsWith(MAIN_WINDOW_VITE_DEV_SERVER_URL);
  }
  return url.startsWith('file://');
};

// A missing senderFrame (e.g. the frame was already torn down) is a refusal, not a crash.
const assertTrustedSender = (event: IpcMainInvokeEvent): void => {
  if (!event.senderFrame || !isTrustedSender(event.senderFrame.url)) {
    throw new Error('Origen IPC no confiable');
  }
};

const runAdb = async (args: string[], timeout = ADB_TIMEOUT_MS): Promise<string> => {
  const { stdout } = await execFileAsync(
    adbExecutable(app.isPackaged, process.resourcesPath, process.platform),
    isolatedAdbArgs(args),
    {
      encoding: 'utf8',
      timeout,
      windowsHide: true,
      maxBuffer: 2 * 1024 * 1024,
      shell: false,
      env: isolatedAdbEnvironment(app.getPath('home')),
    },
  );
  return stdout.replace(/\r/g, '').trim();
};

const adbErrorOutput = (error: unknown): string => {
  if (!error || typeof error !== 'object') return String(error);
  const processError = error as { stdout?: string; stderr?: string; message?: string };
  return [processError.stdout, processError.stderr, processError.message]
    .filter((value): value is string => typeof value === 'string' && value.length > 0)
    .join('\n')
    .replace(/\r/g, '')
    .trim();
};

const tryAdb = async (args: string[], timeout = ADB_TIMEOUT_MS): Promise<string> => {
  try {
    return await runAdb(args, timeout);
  } catch (error) {
    return adbErrorOutput(error);
  }
};

const parseDevices = (output: string): DeviceCandidate[] =>
  output
    .split('\n')
    .slice(1)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [serial, state = 'unknown', ...details] = line.split(/\s+/);
      const properties = Object.fromEntries(
        details
          .filter((entry) => entry.includes(':'))
          .map((entry) => {
            const separator = entry.indexOf(':');
            return [entry.slice(0, separator), entry.slice(separator + 1)];
          }),
      );
      return {
        serial,
        state,
        model: properties.model,
        product: properties.product,
        transportId: properties.transport_id,
      };
    })
    .filter((device) => device.state !== 'offline');

const probeAdb = async (): Promise<{ adbStatus: StationStatus['adb']; devices: DeviceCandidate[] }> => {
  try {
    const version = await runAdb(['version']);
    const devices = parseDevices(await runAdb(['devices', '-l']));
    return { adbStatus: { available: true, version: version.split('\n')[0] }, devices };
  } catch (error) {
    return {
      adbStatus: { available: false, error: error instanceof Error ? error.message : String(error) },
      devices: [],
    };
  }
};

type LanAdbDiscovery = {
  adbStatus: StationStatus['adb'];
  devices: DeviceCandidate[];
  lanAdbSerial: string | null;
  curedDevices: DiscoveredCureMark[];
};

// Tries the LAN relays only when USB/LAN cure-mark discovery already came up empty.
const discoverLanAdbDevice = async (adbStatus: StationStatus['adb']): Promise<LanAdbDiscovery> => {
  const endpoints = await Promise.all(lanAdbRelays.map(async ({ relay }) => {
    try {
      const endpoint = await relay.ensure();
      await tryAdb(['connect', endpoint], 1_500);
      return endpoint;
    } catch {
      return null;
    }
  }));
  try {
    let devices = parseDevices(await runAdb(['devices', '-l']));
    const endpointCandidates = endpoints
      .filter((endpoint): endpoint is string => endpoint !== null)
      .map((endpoint) => devices.find((device) => device.serial === endpoint))
      .filter((device): device is DeviceCandidate => device !== undefined);
    const preferred = endpointCandidates.find((device) => device.state === 'device')
      || endpointCandidates.find((device) => device.state === 'unauthorized');
    const lanAdbSerial = preferred?.serial || null;
    const relayEndpoints = new Set(endpoints.filter((endpoint): endpoint is string => endpoint !== null));
    devices = devices.filter((device) => !relayEndpoints.has(device.serial) || device.serial === lanAdbSerial);
    const curedDevices = await discoverCureMarks(devices, shell, TRUSTED_CURE_MARK_KEYS);
    return { adbStatus, devices, lanAdbSerial, curedDevices };
  } catch (error) {
    return {
      adbStatus: { available: false, error: error instanceof Error ? error.message : String(error) },
      devices: [],
      lanAdbSerial: null,
      curedDevices: [],
    };
  }
};

const resolveLanState = (
  devices: DeviceCandidate[],
  lanAdbSerial: string | null,
): StationStatus['lan']['state'] => {
  const lanCandidate = lanAdbSerial ? devices.find((device) => device.serial === lanAdbSerial) : undefined;
  if (lanCandidate?.state === 'device') return 'CONNECTED';
  if (lanCandidate?.state === 'unauthorized') return 'UNAUTHORIZED';
  return 'MAINTENANCE_CLOSED';
};

const mergeLanBootstrapStatus = (
  lanBootstrapStatus: StationStatus['lanBootstrap'],
  lanState: StationStatus['lan']['state'],
): StationStatus['lanBootstrap'] =>
  lanState === 'CONNECTED' && lanBootstrapStatus.state === 'RUNNING'
    ? { ...lanBootstrapStatus, state: 'LEASED', detail: 'Red aislada lista y TV box conectada.' }
    : lanBootstrapStatus;

const describeLanEndpoint = (lanAdbSerial: string | null): string =>
  lanAdbSerial
    ? `192.168.77.2:${lanAdbRelays.find(({ relay }) => relay.endpoint === lanAdbSerial)?.remotePort || '—'}`
    : '192.168.77.2:3222/5555';

const getStationStatus = async (): Promise<StationStatus> => {
  const lanBootstrapStatus = await lanBootstrap.status();
  let { adbStatus, devices } = await probeAdb();
  let curedDevices = await discoverCureMarks(devices, shell, TRUSTED_CURE_MARK_KEYS);
  let lanAdbSerial: string | null = null;

  if (curedDevices.length === 0 && adbStatus.available) {
    ({ adbStatus, devices, lanAdbSerial, curedDevices } = await discoverLanAdbDevice(adbStatus));
  }

  const lanState = resolveLanState(devices, lanAdbSerial);

  return {
    platform: process.platform,
    adb: adbStatus,
    devices,
    curedDevices,
    lanBootstrap: mergeLanBootstrapStatus(lanBootstrapStatus, lanState),
    lan: { endpoint: describeLanEndpoint(lanAdbSerial), state: lanState },
  };
};

async function shell(serial: string, command: string[], timeout = ADB_TIMEOUT_MS): Promise<string> {
  return runAdb(['-s', serial, 'shell', ...command], timeout);
}

const inspectCandidate = async (
  serial: string,
  reportProgress?: (progress: ScanProgress) => void,
): Promise<ScanResult> => {
  const status = await getStationStatus();
  const candidate = status.devices.find((device) => device.serial === serial);
  if (!candidate) {
    return { serial, verdict: 'REFUSE', stage: 'transporte', reason: 'El dispositivo seleccionado se desconectó.' };
  }
  if (candidate.state !== 'device') {
    return {
      serial,
      verdict: 'REFUSE',
      stage: 'transporte',
      reason: lanAdbRelays.some(({ relay }) => relay.endpoint === serial)
        ? 'La conexión ADB por LAN no autorizó esta estación.'
        : 'Autorizá la conexión en la pantalla del dispositivo y volvé a intentar.',
    };
  }

  try {
    if (!cureEngine) throw new Error('El motor de reparación todavía no está listo');
    return await cureEngine.inspect(serial, reportProgress);
  } catch (error) {
    console.error('inspectCandidate failed', serial, error);
    return {
      serial,
      verdict: 'REFUSE',
      stage: 'huella-superficial',
      reason: 'No se pudo leer el dispositivo. Revisá la conexión y volvé a intentar.',
    };
  }
};

const registerIpc = (): void => {
  ipcMain.handle('station:status', async (event) => {
    assertTrustedSender(event);
    return getStationStatus();
  });
  ipcMain.handle('station:prepare-lan', async (event) => {
    assertTrustedSender(event);
    return lanBootstrap.prepare();
  });
  ipcMain.handle('station:scan', async (event, serial: unknown) => {
    assertTrustedSender(event);
    if (typeof serial !== 'string' || serial.length < 1 || serial.length > 255) {
      throw new Error('Número de serie inválido');
    }
    return inspectCandidate(serial, (progress) => {
      if (!event.sender.isDestroyed()) event.sender.send('station:scan-progress', progress);
    });
  });
  ipcMain.handle('station:start-cure', async (event, serial: unknown) => {
    assertTrustedSender(event);
    if (typeof serial !== 'string' || serial.length < 1 || serial.length > 255) {
      throw new Error('Número de serie inválido');
    }
    if (!cureEngine) throw new Error('El motor de reparación todavía no está listo');
    return cureEngine.start(serial);
  });
  ipcMain.handle('station:cure-status', async (event, jobId: unknown) => {
    assertTrustedSender(event);
    if (typeof jobId !== 'string') throw new Error('Identificador de trabajo inválido');
    if (!cureEngine) throw new Error('El motor de reparación todavía no está listo');
    return cureEngine.status(jobId);
  });
};

const createWindow = (): void => {
  const mainWindow = new BrowserWindow({
    width: 1160,
    height: 720,
    minWidth: 720,
    minHeight: 620,
    backgroundColor: '#000000',
    title: 'Macch - CureBox',
    webPreferences: {
      autoplayPolicy: 'no-user-gesture-required',
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (event) => event.preventDefault());

  if (MAIN_WINDOW_VITE_DEV_SERVER_URL) {
    void mainWindow.loadURL(MAIN_WINDOW_VITE_DEV_SERVER_URL);
  } else {
    void mainWindow.loadFile(
      path.join(__dirname, `../renderer/${MAIN_WINDOW_VITE_NAME}/index.html`),
    );
  }
};

app.whenReady().then(() => {
  cureEngine = new CureEngine(createProfileCatalog({
    packaged: app.isPackaged,
    applicationPath: app.getAppPath(),
    resourcesPath: process.resourcesPath,
    userDataPath: app.getPath('userData'),
    runAdb,
    shell,
    discoverMarks: () => discoverCureMarks([], shell, TRUSTED_CURE_MARK_KEYS),
  }));
  registerIpc();
  createWindow();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => {
  void Promise.all(lanAdbRelays.map(({ relay }) => relay.close()));
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
