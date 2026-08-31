import { createHash, randomBytes } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, open, readFile, rename, stat, writeFile } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import type { CureJobSnapshot, DiscoveredCureMark } from '../shared/contracts';
import {
  D9PRO5G_CACHE_PATH,
  D9PRO5G_LIVE_SOURCE_FILES,
  D9PRO5G_MISC_SOURCE_SHA256,
  D9PRO5G_PACKAGE_BYTES,
  D9PRO5G_PACKAGE_SHA256,
  D9PRO5G_PARTITIONS,
  D9PRO5G_PROFILE_ID,
  D9PRO5G_RECEIPT_ID,
  type D9Pro5gCurePlan,
} from './dinax-d9pro5g';

type RunAdb = (args: string[], timeout?: number) => Promise<string>;
type DeviceShell = (serial: string, command: string[], timeout?: number) => Promise<string>;

interface CureWorkflowOptions {
  userDataPath: string;
  bundlePath: string;
  liveAssetsPath: string;
  runAdb: RunAdb;
  shell: DeviceShell;
  revalidate(serial: string): Promise<D9Pro5gCurePlan>;
  discoverMarks(): Promise<DiscoveredCureMark[]>;
}

const DATA_INCOMING = '/data/local/tmp/.curebox-d9pro5g-v1.incoming';
const CACHE_PARTIAL = '/cache/.curebox-d9pro5g-v1.partial';
const MIN_FREE_MARGIN = 64 * 1024 * 1024;
const MISC_BYTES = 20 * 1024 * 1024;
const JOB_ID_PATTERN = /^[0-9]{13}-[0-9a-f]{16}$/;
const LIVE_STAGE_PATTERN = /^\/data\/local\/tmp\/\.curebox-live-[0-9]{13}-[0-9a-f]{16}$/;

interface LiveAsset {
  name: string;
  sha256: string;
  destination: string;
  mode: string;
  owner: string;
  context: string;
}

const LIVE_ASSETS: readonly LiveAsset[] = [
  { name: 'init.bigfish.rc', sha256: '441d679162fb6efcc9a514d739b591f8ddee1982fcaf21cde0163b656e4bccaa', destination: '/init.bigfish.rc', mode: '750', owner: '0:2000', context: 'u:object_r:rootfs:s0' },
  { name: 'prop.default', sha256: 'b06ac5cc4c6a19a43310313788140496dd4fe0ffed31399f761ca8845f4de780', destination: '/system/etc/prop.default', mode: '600', owner: '0:0', context: 'u:object_r:system_file:s0' },
  { name: 'vendor-init.bigfish.rc', sha256: 'e6cddf3a710baa4d5595a1daedbcdcbbb0c09e68c680a8ee61c30085ba9d940d', destination: '/vendor/etc/init/hw/init.bigfish.rc', mode: '644', owner: '0:0', context: 'u:object_r:vendor_configs_file:s0' },
  { name: 'dinax-maintenance.sh', sha256: 'a6c30c3d6009cc8ab8b205a7ff9290344ccbb3e875eb7a3cf6573ffa8b34f481', destination: '/vendor/etc/dinax-maintenance.sh', mode: '644', owner: '0:0', context: 'u:object_r:vendor_configs_file:s0' },
  { name: 'curebox-mark-server', sha256: 'd6098bb5cb547b3bed102d26f6bcb9e749493a3c20f267b3ebbe06baa1108a77', destination: '/vendor/bin/curebox-mark-server', mode: '755', owner: '0:0', context: 'u:object_r:vendor_toolbox_exec:s0' },
  { name: 'cure-mark.json', sha256: '226d21c496e16ec0818441c321159bcdce84e3836ac931a1702c86a3fcd82b6b', destination: '/vendor/etc/curebox/receipt.json', mode: '444', owner: '0:0', context: 'u:object_r:vendor_configs_file:s0' },
  { name: 'live-result.txt', sha256: 'a01e40bb83a0043b3681ff1fe791816dbbf743a33c4479a1304b9e488af62a05', destination: '/vendor/etc/curebox/live-result.txt', mode: '444', owner: '0:0', context: 'u:object_r:vendor_configs_file:s0' },
];

const LIVE_REMOVALS = Object.entries(D9PRO5G_LIVE_SOURCE_FILES)
  .filter(([filePath]) => !LIVE_ASSETS.some((asset) => asset.destination === filePath));

export const buildLiveFinalizeScript = (stage: string): string => {
  if (!LIVE_STAGE_PATTERN.test(stage)) throw new Error('Ruta de staging live inválida');
  const lines = [
    '#!/system/bin/sh',
    'set -eu',
    '',
    'verify_file() {',
    '  expected="$1"',
    '  file="$2"',
    '  [ -f "${file}" ] || { echo "FAIL missing ${file}"; exit 21; }',
    '  set -- $(sha256sum "${file}")',
    '  [ "$1" = "${expected}" ] || { echo "FAIL hash ${file}"; exit 22; }',
    '}',
    '',
    '# Complete every fallible readback before unlinking either root helper.',
    ...LIVE_ASSETS.map((asset) => `verify_file "${asset.sha256}" "${asset.destination}"`),
    ...LIVE_REMOVALS.map(([filePath, sha256]) => `verify_file "${sha256}" "${filePath}"`),
    `if [ -e "${D9PRO5G_CACHE_PATH}" ]; then verify_file "${D9PRO5G_PACKAGE_SHA256}" "${D9PRO5G_CACHE_PATH}"; fi`,
    '',
    '# Remove user-visible loaders first and the factory root path last.',
    ...LIVE_REMOVALS
      .filter(([filePath]) => !['/system/bin/cmd_root', '/system/xbin/su'].includes(filePath))
      .map(([filePath]) => `rm "${filePath}"`),
    'rm "/system/bin/cmd_root"',
    'rm "/system/xbin/su"',
    ...LIVE_REMOVALS.map(([filePath]) => `[ ! -e "${filePath}" ] || { echo "FAIL still-present ${filePath}"; exit 23; }`),
    `if [ -e "${D9PRO5G_CACHE_PATH}" ]; then rm "${D9PRO5G_CACHE_PATH}"; fi`,
    `rm -r "${stage}"`,
    'sync',
    'mount -o remount,ro /vendor',
    'blockdev --setro /dev/block/mmcblk0p19',
    '# Some vendor kernels keep / busy until reboot; the verified reboot below',
    '# returns it to its normal read-only boot mount.',
    'mount -o remount,ro / 2>/dev/null || true',
    'echo "RESULT=PASS"',
    '',
  ];
  return lines.join('\n');
};

const sleep = (milliseconds: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, milliseconds));

const parseSha256 = (output: string): string | null =>
  output.trim().match(/^([0-9a-f]{64})(?:\s|$)/)?.[1] || null;

const parseFreeBytes = (output: string): number | null => {
  const lines = output.trim().split('\n').filter(Boolean);
  const columns = lines.at(-1)?.trim().split(/\s+/) || [];
  const availableKiB = Number(columns[3]);
  return Number.isSafeInteger(availableKiB) && availableKiB >= 0 ? availableKiB * 1024 : null;
};

const hashFile = async (filePath: string): Promise<{ bytes: number; sha256: string }> =>
  new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    let bytes = 0;
    const stream = createReadStream(filePath);
    stream.on('data', (chunk: string | Buffer) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytes += buffer.length;
      hash.update(buffer);
    });
    stream.once('error', reject);
    stream.once('end', () => resolve({ bytes, sha256: hash.digest('hex') }));
  });

const expectedArmedMiscSha256 = (): string => {
  const command = Buffer.alloc(32);
  command.write('boot-recovery\0', 'ascii');
  const status = Buffer.alloc(32);
  const recovery = Buffer.alloc(768);
  recovery.write(`recovery\n--update_package=${D9PRO5G_CACHE_PATH}\n\0`, 'ascii');
  const first = Buffer.concat([command, status, recovery]);
  const hash = createHash('sha256');
  hash.update(first);
  const zeros = Buffer.alloc(1024 * 1024);
  let remaining = MISC_BYTES - first.length;
  while (remaining > 0) {
    const count = Math.min(remaining, zeros.length);
    hash.update(zeros.subarray(0, count));
    remaining -= count;
  }
  return hash.digest('hex');
};

const tcpOpen = (port: number): Promise<boolean> => new Promise((resolve) => {
  let settled = false;
  const finish = (value: boolean): void => {
    if (settled) return;
    settled = true;
    socket.destroy();
    resolve(value);
  };
  const socket = net.createConnection({
    host: '192.168.77.2',
    port,
    localAddress: '192.168.77.3',
    timeout: 1_500,
  });
  socket.once('connect', () => finish(true));
  socket.once('timeout', () => finish(false));
  socket.once('error', () => finish(false));
});

export class CureWorkflow {
  private readonly jobs = new Map<string, CureJobSnapshot>();

  private activeJobId: string | null = null;

  private readonly jobsDirectory: string;

  private readonly rescueDirectory: string;

  constructor(private readonly options: CureWorkflowOptions) {
    this.jobsDirectory = path.join(options.userDataPath, 'cure-jobs');
    this.rescueDirectory = path.join(options.userDataPath, 'rescue');
  }

  async start(serial: string): Promise<CureJobSnapshot> {
    if (this.activeJobId) {
      const active = this.jobs.get(this.activeJobId);
      if (active && !active.done) return active;
    }
    const now = new Date().toISOString();
    const jobId = `${Date.now()}-${randomBytes(8).toString('hex')}`;
    const snapshot: CureJobSnapshot = {
      jobId,
      serial,
      profileId: D9PRO5G_PROFILE_ID,
      state: 'PREFLIGHT',
      progress: 2,
      message: 'Revalidando la huella exacta antes de cualquier cambio.',
      startedAt: now,
      updatedAt: now,
      done: false,
    };
    this.jobs.set(jobId, snapshot);
    this.activeJobId = jobId;
    await this.persist(snapshot);
    void this.run(jobId).catch(async (error) => {
      const message = error instanceof Error ? error.message : String(error);
      await this.update(jobId, {
        state: 'FAILED',
        progress: 100,
        message: 'La reparación se detuvo de forma segura.',
        error: message,
        done: true,
      });
      this.activeJobId = null;
    });
    return snapshot;
  }

  async status(jobId: string): Promise<CureJobSnapshot> {
    if (!JOB_ID_PATTERN.test(jobId)) throw new Error('Identificador de trabajo inválido');
    const current = this.jobs.get(jobId);
    if (current) return current;
    const raw = await readFile(path.join(this.jobsDirectory, `${jobId}.json`), 'utf8');
    const parsed = JSON.parse(raw) as CureJobSnapshot;
    this.jobs.set(jobId, parsed);
    return parsed;
  }

  private async persist(snapshot: CureJobSnapshot): Promise<void> {
    await mkdir(this.jobsDirectory, { recursive: true, mode: 0o700 });
    const destination = path.join(this.jobsDirectory, `${snapshot.jobId}.json`);
    const temporary = `${destination}.new`;
    await writeFile(temporary, `${JSON.stringify(snapshot, null, 2)}\n`, { mode: 0o600 });
    const file = await open(temporary, 'r');
    await file.sync();
    await file.close();
    await rename(temporary, destination);
    const directory = await open(this.jobsDirectory, 'r');
    await directory.sync();
    await directory.close();
  }

  private async update(jobId: string, change: Partial<CureJobSnapshot>): Promise<void> {
    const current = this.jobs.get(jobId);
    if (!current) throw new Error('El trabajo de reparación no existe');
    const next = { ...current, ...change, updatedAt: new Date().toISOString() };
    this.jobs.set(jobId, next);
    await this.persist(next);
  }

  private async root(serial: string, command: string[], timeout = 30_000): Promise<string> {
    return this.options.shell(serial, ['su', '0', ...command], timeout);
  }

  private async optionalRoot(serial: string, command: string[], timeout = 30_000): Promise<string | null> {
    try {
      return await this.root(serial, command, timeout);
    } catch {
      return null;
    }
  }

  private async rootHash(serial: string, filePath: string, timeout = 180_000): Promise<string> {
    const parsed = parseSha256(await this.root(serial, ['sha256sum', filePath], timeout));
    if (!parsed) throw new Error(`No se pudo verificar ${filePath} en el dispositivo`);
    return parsed;
  }

  private async captureRescuePartition(
    serial: string,
    devicePath: string,
    destination: string,
    expectedBytes: number,
    expectedSha256: string,
  ): Promise<void> {
    const jobId = path.basename(path.dirname(destination));
    const imageName = path.basename(destination, '.img');
    const remote = `/data/local/tmp/.curebox-rescue-${jobId}-${imageName}.img`;
    if (await this.optionalRoot(serial, ['ls', remote]) !== null) {
      throw new Error(`Existe un respaldo temporal desconocido para ${imageName}`);
    }
    await this.root(serial, ['dd', `if=${devicePath}`, `of=${remote}`, 'bs=1048576'], 10 * 60_000);
    const [remoteHash, remoteBytes] = await Promise.all([
      this.rootHash(serial, remote, 180_000),
      this.root(serial, ['stat', '-c', '%s', remote]),
    ]);
    if (Number(remoteBytes.trim()) !== expectedBytes || remoteHash !== expectedSha256) {
      throw new Error(`La copia de rescate en el dispositivo no coincidió para ${devicePath}`);
    }
    await this.root(serial, ['chown', '2000:2000', remote]);
    await this.root(serial, ['chmod', '400', remote]);
    await this.options.runAdb(['-s', serial, 'pull', remote, destination], 10 * 60_000);
    const local = await hashFile(destination);
    if (local.bytes !== expectedBytes || local.sha256 !== expectedSha256) {
      throw new Error(`El respaldo local no coincidió para ${devicePath}`);
    }
    await this.root(serial, ['rm', remote]);
    await this.root(serial, ['sync']);
  }

  private async backupBootChain(jobId: string, plan: D9Pro5gCurePlan): Promise<void> {
    const directory = path.join(this.rescueDirectory, jobId);
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const rescue = D9PRO5G_PARTITIONS.filter((partition) => !['system', 'vendor'].includes(partition.name));
    for (let index = 0; index < rescue.length; index += 1) {
      const partition = rescue[index];
      await this.update(jobId, {
        progress: 8 + Math.round((index / rescue.length) * 12),
        message: `Guardando respaldo de rescate: ${partition.name}.`,
      });
      await this.captureRescuePartition(
        plan.serial,
        partition.path,
        path.join(directory, `${partition.name}.img`),
        partition.bytes,
        partition.sourceSha256,
      );
    }
    await writeFile(path.join(directory, 'manifest.json'), `${JSON.stringify({
      schemaVersion: 1,
      profileId: plan.profileId,
      serial: plan.serial,
      capturedAt: new Date().toISOString(),
      partitions: rescue.map(({ name, bytes, sourceSha256 }) => ({ name, bytes, sha256: sourceSha256 })),
    }, null, 2)}\n`, { mode: 0o600 });
  }

  private async verifyLocalBundle(): Promise<void> {
    const identity = await hashFile(this.options.bundlePath);
    if (identity.bytes !== D9PRO5G_PACKAGE_BYTES || identity.sha256 !== D9PRO5G_PACKAGE_SHA256) {
      throw new Error('El paquete local firmado no coincide con la identidad aprobada');
    }
    const info = await stat(this.options.bundlePath);
    if (!info.isFile()) throw new Error('El paquete local no es un archivo regular');
    for (const asset of LIVE_ASSETS) {
      const assetPath = path.join(this.options.liveAssetsPath, asset.name);
      const assetIdentity = await hashFile(assetPath);
      if (assetIdentity.sha256 !== asset.sha256) {
        throw new Error(`El componente local ${asset.name} no coincide con la identidad aprobada`);
      }
    }
  }

  private async applyLiveCure(jobId: string, serial: string): Promise<void> {
    for (const [filePath, expected] of Object.entries(D9PRO5G_LIVE_SOURCE_FILES)) {
      if (await this.rootHash(serial, filePath) !== expected) {
        throw new Error(`El archivo fuente cambió antes de reparar: ${filePath}`);
      }
    }
    const stage = `/data/local/tmp/.curebox-live-${jobId}`;
    if (await this.optionalRoot(serial, ['ls', stage]) !== null) {
      throw new Error('Existe un staging live desconocido');
    }
    await this.root(serial, ['mkdir', stage]);
    await this.root(serial, ['chown', '2000:2000', stage]);
    await this.root(serial, ['chmod', '700', stage]);
    for (let index = 0; index < LIVE_ASSETS.length; index += 1) {
      const asset = LIVE_ASSETS[index];
      const remote = `${stage}/${asset.name}`;
      await this.update(jobId, {
        progress: 25 + Math.round((index / LIVE_ASSETS.length) * 20),
        message: `Transfiriendo y verificando ${asset.name}.`,
      });
      await this.options.runAdb(['-s', serial, 'push', path.join(this.options.liveAssetsPath, asset.name), remote], 5 * 60_000);
      if (await this.rootHash(serial, remote) !== asset.sha256) {
        throw new Error(`El staging live no verificó ${asset.name}`);
      }
    }

    await this.update(jobId, { progress: 48, message: 'Aplicando reemplazos atómicos al firmware exacto.' });
    await this.root(serial, ['settings', 'put', 'global', 'wifi_on', '0']);
    await this.root(serial, ['svc', 'wifi', 'disable']);
    await this.root(serial, ['mount', '-o', 'remount,rw', '/']);
    await this.root(serial, ['blockdev', '--setrw', '/dev/block/mmcblk0p19']);
    await this.root(serial, ['mount', '-o', 'remount,rw', '/vendor']);
    await this.root(serial, ['mkdir', '-p', '/vendor/etc/curebox']);
    await this.root(serial, ['chown', '0:0', '/vendor/etc/curebox']);
    await this.root(serial, ['chmod', '755', '/vendor/etc/curebox']);
    await this.root(serial, ['chcon', 'u:object_r:vendor_configs_file:s0', '/vendor/etc/curebox']);

    for (const asset of LIVE_ASSETS) {
      const remote = `${stage}/${asset.name}`;
      const temporary = `${asset.destination}.curebox-new`;
      await this.root(serial, ['cp', remote, temporary]);
      await this.root(serial, ['chown', asset.owner, temporary]);
      await this.root(serial, ['chmod', asset.mode, temporary]);
      await this.root(serial, ['chcon', asset.context, temporary]);
      await this.root(serial, ['mv', temporary, asset.destination]);
    }

    const localFinalizer = path.join(this.jobsDirectory, `${jobId}.finalize.sh`);
    const remoteFinalizer = `${stage}/finalize.sh`;
    await writeFile(localFinalizer, buildLiveFinalizeScript(stage), { mode: 0o600 });
    const finalizerIdentity = await hashFile(localFinalizer);
    await this.options.runAdb(['-s', serial, 'push', localFinalizer, remoteFinalizer], 60_000);
    if (await this.rootHash(serial, remoteFinalizer) !== finalizerIdentity.sha256) {
      throw new Error('El finalizador root único no pasó SHA-256');
    }

    // This is intentionally one root process. It keeps uid 0 after unlinking
    // cmd_root and su, so verification, sync, cleanup, and remount still finish.
    const finalOutput = await this.root(serial, ['sh', remoteFinalizer], 10 * 60_000);
    if (finalOutput.trim().split('\n').at(-1) !== 'RESULT=PASS') {
      throw new Error('El finalizador root único no publicó RESULT=PASS');
    }
  }

  private async verifyRemoteFile(serial: string, filePath: string): Promise<void> {
    const hash = await this.rootHash(serial, filePath, 300_000);
    if (hash !== D9PRO5G_PACKAGE_SHA256) throw new Error(`La copia ${filePath} no coincide con el paquete firmado`);
    const metadata = await this.root(serial, ['stat', '-c', '%u:%g:%a:%h:%s', filePath]);
    if (metadata.trim() !== `0:0:400:1:${D9PRO5G_PACKAGE_BYTES}`) {
      throw new Error(`Metadatos inseguros para ${filePath}: ${metadata.trim()}`);
    }
  }

  private async stageBundle(jobId: string, serial: string): Promise<void> {
    const required = D9PRO5G_PACKAGE_BYTES + MIN_FREE_MARGIN;
    const [cacheOutput, dataOutput] = await Promise.all([
      this.root(serial, ['df', '-k', '/cache']),
      this.root(serial, ['df', '-k', '/data']),
    ]);
    const cacheFree = parseFreeBytes(cacheOutput);
    const dataFree = parseFreeBytes(dataOutput);
    if (cacheFree === null || cacheFree < required) throw new Error('La partición cache no tiene espacio seguro para el paquete');
    if (dataFree === null || dataFree < required) throw new Error('La partición data no tiene espacio temporal para el paquete');

    const existing = await this.optionalRoot(serial, ['sha256sum', D9PRO5G_CACHE_PATH], 300_000);
    if (existing !== null) {
      if (parseSha256(existing) !== D9PRO5G_PACKAGE_SHA256) {
        throw new Error('Ya existe un archivo desconocido en la ruta final de cache');
      }
      await this.verifyRemoteFile(serial, D9PRO5G_CACHE_PATH);
      return;
    }
    if (await this.optionalRoot(serial, ['ls', CACHE_PARTIAL]) !== null) {
      throw new Error('Existe un staging parcial desconocido en cache');
    }
    if (await this.optionalRoot(serial, ['ls', DATA_INCOMING]) !== null) {
      throw new Error('Existe un staging parcial desconocido en data');
    }

    await this.update(jobId, { progress: 25, message: 'Transfiriendo el paquete firmado a la TV box.' });
    await this.options.runAdb(['-s', serial, 'push', this.options.bundlePath, DATA_INCOMING], 30 * 60_000);
    const incomingHash = parseSha256(await this.options.shell(serial, ['sha256sum', DATA_INCOMING], 300_000));
    if (incomingHash !== D9PRO5G_PACKAGE_SHA256) throw new Error('La transferencia temporal no pasó SHA-256');

    await this.update(jobId, { progress: 55, message: 'Publicando el paquete en recovery con permisos restringidos.' });
    await this.root(serial, ['cp', DATA_INCOMING, CACHE_PARTIAL], 15 * 60_000);
    await this.root(serial, ['chown', '0:0', CACHE_PARTIAL]);
    await this.root(serial, ['chmod', '400', CACHE_PARTIAL]);
    await this.root(serial, ['sync']);
    await this.verifyRemoteFile(serial, CACHE_PARTIAL);
    await this.root(serial, ['mv', CACHE_PARTIAL, D9PRO5G_CACHE_PATH]);
    await this.root(serial, ['sync']);
    await this.verifyRemoteFile(serial, D9PRO5G_CACHE_PATH);
    await this.root(serial, ['rm', DATA_INCOMING]);
    await this.root(serial, ['sync']);
  }

  private async removeUserVisibleLoaders(serial: string): Promise<void> {
    for (const packageName of ['com.lz.sysplugin', 'com.example.himac']) {
      await this.options.shell(serial, ['pm', 'disable-user', '--user', '0', packageName]);
      const result = await this.options.shell(serial, ['pm', 'uninstall', '--user', '0', packageName]);
      if (!/Success|not installed for 0/i.test(result)) {
        throw new Error(`No se pudo retirar ${packageName} antes de recovery`);
      }
    }
  }

  private async armRecovery(serial: string): Promise<void> {
    await this.root(serial, ['settings', 'put', 'global', 'wifi_on', '0']);
    await this.root(serial, ['svc', 'wifi', 'disable']);
    const cleanMisc = await this.rootHash(serial, '/dev/block/mmcblk0p15');
    if (cleanMisc !== D9PRO5G_MISC_SOURCE_SHA256) throw new Error('misc no está en el estado limpio exacto');

    let setupOutput = '';
    try {
      setupOutput = await this.root(serial, [
        'service', 'call', 'recovery', '2', 's16', `'--update_package=${D9PRO5G_CACHE_PATH}'`,
      ]);
    } catch {
      // A transport error is ambiguous because setupBcb may already have written misc.
    }
    const armedHash = await this.rootHash(serial, '/dev/block/mmcblk0p15');
    const expected = expectedArmedMiscSha256();
    if (armedHash !== expected) {
      throw new Error(`Recovery no quedó armada exactamente (${setupOutput.trim() || 'sin respuesta'})`);
    }
  }

  private async waitForReceipt(jobId: string): Promise<void> {
    let sawDisconnect = false;
    for (let attempt = 0; attempt < 420; attempt += 1) {
      const marks = await this.options.discoverMarks();
      if (marks.some((mark) => mark.receiptId === D9PRO5G_RECEIPT_ID)) {
        const [rootPort, legacyAdb] = await Promise.all([tcpOpen(40000), tcpOpen(5555)]);
        if (rootPort || legacyAdb) throw new Error('El recibo apareció, pero un puerto raíz quedó expuesto');
        return;
      }
      try {
        await this.options.runAdb(['-s', this.jobs.get(jobId)?.serial || '', 'get-state'], 2_000);
      } catch {
        sawDisconnect = true;
      }
      if (attempt === 6 && !sawDisconnect) throw new Error('La TV box no entró en recovery');
      if (attempt % 6 === 0) {
        await this.update(jobId, {
          progress: Math.min(94, 72 + Math.floor(attempt / 12)),
          message: sawDisconnect
            ? 'Recovery está escribiendo y verificando las particiones. No desconectes la alimentación.'
            : 'Esperando que recovery tome el control.',
        });
      }
      await sleep(5_000);
    }
    throw new Error('Recovery no publicó el recibo firmado dentro del tiempo esperado');
  }

  private async run(jobId: string): Promise<void> {
    const initial = this.jobs.get(jobId);
    if (!initial) throw new Error('Trabajo inexistente');
    const plan = await this.options.revalidate(initial.serial);
    await this.verifyLocalBundle();
    await this.update(jobId, { progress: 7, message: 'Huella exacta revalidada. Creando respaldo de rescate.' });
    await this.backupBootChain(jobId, plan);
    await this.update(jobId, { state: 'STAGING', progress: 22, message: 'Respaldo verificado. Preparando el cure live exacto.' });
    await this.removeUserVisibleLoaders(plan.serial);
    await this.applyLiveCure(jobId, plan.serial);
    await this.update(jobId, { state: 'RECOVERY_RUNNING', progress: 72, message: 'Firmware verificado. Reiniciando la TV box.' });
    try {
      await this.options.runAdb(['-s', plan.serial, 'reboot'], 10_000);
    } catch {
      // Disconnect during a verified reboot is expected.
    }
    await this.update(jobId, { state: 'VERIFYING_RESULT', progress: 75, message: 'Esperando el control final y el recibo firmado.' });
    await this.waitForReceipt(jobId);
    await this.update(jobId, {
      state: 'COMPLETE',
      progress: 100,
      message: 'Reparación verificada. Recibo CureBox firmado disponible por LAN.',
      done: true,
    });
    this.activeJobId = null;
  }
}
