import { createHash, randomBytes } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, open, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { asRootShellCommand, quoteAndroidShellArgument } from '../adapters/android-shell';
import type { CureJobSnapshot, DiscoveredCureMark, ScanResult } from '../shared/contracts';
import type { CureProfileAdapter, ReportScanProgress } from '../engine/cure-engine';
import {
  classifyDinax400m,
  describeDinax400mRecoveryFailure,
  DINAX_400M_CACHE_PATH,
  DINAX_400M_MISC_SOURCE_SHA256,
  DINAX_400M_PACKAGE_BYTES,
  DINAX_400M_PACKAGE_SHA256,
  DINAX_400M_PARTITIONS,
  DINAX_400M_PROFILE_ID,
  DINAX_400M_RECEIPT_ID,
  DINAX_400M_SUPERSEDED_PACKAGE_SHA256S,
  type Dinax400mObservation,
} from '../engine/dinax-family-400m';

type RunAdb = (args: string[], timeout?: number) => Promise<string>;
type DeviceShell = (serial: string, command: string[], timeout?: number) => Promise<string>;

interface Options {
  userDataPath: string;
  bundlePath: string;
  runAdb: RunAdb;
  shell: DeviceShell;
  discoverMarks(): Promise<DiscoveredCureMark[]>;
}

const hashFile = async (filePath: string): Promise<{ bytes: number; sha256: string }> => new Promise((resolve, reject) => {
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

const parseHash = (value: string): string => value.match(/^[0-9a-f]{64}(?=\s)/)?.[0] || '';
const sleep = (milliseconds: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, milliseconds));
const parseFreeBytes = (output: string): number => {
  const columns = output.trim().split('\n').at(-1)?.trim().split(/\s+/) || [];
  const kib = Number(columns[3]);
  return Number.isSafeInteger(kib) && kib >= 0 ? kib * 1024 : 0;
};

const expectedArmedMisc = (): string => {
  const first = Buffer.alloc(832);
  first.write('boot-recovery\0', 0, 'ascii');
  first.write(`recovery\n--update_package=${DINAX_400M_CACHE_PATH}\n\0`, 64, 'ascii');
  const digest = createHash('sha256');
  digest.update(first);
  let remaining = (20 * 1024 * 1024) - first.length;
  const zeros = Buffer.alloc(1024 * 1024);
  while (remaining > 0) {
    const count = Math.min(remaining, zeros.length);
    digest.update(zeros.subarray(0, count));
    remaining -= count;
  }
  return digest.digest('hex');
};

export const createDinax400mProfile = (options: Options): CureProfileAdapter => {
  const root = (serial: string, command: string[], timeout = 30_000): Promise<string> =>
    options.shell(serial, ['su', '0', ...command], timeout);
  const rootScript = (serial: string, script: string, timeout = 30_000): Promise<string> =>
    options.shell(serial, asRootShellCommand(script), timeout);

  const inspect = async (serial: string, report?: ReportScanProgress): Promise<ScanResult | null> => {
    report?.({ serial, stage: 'familia-de-hardware', completed: 0, total: 3, message: 'Identificando hardware y geometría; la huella de firmware no será un bloqueo por sí sola.' });
    const [hardware, model, fingerprint, rootUid, wifi, routes, cmdline, flashBytes, bundle] = await Promise.all([
      options.shell(serial, ['getprop', 'ro.hardware']),
      options.shell(serial, ['getprop', 'ro.product.model']),
      options.shell(serial, ['getprop', 'ro.build.fingerprint']),
      root(serial, ['id', '-u']),
      options.shell(serial, ['settings', 'get', 'global', 'wifi_on']),
      options.shell(serial, ['ip', 'route']),
      root(serial, ['cat', '/proc/cmdline']),
      root(serial, ['blockdev', '--getsize64', '/dev/block/mmcblk0']),
      hashFile(options.bundlePath).catch(() => ({ bytes: 0, sha256: '' })),
    ]);
    if (hardware !== 'bigfish') return null;
    report?.({ serial, stage: 'geometría', completed: 1, total: 3, message: 'Comprobando rutas y tamaños de partición. No se realizarán cambios.' });
    const partitionSizes: Record<string, string> = {};
    const partitionLinks: Record<string, string> = {};
    for (const [name, device] of DINAX_400M_PARTITIONS) {
      [partitionSizes[name], partitionLinks[name]] = await Promise.all([
        root(serial, ['blockdev', '--getsize64', device]),
        root(serial, ['readlink', '-f', `/dev/block/platform/soc/f9830000.himciv200.MMC/by-name/${name}`]),
      ]);
    }
    report?.({ serial, stage: 'paquete-firmado', completed: 2, total: 3, message: 'Validando el bundle completo para la familia 400M.' });
    const observation: Dinax400mObservation = {
      serial, hardware, model, fingerprint, rootUid, wifi, routes, cmdline, flashBytes,
      partitionSizes, partitionLinks,
      bundleVerified: bundle.bytes === DINAX_400M_PACKAGE_BYTES && bundle.sha256 === DINAX_400M_PACKAGE_SHA256,
    };
    return classifyDinax400m(observation);
  };

  const jobs = new Map<string, CureJobSnapshot>();
  const update = (jobId: string, change: Partial<CureJobSnapshot>): void => {
    const current = jobs.get(jobId);
    if (!current) throw new Error('Trabajo inexistente');
    jobs.set(jobId, { ...current, ...change, updatedAt: new Date().toISOString() });
  };

  const run = async (jobId: string): Promise<void> => {
    const initial = jobs.get(jobId);
    if (!initial) throw new Error('Trabajo inexistente');
    const result = await inspect(initial.serial);
    if (result?.verdict !== 'COMPATIBLE') throw new Error(result?.reason || 'La familia dejó de coincidir');
    update(jobId, { progress: 8, message: 'Plan familiar revalidado. Preparando el paquete firmado.' });
    const misc = parseHash(await root(initial.serial, ['sha256sum', '/dev/block/mmcblk0p15']));
    if (misc !== DINAX_400M_MISC_SOURCE_SHA256) throw new Error('misc no está en el estado limpio esperado');
    const remoteChunk = '/data/local/tmp/.curebox-family-400m-v1.chunk';
    const partial = '/cache/.curebox-family-400m-v1.partial';
    const exists = async (remote: string): Promise<boolean> => {
      try { await root(initial.serial, ['ls', remote]); return true; } catch { return false; }
    };
    if (await exists(remoteChunk) || await exists(partial)) {
      throw new Error('Existe un staging previo desconocido; CureBox no lo sobrescribirá');
    }
    let packageStaged = false;
    if (await exists(DINAX_400M_CACHE_PATH)) {
      const existingHash = parseHash(await root(initial.serial, ['sha256sum', DINAX_400M_CACHE_PATH], 10 * 60_000));
      if (existingHash === DINAX_400M_PACKAGE_SHA256) {
        packageStaged = true;
        update(jobId, { progress: 50, message: 'El paquete firmado actual ya estaba verificado en recovery.' });
      } else if (DINAX_400M_SUPERSEDED_PACKAGE_SHA256S.has(existingHash)) {
        await root(initial.serial, ['rm', DINAX_400M_CACHE_PATH]);
      } else {
        throw new Error('Existe un paquete de recovery desconocido; CureBox no lo sobrescribirá');
      }
    }

    if (!packageStaged) {
      const [cacheFree, dataFree] = await Promise.all([
        root(initial.serial, ['df', '-k', '/cache']).then(parseFreeBytes),
        root(initial.serial, ['df', '-k', '/data']).then(parseFreeBytes),
      ]);
      const margin = 64 * 1024 * 1024;
      const chunkBytes = 32 * 1024 * 1024;
      if (cacheFree < DINAX_400M_PACKAGE_BYTES + margin || dataFree < chunkBytes + margin) {
        throw new Error('No hay espacio seguro para staging por bloques');
      }
      await root(initial.serial, ['touch', partial]);
      await root(initial.serial, ['chown', '0:0', partial]);
      await root(initial.serial, ['chmod', '600', partial]);
      const stagingDirectory = path.join(options.userDataPath, 'staging');
      const localChunk = path.join(stagingDirectory, `${jobId}.chunk`);
      await mkdir(stagingDirectory, { recursive: true, mode: 0o700 });
      const source = await open(options.bundlePath, 'r');
      let stagingComplete = false;
      try {
        let offset = 0;
        while (offset < DINAX_400M_PACKAGE_BYTES) {
          const buffer = Buffer.alloc(Math.min(chunkBytes, DINAX_400M_PACKAGE_BYTES - offset));
          const { bytesRead } = await source.read(buffer, 0, buffer.length, offset);
          if (bytesRead !== buffer.length) throw new Error('Lectura corta del bundle local');
          await writeFile(localChunk, buffer, { mode: 0o600 });
          await options.runAdb(['-s', initial.serial, 'push', localChunk, remoteChunk], 5 * 60_000);
          await rootScript(
            initial.serial,
            `cat ${quoteAndroidShellArgument(remoteChunk)} >> ${quoteAndroidShellArgument(partial)}`,
            5 * 60_000,
          );
          await root(initial.serial, ['rm', remoteChunk]);
          offset += bytesRead;
          update(jobId, { state: 'STAGING', progress: 12 + Math.round((offset / DINAX_400M_PACKAGE_BYTES) * 38), message: `Transfiriendo el paquete firmado por bloques (${Math.round((offset / DINAX_400M_PACKAGE_BYTES) * 100)}%).` });
        }
        stagingComplete = true;
      } finally {
        await source.close();
        await unlink(localChunk).catch(() => undefined);
        if (!stagingComplete) {
          await root(initial.serial, ['rm', '-f', remoteChunk]).catch(() => undefined);
          await root(initial.serial, ['rm', '-f', partial]).catch(() => undefined);
        }
      }
      await root(initial.serial, ['sync']);
      if (parseHash(await root(initial.serial, ['sha256sum', partial], 10 * 60_000)) !== DINAX_400M_PACKAGE_SHA256) {
        throw new Error('La copia de recovery no pasó SHA-256');
      }
      await root(initial.serial, ['mv', partial, DINAX_400M_CACHE_PATH]);
      await root(initial.serial, ['chmod', '400', DINAX_400M_CACHE_PATH]);
      await root(initial.serial, ['sync']);
    }
    if (parseHash(await root(initial.serial, ['sha256sum', DINAX_400M_CACHE_PATH], 10 * 60_000)) !== DINAX_400M_PACKAGE_SHA256) {
      throw new Error('El paquete final de recovery no pasó SHA-256');
    }
    update(jobId, { state: 'ARMING_RECOVERY', progress: 66, message: 'Paquete verificado. Armando recovery de forma comprobable.' });
    try {
      await root(initial.serial, ['service', 'call', 'recovery', '2', 's16', `'--update_package=${DINAX_400M_CACHE_PATH}'`]);
    } catch {
      // setupBcb may close the transport after committing misc.
    }
    if (parseHash(await root(initial.serial, ['sha256sum', '/dev/block/mmcblk0p15'])) !== expectedArmedMisc()) {
      throw new Error('Recovery no quedó armada exactamente');
    }
    update(jobId, { state: 'RECOVERY_RUNNING', progress: 72, message: 'Recovery escribirá system/vendor completos y verificará el readback.' });
    try { await options.runAdb(['-s', initial.serial, 'reboot'], 10_000); } catch { /* expected disconnect */ }
    for (let attempt = 0; attempt < 420; attempt += 1) {
      if ((await options.discoverMarks()).some((mark) => mark.receiptId === DINAX_400M_RECEIPT_ID)) {
        update(jobId, { state: 'COMPLETE', progress: 100, message: 'Reparación verificada y recibo firmado disponible por LAN.', done: true });
        return;
      }
      if (attempt >= 12 && attempt % 6 === 0) {
        let recoveryFailure: string | null = null;
        try {
          if (await options.shell(initial.serial, ['getprop', 'sys.boot_completed'], 5_000) === '1') {
            recoveryFailure = describeDinax400mRecoveryFailure(
              await root(initial.serial, ['cat', '/cache/recovery/last_log'], 10_000),
            );
          }
        } catch {
          // A healthy cured target intentionally stops exposing ambient ADB.
        }
        if (recoveryFailure) throw new Error(recoveryFailure);
      }
      if (attempt % 6 === 0) update(jobId, { state: 'VERIFYING_RESULT', progress: Math.min(95, 76 + Math.floor(attempt / 12)), message: 'Esperando el recibo firmado y el control final.' });
      await sleep(5_000);
    }
    throw new Error('Recovery no publicó el recibo dentro del tiempo esperado');
  };

  return {
    id: DINAX_400M_PROFILE_ID,
    inspect,
    execution: {
      start: async (serial) => {
        const now = new Date().toISOString();
        const snapshot: CureJobSnapshot = { jobId: `${Date.now()}-${randomBytes(8).toString('hex')}`, serial, profileId: DINAX_400M_PROFILE_ID, state: 'PREFLIGHT', progress: 2, message: 'Revalidando la familia antes de cualquier cambio.', startedAt: now, updatedAt: now, done: false };
        jobs.set(snapshot.jobId, snapshot);
        void run(snapshot.jobId).catch((error) => update(snapshot.jobId, { state: 'FAILED', progress: 100, message: 'La reparación se detuvo de forma segura.', error: error instanceof Error ? error.message : String(error), done: true }));
        return snapshot;
      },
      status: async (jobId) => {
        const snapshot = jobs.get(jobId);
        if (!snapshot) throw new Error('Trabajo inexistente');
        return snapshot;
      },
    },
  };
};
