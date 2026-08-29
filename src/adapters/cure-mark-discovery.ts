import http from 'node:http';
import type { DeviceCandidate, DiscoveredCureMark } from '../shared/contracts';
import { verifyCureMark } from '../engine/cure-mark';

const LAN_MARK_HOST = '192.168.77.2';
const LAN_MARK_PORT = 3232;
const LAN_MARK_SOURCE = '192.168.77.3';
const MARK_PATH = '/.well-known/curebox/v1/receipt';
const DEVICE_MARK_PATH = '/vendor/etc/curebox/receipt.json';
const MAX_MARK_BYTES = 64 * 1024;

type DeviceShell = (serial: string, command: string[], timeout?: number) => Promise<string>;

const readLanMark = (): Promise<string | null> => new Promise((resolve) => {
  let settled = false;
  const finish = (value: string | null): void => {
    if (settled) return;
    settled = true;
    resolve(value);
  };
  const request = http.request({
    host: LAN_MARK_HOST,
    port: LAN_MARK_PORT,
    localAddress: LAN_MARK_SOURCE,
    path: MARK_PATH,
    method: 'GET',
    agent: false,
    timeout: 1_500,
    headers: { Accept: 'application/vnd.curebox.receipt+json; version=1' },
  }, (response) => {
    const contentType = response.headers['content-type'];
    if (response.statusCode !== 200
      || contentType !== 'application/vnd.curebox.receipt+json; version=1') {
      response.resume();
      finish(null);
      return;
    }
    const chunks: Buffer[] = [];
    let bytes = 0;
    response.on('data', (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > MAX_MARK_BYTES) {
        request.destroy();
        finish(null);
        return;
      }
      chunks.push(chunk);
    });
    response.on('end', () => finish(Buffer.concat(chunks).toString('utf8')));
    response.on('error', () => finish(null));
  });
  request.on('timeout', () => request.destroy());
  request.on('error', () => finish(null));
  request.end();
});

const summarizeMark = (
  raw: string,
  source: 'LAN' | 'USB',
  transport: string,
  trustedKeys: Readonly<Record<string, string>>,
): DiscoveredCureMark | null => {
  const verified = verifyCureMark(raw, trustedKeys);
  if (!verified) return null;
  return {
    source,
    transport,
    receiptId: verified.payload.receiptId,
    bundleId: verified.payload.bundleId,
    completedAt: verified.payload.completedAt,
    classification: verified.payload.classification,
    hardware: verified.payload.target.hardware,
  };
};

export const discoverCureMarks = async (
  devices: DeviceCandidate[],
  shell: DeviceShell,
  trustedKeys: Readonly<Record<string, string>>,
): Promise<DiscoveredCureMark[]> => {
  const lanPromise = readLanMark().then((raw) => raw
    ? summarizeMark(raw, 'LAN', `${LAN_MARK_HOST}:${LAN_MARK_PORT}`, trustedKeys)
    : null);
  const adbPromises = devices
    .filter((device) => device.state === 'device')
    .map(async (device) => {
      try {
        const raw = await shell(device.serial, ['cat', DEVICE_MARK_PATH], 2_000);
        return summarizeMark(
          raw,
          device.serial.includes(':') ? 'LAN' : 'USB',
          device.serial,
          trustedKeys,
        );
      } catch {
        return null;
      }
    });
  const discovered = (await Promise.all([lanPromise, ...adbPromises]))
    .filter((mark): mark is DiscoveredCureMark => mark !== null);
  return discovered.filter((mark, index) =>
    discovered.findIndex((candidate) => candidate.receiptId === mark.receiptId) === index);
};
