import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createReadStream } from 'node:fs';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const packagePath = process.argv[2] || 'artifacts/dinax-family-400m/dinax-cure-family-400m-v1-signed.zip';
const manifestPath = process.argv[3] || 'artifacts/dinax-family-400m/manifest.json';
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));

const hashFile = (filePath) => new Promise((resolve, reject) => {
  const hash = createHash('sha256');
  const stream = createReadStream(filePath);
  stream.on('data', (chunk) => hash.update(chunk));
  stream.once('error', reject);
  stream.once('end', () => resolve(hash.digest('hex')));
});

const packageStat = await stat(packagePath);
const packageHash = await hashFile(packagePath);
if (packageStat.size !== manifest.package.bytes || packageHash !== manifest.package.sha256) {
  throw new Error(`Bundle identity mismatch: bytes=${packageStat.size} sha256=${packageHash}`);
}

execFileSync('unzip', ['-tq', packagePath], { stdio: 'inherit' });
const updater = execFileSync('unzip', ['-p', packagePath, 'META-INF/com/google/android/update-binary'], {
  maxBuffer: 8 * 1024 * 1024,
});
const updaterHash = createHash('sha256').update(updater).digest('hex');
if (updaterHash !== manifest.package.updaterSha256) {
  throw new Error(`Updater hash mismatch: ${updaterHash}`);
}

const temporary = await mkdtemp(path.join(os.tmpdir(), 'curebox-family-verify.'));
try {
  const updaterPath = path.join(temporary, 'update-binary');
  await writeFile(updaterPath, updater, { mode: 0o700 });
  const buildInfo = execFileSync('go', ['version', '-m', updaterPath], { encoding: 'utf8' });
  const expected = `go${manifest.validation.goVersion}`;
  if (!buildInfo.split('\n').some((line) => {
    const value = line.trim();
    return value === expected || value.endsWith(`: ${expected}`);
  })) {
    throw new Error(`Updater does not embed mandatory ${expected}:\n${buildInfo}`);
  }

  execFileSync('unzip', ['-q', packagePath, 'vendor.img', '-d', temporary]);
  const vendorPath = path.join(temporary, 'vendor.img');
  const vendorHash = await hashFile(vendorPath);
  if (vendorHash !== manifest.target.vendorSha256) {
    throw new Error(`Vendor image hash mismatch: ${vendorHash}`);
  }
  const debugfs = process.env.DEBUGFS || '/opt/homebrew/opt/e2fsprogs/sbin/debugfs';
  const publisherPath = path.join(temporary, 'curebox-mark-server');
  const receiptPath = path.join(temporary, 'receipt.json');
  const maintenancePath = path.join(temporary, 'dinax-maintenance.sh');
  execFileSync(debugfs, ['-R', `dump /bin/curebox-mark-server ${publisherPath}`, vendorPath]);
  execFileSync(debugfs, ['-R', `dump /etc/curebox/receipt.json ${receiptPath}`, vendorPath]);
  execFileSync(debugfs, ['-R', `dump /etc/dinax-maintenance.sh ${maintenancePath}`, vendorPath]);
  const [publisherHash, receiptHash, maintenanceHash] = await Promise.all([
    hashFile(publisherPath),
    hashFile(receiptPath),
    hashFile(maintenancePath),
  ]);
  if (publisherHash !== manifest.target.publisherSha256
    || receiptHash !== manifest.target.receiptSha256
    || maintenanceHash !== manifest.target.maintenancePolicySha256) {
    throw new Error(`Passive mark mismatch: publisher=${publisherHash} receipt=${receiptHash} maintenance=${maintenanceHash}`);
  }
  const publisherBuildInfo = execFileSync('go', ['version', '-m', publisherPath], { encoding: 'utf8' });
  const publisherExpected = `go${manifest.validation.publisherGoVersion}`;
  if (!publisherBuildInfo.split('\n').some((line) => {
    const value = line.trim();
    return value === publisherExpected || value.endsWith(`: ${publisherExpected}`);
  })) {
    throw new Error(`Publisher does not embed mandatory ${publisherExpected}`);
  }
  const publisherStrings = execFileSync('strings', [publisherPath], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  if (publisherStrings.includes('/cache/') || publisherStrings.includes('/data/')) {
    throw new Error('Publisher improperly depends on resettable cache/data state');
  }
  const maintenance = await readFile(maintenancePath, 'utf8');
  if (maintenance.includes('EXPECTED_TOKEN=')
    || maintenance.includes('service.adb.tcp.port "3222"')
    || !maintenance.includes('service.adb.tcp.port -1')) {
    throw new Error('Public image contains a reusable maintenance credential or network ADB path');
  }
  const publisherStat = execFileSync(debugfs, ['-R', 'stat /bin/curebox-mark-server', vendorPath], { encoding: 'utf8' });
  const receiptStat = execFileSync(debugfs, ['-R', 'stat /etc/curebox/receipt.json', vendorPath], { encoding: 'utf8' });
  if (!publisherStat.includes('Mode:  0755') || !publisherStat.includes('vendor_toolbox_exec')
    || !receiptStat.includes('Mode:  0444') || !receiptStat.includes('vendor_configs_file')) {
    throw new Error('Passive mark metadata or SELinux context mismatch');
  }
  process.stdout.write(`bundle_sha256=${packageHash}\nupdater_sha256=${updaterHash}\nupdater_go=${expected}\nvendor_sha256=${vendorHash}\npublisher_sha256=${publisherHash}\npublisher_go=${publisherExpected}\nreceipt_sha256=${receiptHash}\nmaintenance_sha256=${maintenanceHash}\nnetwork_adb_after_cure=DISABLED\nfactory_reset_survivable_mark=PASS\n`);
} finally {
  await rm(temporary, { recursive: true, force: true });
}
