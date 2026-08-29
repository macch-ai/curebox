import type { ScanResult } from '../shared/contracts';

export const D9PRO5G_PROFILE_ID = 'dinax-d9pro5g-profile2-v1';
export const D9PRO5G_FINGERPRINT = 'google/walley/eros-p1:10/D9PRO5G/eng.rom.20250703.103825:userdebug/test-keys';
export const D9PRO5G_PARTITION_LAYOUT = 'mmcblk0:1M(fastboot),512K(bootargs),512K(bootargsbak),20M(recovery),2M(deviceinfo),8M(securestore),8M(baseparam),8M(pqparam),2M(dtbo),10M(logo),10M(logobak),20M(fastplay),20M(recoverybak),60M(boot),20M(misc),20M(trustedcore),1700M(system),1000M(cache),1000M(vendor),50M(private),-(userdata)';
export const D9PRO5G_PACKAGE_NAME = 'dinax-cure-d9pro5g-v1-signed.zip';
export const D9PRO5G_CACHE_PATH = '/cache/dinax-cure-d9pro5g-v1.zip';
export const D9PRO5G_RESULT_COPY = '/data/local/tmp/dinax-cure-d9pro5g-v1-result.txt';
export const D9PRO5G_RECEIPT_ID = 'dinax-d9pro5g-profile2-live-v1-20260828';
export const D9PRO5G_PACKAGE_BYTES = 626_951_212;
export const D9PRO5G_PACKAGE_SHA256 = '2912c8b4d7cf7c4ceeb10578e095654f896be79776716ce10895f6a517a99401';
export const D9PRO5G_MISC_SOURCE_SHA256 = 'cd52d81e25f372e6fa4db2c0dfceb59862c1969cab17096da352b34950c973cc';
export const D9PRO5G_SYSTEM_POST_RECOVERY_ABORT_SHA256 = '004da614ce512130ed9f5f11910544c651586dae42802e918050ccb494a4004a';
export const D9PRO5G_LIVE_SOURCE_FILES: Readonly<Record<string, string>> = {
  '/init.bigfish.rc': '327730e1e829d6c34a365b65c0d7c2b48c9d47f46b7f8cb7ee27c4a854d02b7b',
  '/system/etc/prop.default': '2acff67a3d9b9cf8479e3e16b0dde2b2425878a074620c96b5520af2256e7c66',
  '/vendor/etc/init/hw/init.bigfish.rc': '3e082046fc2d5f646525275c6907f37c5caa8bf9b5d8cac04f9e598f49a7e2ad',
  '/system/bin/cmd_root': '49dfb5355cb414c44be1acaef32974cb4be9f690e3e3f21ec17680ee4b643b65',
  '/system/xbin/su': '79030b7434c4ef606b32f6cd02caf2c47d64a67adbedf8eba06da96ce6b7429c',
  '/system/app/HiMac/HiMac.apk': '7910459284ffeb8e18272179d03b2e5840308c4d98a5f6fd122bf31202b5dae3',
  '/system/app/HiMac/oat/arm/HiMac.odex': '5b4c787d34c916e29555e66fbb3c4d26eca56351c1435fb4f7b798fdf5f3a86d',
  '/system/app/HiMac/oat/arm/HiMac.vdex': '0e6e89eb81f6e042e6b4c5c36898ae011e2f5b8b835d695361cd01aaa798c3a2',
  '/system/app/SysPlugin/SysPlugin.apk': '5738da3ad8503cc804e1af411c84f354d35daa4f0e15057401f1041f7f9fd302',
  '/vendor/preinstall/GetApps.apk': 'c41cf1d18f37f32079d059c01a8b7bed239e3c4504b6d276f4318c64c86b8958',
};

export interface PartitionIdentity {
  name: string;
  path: string;
  bytes: number;
  sourceSha256: string;
  targetSha256?: string;
}

export const D9PRO5G_PARTITIONS: readonly PartitionIdentity[] = [
  { name: 'fastboot', path: '/dev/block/mmcblk0p1', bytes: 1_048_576, sourceSha256: 'd52eba0ce348e789bbd0b98c1a115711c999955cc6f1d125d12cc8c1443cfcef' },
  { name: 'bootargs', path: '/dev/block/mmcblk0p2', bytes: 524_288, sourceSha256: '178a1f799818d3d98e1ca931523079106cc02327be92548f5472787c2262fd1d' },
  { name: 'bootargsbak', path: '/dev/block/mmcblk0p3', bytes: 524_288, sourceSha256: '178a1f799818d3d98e1ca931523079106cc02327be92548f5472787c2262fd1d' },
  { name: 'recovery', path: '/dev/block/mmcblk0p4', bytes: 20_971_520, sourceSha256: 'efc1a9162ac4eab52d1d068a0d04cb5c0465a61d5717ca91558be027e1e8a934' },
  { name: 'deviceinfo', path: '/dev/block/mmcblk0p5', bytes: 2_097_152, sourceSha256: '94f6aa75ef2978487578558094728c3642cb59bb0ce7062c4fee931e7b974442' },
  { name: 'dtbo', path: '/dev/block/mmcblk0p9', bytes: 2_097_152, sourceSha256: '3c83d55dd70386ff945de5468e40da215e7b34dc46a040747444ff49e6813822' },
  { name: 'recoverybak', path: '/dev/block/mmcblk0p13', bytes: 20_971_520, sourceSha256: '646207a8d585193baf1796dd54f2b2f6f530a05697745695e7deeb52a230801c' },
  { name: 'boot', path: '/dev/block/mmcblk0p14', bytes: 62_914_560, sourceSha256: '9a08c41e350247683fcee813c7efe13a2d57da5d73c1126dad2b569375ef2cb6' },
  { name: 'misc', path: '/dev/block/mmcblk0p15', bytes: 20_971_520, sourceSha256: D9PRO5G_MISC_SOURCE_SHA256 },
  { name: 'system', path: '/dev/block/mmcblk0p17', bytes: 1_782_579_200, sourceSha256: '09572863d16db1ee6bb87ce907b2febeaaec919213fe7f135fc2778e35c275db', targetSha256: '701d0ef74529676fb4e090b7d659e356ae97675623eb3bb4a27c6d61c412f6ee' },
  { name: 'vendor', path: '/dev/block/mmcblk0p19', bytes: 1_048_576_000, sourceSha256: '17ec8681166541fdf469cd74e62111b89a5d2e0e64d990bacc4383c87255bdaf', targetSha256: 'f7a770431f3765c5c0c86c171927aa3eee6d660baa294c611e49b4478b7d8a31' },
];

export interface D9Pro5gObservation {
  serial: string;
  hardware: string;
  model: string;
  fingerprint: string;
  wifi: string;
  routes: string;
  rootUid: string;
  cmdline: string;
  launcherSha256: string;
  packages: string[];
  presentRootFiles: string[];
  partitionHashes: Record<string, string>;
  criticalFileHashes: Record<string, string>;
  bundleVerified: boolean;
}

export interface D9Pro5gCurePlan {
  profileId: typeof D9PRO5G_PROFILE_ID;
  serial: string;
  bundleSha256: typeof D9PRO5G_PACKAGE_SHA256;
  sourceSystemSha256: string;
  sourceVendorSha256: string;
  targetSystemSha256: string;
  targetVendorSha256: string;
  createdAt: string;
}

const hasDefaultRoute = (routes: string): boolean =>
  routes.split('\n').some((route) => /^default(?:\s|$)/.test(route.trim()));

const expectedCmdlineToken = `blkdevparts=${D9PRO5G_PARTITION_LAYOUT}`;

const sourcePartitionExact = (observation: D9Pro5gObservation): boolean =>
  D9PRO5G_PARTITIONS.every((partition) => observation.partitionHashes[partition.name] === partition.sourceSha256
    || (partition.name === 'system'
      && observation.partitionHashes[partition.name] === D9PRO5G_SYSTEM_POST_RECOVERY_ABORT_SHA256));

export const matchesD9Pro5gSourceIdentity = (observation: D9Pro5gObservation): boolean =>
  observation.hardware === 'bigfish'
    && observation.model === 'TVBOX'
    && observation.fingerprint === D9PRO5G_FINGERPRINT
    && observation.cmdline.includes(expectedCmdlineToken)
    && observation.launcherSha256 === 'db9d535ccc3eb6ff4f98419ddd357900be2ff9cc8c4eda3c01799cc3c1df8fa5'
    && observation.packages.includes('com.example.himac')
    && observation.packages.includes('com.lz.sysplugin')
    && observation.presentRootFiles.includes('/system/bin/cmd_root')
    && observation.presentRootFiles.includes('/system/xbin/su')
    && Object.entries(D9PRO5G_LIVE_SOURCE_FILES)
      .every(([filePath, sha256]) => observation.criticalFileHashes[filePath] === sha256)
    && sourcePartitionExact(observation);

export const classifyD9Pro5g = (
  observation: D9Pro5gObservation,
): { result: ScanResult; plan?: D9Pro5gCurePlan } => {
  const criticalFilesExact = Object.entries(D9PRO5G_LIVE_SOURCE_FILES)
    .every(([filePath, sha256]) => observation.criticalFileHashes[filePath] === sha256);
  const hashFailures = D9PRO5G_PARTITIONS
    .filter((partition) => observation.partitionHashes[partition.name] !== partition.sourceSha256
      && !(['system', 'vendor'].includes(partition.name) && criticalFilesExact)
      && !(partition.name === 'system'
        && observation.partitionHashes[partition.name] === D9PRO5G_SYSTEM_POST_RECOVERY_ABORT_SHA256))
    .map((partition) => `${partition.name}_sha256`);
  const failures = [
    observation.hardware === 'bigfish' ? null : 'hardware',
    observation.model === 'TVBOX' ? null : 'model',
    observation.fingerprint === D9PRO5G_FINGERPRINT ? null : 'fingerprint',
    observation.wifi === '0' ? null : 'wifi_off',
    !hasDefaultRoute(observation.routes) ? null : 'default_route_absent',
    observation.rootUid === '0' ? null : 'factory_root_transport',
    observation.cmdline.includes(expectedCmdlineToken) ? null : 'partition_layout',
    observation.launcherSha256 === 'db9d535ccc3eb6ff4f98419ddd357900be2ff9cc8c4eda3c01799cc3c1df8fa5' ? null : 'launcher',
    observation.packages.includes('com.example.himac') ? null : 'himac_package',
    observation.packages.includes('com.lz.sysplugin') ? null : 'sysplugin_package',
    observation.presentRootFiles.includes('/system/bin/cmd_root') ? null : 'cmd_root',
    observation.presentRootFiles.includes('/system/xbin/su') ? null : 'setuid_su',
    criticalFilesExact ? null : 'critical_source_files',
    observation.bundleVerified ? null : 'signed_bundle',
    ...hashFailures,
  ].filter((failure): failure is string => failure !== null);

  const facts: Record<string, string> = {
    profile: D9PRO5G_PROFILE_ID,
    hardware: observation.hardware,
    model: observation.model,
    fingerprint: observation.fingerprint,
    isolation: observation.wifi === '0' && !hasDefaultRoute(observation.routes) ? 'LAN AISLADA' : 'NO AISLADA',
    partitionLayout: observation.cmdline.includes(expectedCmdlineToken) ? 'HUELLA EXACTA' : 'NO COINCIDE',
    bootChain: hashFailures.filter((failure) => !/^(system|vendor)_/.test(failure)).length === 0 ? 'HUELLA EXACTA' : 'NO COINCIDE',
    firmware: hashFailures.length === 0 && criticalFilesExact ? 'FUENTE EXACTA' : 'NO COINCIDE',
    bundle: observation.bundleVerified ? D9PRO5G_PACKAGE_SHA256 : 'NO VERIFICADO',
  };

  if (failures.length > 0) {
    return {
      result: {
        serial: observation.serial,
        verdict: 'REFUSE',
        stage: 'huella-profunda',
        reason: `La huella profunda no coincide (${failures.join(', ')}). CureBox no realizará ninguna escritura.`,
        facts,
      },
    };
  }

  const system = D9PRO5G_PARTITIONS.find((partition) => partition.name === 'system') as PartitionIdentity;
  const vendor = D9PRO5G_PARTITIONS.find((partition) => partition.name === 'vendor') as PartitionIdentity;
  return {
    result: {
      serial: observation.serial,
      verdict: 'COMPATIBLE',
      stage: 'plan-congelado',
      reason: 'Huella profunda exacta, respaldo verificado y paquete firmado listo. La reparación puede comenzar.',
      facts,
    },
    plan: {
      profileId: D9PRO5G_PROFILE_ID,
      serial: observation.serial,
      bundleSha256: D9PRO5G_PACKAGE_SHA256,
      sourceSystemSha256: system.sourceSha256,
      sourceVendorSha256: vendor.sourceSha256,
      targetSystemSha256: system.targetSha256 as string,
      targetVendorSha256: vendor.targetSha256 as string,
      createdAt: new Date().toISOString(),
    },
  };
};
