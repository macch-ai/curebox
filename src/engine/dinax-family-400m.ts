import type { ScanResult } from '../shared/contracts';

export const DINAX_400M_PROFILE_ID = 'dinax-hi3798mv310-family-400m-v1';
export const DINAX_400M_PACKAGE_NAME = 'dinax-cure-family-400m-v1-signed.zip';
export const DINAX_400M_PACKAGE_BYTES = 633_650_220;
export const DINAX_400M_PACKAGE_SHA256 = '89406e8d6d5aacd274a16e6fc66fa66842faf8503769b57e13aa3abd6109ffe3';
export const DINAX_400M_SUPERSEDED_PACKAGE_SHA256S = new Set([
  // The publisher tried only once to bind after boot, so delayed DHCP could hide the receipt.
  '8fcbf52207a9c63bccde68a1a8f5e98c9db9bf38ff8c57d8ff02cbb4d86b9979',
  // Go 1.26.3 aborts before main on this recovery's vendor-suffixed kernel.
  '742d0ad2ffa19d65e4d5f93b9705586fe077a9c518b43eda2b433dc8876ca62b',
  // Flashed correctly, but its exact-specimen publisher rejected the family journal.
  'a8e756186331e9eea1db7e58010364a190d9eb39ae4516c1e77fbc5f2423e64c',
  // Private lab build with a reusable maintenance-token credential.
  'abee767a46d8974a600ca1593a8d2dc2d1bcd4bcd92ac262a0918e7b19961a2c',
]);
export const DINAX_400M_CACHE_PATH = '/cache/dinax-cure-family-400m-v1.zip';
export const DINAX_400M_RECEIPT_ID = 'dinax-hi3798mv310-family-400m-v1-20260828';
export const DINAX_400M_TARGET_SYSTEM_SHA256 = '8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194';
export const DINAX_400M_TARGET_VENDOR_SHA256 = 'c366a5b04df7202f9367eacd60c19ea8aa2f7de1653ad44b64712a711d607d73';
export const DINAX_400M_MISC_SOURCE_SHA256 = 'cd52d81e25f372e6fa4db2c0dfceb59862c1969cab17096da352b34950c973cc';
export const DINAX_400M_LAYOUT = 'mmcblk0:1M(fastboot),512K(bootargs),512K(bootargsbak),20M(recovery),2M(deviceinfo),8M(securestore),8M(baseparam),8M(pqparam),2M(dtbo),10M(logo),10M(logobak),20M(fastplay),20M(recoverybak),60M(boot),20M(misc),20M(trustedcore),1700M(system)ro,796M(cache),400M(vendor)ro,800M(backup),50M(private),-(userdata)';

export const DINAX_400M_PARTITIONS = [
  ['fastboot', '/dev/block/mmcblk0p1', 1_048_576],
  ['bootargs', '/dev/block/mmcblk0p2', 524_288],
  ['bootargsbak', '/dev/block/mmcblk0p3', 524_288],
  ['recovery', '/dev/block/mmcblk0p4', 20_971_520],
  ['deviceinfo', '/dev/block/mmcblk0p5', 2_097_152],
  ['dtbo', '/dev/block/mmcblk0p9', 2_097_152],
  ['recoverybak', '/dev/block/mmcblk0p13', 20_971_520],
  ['boot', '/dev/block/mmcblk0p14', 62_914_560],
  ['misc', '/dev/block/mmcblk0p15', 20_971_520],
  ['system', '/dev/block/mmcblk0p17', 1_782_579_200],
  ['vendor', '/dev/block/mmcblk0p19', 419_430_400],
] as const;

export interface Dinax400mObservation {
  serial: string;
  hardware: string;
  model: string;
  fingerprint: string;
  rootUid: string;
  wifi: string;
  routes: string;
  cmdline: string;
  flashBytes: string;
  partitionSizes: Record<string, string>;
  partitionLinks: Record<string, string>;
  bundleVerified: boolean;
}

export const describeDinax400mRecoveryFailure = (lastLog: string): string | null => {
  if (lastLog.includes('failed to parse kernel version from uname')) {
    return 'Recovery rechazó el updater porque su runtime no es compatible con el kernel legado.';
  }
  const refusal = lastLog.split('\n').find((line) => line.includes('DINAX_CURE_FAMILY_400M_V1 RESULT=REFUSE:'));
  if (refusal) return refusal.trim();
  if (lastLog.includes('failed to update') || lastLog.includes('Installation aborted')) {
    return 'Recovery volvió a Android sin completar la reparación ni publicar el recibo firmado.';
  }
  return null;
};

export const classifyDinax400m = (observation: Dinax400mObservation): ScanResult => {
  const geometryExact = DINAX_400M_PARTITIONS.every(([name, device, bytes]) =>
    observation.partitionSizes[name] === String(bytes)
      && observation.partitionLinks[name] === device);
  const isolated = observation.wifi === '0'
    && !observation.routes.split('\n').some((route) => /^default(?:\s|$)/.test(route.trim()));
  const failures = [
    observation.hardware === 'bigfish' ? null : 'hardware',
    observation.model === 'TVBOX' ? null : 'model',
    observation.rootUid === '0' ? null : 'factory_root_transport',
    observation.flashBytes === '7650410496' ? null : 'flash_geometry',
    observation.cmdline.includes(`blkdevparts=${DINAX_400M_LAYOUT}`) ? null : 'partition_layout',
    geometryExact ? null : 'partition_mapping',
    isolated ? null : 'isolation',
    observation.bundleVerified ? null : 'signed_bundle',
  ].filter((failure): failure is string => failure !== null);
  const facts = {
    profile: DINAX_400M_PROFILE_ID,
    hardware: observation.hardware,
    model: observation.model,
    fingerprint: observation.fingerprint,
    isolation: isolated ? 'LAN AISLADA' : 'NO AISLADA',
    partitionLayout: geometryExact ? 'FAMILIA 400M COMPATIBLE' : 'NO COINCIDE',
    firmware: 'SE PRESERVA HUELLA DE ORIGEN; SYSTEM/VENDOR SE REEMPLAZAN COMPLETOS',
    bundle: observation.bundleVerified ? DINAX_400M_PACKAGE_SHA256 : 'NO VERIFICADO',
  };
  return failures.length > 0
    ? { serial: observation.serial, verdict: 'REFUSE', stage: 'familia-de-hardware', reason: `La familia de hardware no coincide (${failures.join(', ')}).`, facts }
    : { serial: observation.serial, verdict: 'COMPATIBLE', stage: 'plan-familiar-congelado', reason: 'Hardware, recovery layout y geometría compatibles. El firmware de origen será auditado y reemplazado por imágenes completas firmadas.', facts };
};
