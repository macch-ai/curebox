import type { ScanResult } from '../shared/contracts';

export const RC8_ENDPOINT = '192.168.77.2:3222';

const RC8_LAUNCHER_SHA256 = '05dd9c15c54f363de54858407c99b4653e274739da98a9d21d73879845e9727b';
const RC8_VENDOR_SHA256 = 'ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6';
const RC8_SYSTEM_SHA256 = '8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194';

const REMOVED_PACKAGES = ['com.example.himac', 'com.lz.sysplugin'];
const REMOVED_FILES = ['/system/xbin/su', '/system/bin/cmd_root'];

export interface Rc8Observation {
  serial: string;
  hardware: string;
  model: string;
  fingerprint: string;
  uid: string;
  wifi: string;
  routes: string;
  secure: string;
  debuggable: string;
  adbSecure: string;
  persistentAdbPort: string;
  serviceAdbPort: string;
  maintenanceState: string;
  recoveryJournal: string;
  packages: string[];
  presentRemovedFiles: string[];
  launcherSha256: string;
}

const journalProvesRc8Readback = (journal: string): boolean => {
  const lines = journal.replace(/\r/g, '').trim().split('\n');
  return lines.at(-1) === 'RESULT=PASS'
    && lines.includes(`READBACK partition=vendor bytes=419430400 sha256=${RC8_VENDOR_SHA256} status=PASS`)
    && lines.includes(`WRITE partition=system bytes=1782579200 sha256=${RC8_SYSTEM_SHA256} status=PASS`)
    && lines.includes(`READBACK partition=system bytes=1782579200 sha256=${RC8_SYSTEM_SHA256} status=PASS`);
};

const hasDefaultRoute = (routes: string): boolean =>
  routes.split('\n').some((route) => /^default(?:\s|$)/.test(route.trim()));

export const hasRc8TargetMarker = (observation: Rc8Observation): boolean =>
  observation.recoveryJournal !== '__MISSING__'
    || observation.launcherSha256 === RC8_LAUNCHER_SHA256
    || observation.maintenanceState === 'active';

export const classifyRc8 = (observation: Rc8Observation): ScanResult => {
  const removedPackagesPresent = REMOVED_PACKAGES.filter((name) => observation.packages.includes(name));
  const removedFilesPresent = REMOVED_FILES.filter((name) => observation.presentRemovedFiles.includes(name));
  const targetMarkerPresent = hasRc8TargetMarker(observation);

  const failedTargetChecks = [
    observation.hardware === 'bigfish' ? null : 'hardware',
    observation.uid === '2000' ? null : 'uid_shell',
    observation.wifi === '0' ? null : 'wifi_off',
    !hasDefaultRoute(observation.routes) ? null : 'default_route_absent',
    observation.secure === '1' ? null : 'ro_secure',
    observation.debuggable === '0' ? null : 'ro_debuggable',
    observation.adbSecure === '1' ? null : 'ro_adb_secure',
    observation.persistentAdbPort === '-1' ? null : 'persistent_adb_disabled',
    observation.serviceAdbPort === '3222' ? null : 'maintenance_port',
    observation.maintenanceState === 'active' ? null : 'maintenance_gate',
    journalProvesRc8Readback(observation.recoveryJournal) ? null : 'recovery_readback_receipt',
    removedPackagesPresent.length === 0 ? null : 'removed_packages',
    removedFilesPresent.length === 0 ? null : 'removed_root_files',
    observation.launcherSha256 === RC8_LAUNCHER_SHA256 ? null : 'patched_launcher',
  ].filter((failure): failure is string => failure !== null);

  const facts: Record<string, string> = {
    hardware: observation.hardware,
    model: observation.model,
    fingerprint: observation.fingerprint,
    uid: observation.uid,
    wifi: observation.wifi,
    routes: observation.routes,
    secureProperties: `${observation.secure}/${observation.debuggable}/${observation.adbSecure}`,
    maintenance: `${observation.maintenanceState} · TCP/${observation.serviceAdbPort || '—'}`,
    recoveryReceipt: journalProvesRc8Readback(observation.recoveryJournal) ? 'RESULT=PASS' : 'NO VERIFICADO',
    launcher: observation.launcherSha256 || 'NO VERIFICADO',
  };

  if (targetMarkerPresent && failedTargetChecks.length === 0) {
    return {
      serial: observation.serial,
      verdict: 'ALREADY_CURED',
      stage: 'control-final-rc8',
      reason: 'RC8 ya está instalado: recibo de recovery, endurecimiento y launcher verificados.',
      facts,
    };
  }

  if (targetMarkerPresent) {
    return {
      serial: observation.serial,
      verdict: 'REFUSE',
      stage: 'control-final-rc8',
      reason: `Se detectó evidencia de RC8, pero el control final no cerró (${failedTargetChecks.join(', ')}). No se realizará ninguna escritura.`,
      facts,
    };
  }

  const isolated = observation.wifi === '0' && !hasDefaultRoute(observation.routes);
  const familyLead = observation.hardware === 'bigfish';
  return {
    serial: observation.serial,
    verdict: familyLead && isolated ? 'DEEP_SCAN_REQUIRED' : 'REFUSE',
    stage: 'huella-superficial',
    reason: !familyLead
      ? 'Este modelo no es compatible con CureBox.'
      : !isolated
        ? 'Desconectá el Wi-Fi y la red del dispositivo antes de continuar.'
        : 'El modelo fue reconocido. CureBox necesita completar una verificación adicional.',
    facts,
  };
};
