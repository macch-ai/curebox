export interface DeviceCandidate {
  serial: string;
  state: string;
  model?: string;
  product?: string;
  transportId?: string;
}

export interface DiscoveredCureMark {
  source: 'LAN' | 'USB';
  transport: string;
  receiptId: string;
  bundleId: string;
  completedAt: string;
  classification: 'remediated-with-residual-risk';
  hardware: string;
}

export type LanBootstrapState =
  | 'NOT_STARTED'
  | 'NEEDS_PRIVILEGE'
  | 'RUNNING'
  | 'LEASED'
  | 'FAILED'
  | 'UNSUPPORTED';

export interface LanBootstrapStatus {
  state: LanBootstrapState;
  interfaceId?: string;
  interfaceName?: string;
  serverIp: '192.168.77.3';
  clientIp: '192.168.77.2';
  clientMac?: string;
  detail: string;
}

export interface StationStatus {
  platform: NodeJS.Platform;
  adb: { available: boolean; version?: string; error?: string };
  devices: DeviceCandidate[];
  curedDevices: DiscoveredCureMark[];
  lanBootstrap: LanBootstrapStatus;
  lan: {
    endpoint: string;
    state: 'CONNECTED' | 'UNAUTHORIZED' | 'MAINTENANCE_CLOSED';
  };
}

export type ScanVerdict = 'REFUSE' | 'DEEP_SCAN_REQUIRED' | 'COMPATIBLE' | 'ALREADY_CURED';

export interface ScanResult {
  serial: string;
  verdict: ScanVerdict;
  stage: string;
  reason: string;
  facts?: Record<string, string>;
}

export interface ScanProgress {
  serial: string;
  stage: string;
  completed: number;
  total: number;
  message: string;
}

export type CureJobState =
  | 'PREFLIGHT'
  | 'STAGING'
  | 'ARMING_RECOVERY'
  | 'RECOVERY_RUNNING'
  | 'VERIFYING_RESULT'
  | 'COMPLETE'
  | 'FAILED';

export interface CureJobSnapshot {
  jobId: string;
  serial: string;
  profileId: string;
  state: CureJobState;
  progress: number;
  message: string;
  startedAt: string;
  updatedAt: string;
  done: boolean;
  error?: string;
}

export interface CureBoxApi {
  stationStatus(): Promise<StationStatus>;
  prepareLan(): Promise<LanBootstrapStatus>;
  scanDevice(serial: string): Promise<ScanResult>;
  onScanProgress(listener: (progress: ScanProgress) => void): void;
  startCure(serial: string): Promise<CureJobSnapshot>;
  cureStatus(jobId: string): Promise<CureJobSnapshot>;
}
