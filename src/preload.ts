import { contextBridge, ipcRenderer } from 'electron';
import type { CureBoxApi, ScanProgress } from './shared/contracts';

const api: CureBoxApi = {
  stationStatus: () => ipcRenderer.invoke('station:status'),
  prepareLan: () => ipcRenderer.invoke('station:prepare-lan'),
  scanDevice: (serial: string) => ipcRenderer.invoke('station:scan', serial),
  onScanProgress: (listener: (progress: ScanProgress) => void) => {
    ipcRenderer.on('station:scan-progress', (_event, progress: ScanProgress) => listener(progress));
  },
  startCure: (serial: string) => ipcRenderer.invoke('station:start-cure', serial),
  cureStatus: (jobId: string) => ipcRenderer.invoke('station:cure-status', jobId),
};

contextBridge.exposeInMainWorld('curebox', api);
