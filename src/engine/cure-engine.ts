import type { CureJobSnapshot, ScanProgress, ScanResult } from '../shared/contracts';

export type ReportScanProgress = (progress: ScanProgress) => void;

export interface CureExecution {
  start(serial: string): Promise<CureJobSnapshot>;
  status(jobId: string): Promise<CureJobSnapshot>;
}

export interface CureProfileAdapter {
  readonly id: string;
  inspect(serial: string, reportProgress?: ReportScanProgress): Promise<ScanResult | null>;
  readonly execution?: CureExecution;
}

const unsupported = (serial: string): ScanResult => ({
  serial,
  verdict: 'REFUSE',
  stage: 'catálogo-de-perfiles',
  reason: 'Ningún perfil CureBox coincide exactamente con este dispositivo. No se realizará ninguna escritura.',
});

export class CureEngine {
  private readonly profilesById = new Map<string, CureProfileAdapter>();

  private readonly selectedProfiles = new Map<string, CureProfileAdapter>();

  private readonly jobProfiles = new Map<string, CureProfileAdapter>();

  constructor(private readonly profiles: readonly CureProfileAdapter[]) {
    if (profiles.length === 0) throw new Error('CureBox requiere al menos un perfil');
    for (const profile of profiles) {
      if (!/^[a-z0-9][a-z0-9._-]{7,127}$/.test(profile.id)) {
        throw new Error(`Identificador de perfil inválido: ${profile.id}`);
      }
      if (this.profilesById.has(profile.id)) throw new Error(`Perfil duplicado: ${profile.id}`);
      this.profilesById.set(profile.id, profile);
    }
  }

  async inspect(serial: string, reportProgress?: ReportScanProgress): Promise<ScanResult> {
    this.selectedProfiles.delete(serial);
    for (const profile of this.profiles) {
      const result = await profile.inspect(serial, reportProgress);
      if (!result) continue;
      if (result.verdict === 'COMPATIBLE') {
        if (!profile.execution) {
          throw new Error(`El perfil ${profile.id} declaró compatibilidad sin ejecución`);
        }
        this.selectedProfiles.set(serial, profile);
      }
      return result;
    }
    return unsupported(serial);
  }

  async start(serial: string): Promise<CureJobSnapshot> {
    let profile = this.selectedProfiles.get(serial);
    if (!profile) {
      const result = await this.inspect(serial);
      if (result.verdict !== 'COMPATIBLE') throw new Error(result.reason);
      profile = this.selectedProfiles.get(serial);
    }
    if (!profile?.execution) throw new Error('El perfil seleccionado no tiene estrategia de reparación');
    const snapshot = await profile.execution.start(serial);
    if (snapshot.profileId !== profile.id) {
      throw new Error(`El trabajo fue publicado por un perfil inesperado: ${snapshot.profileId}`);
    }
    this.jobProfiles.set(snapshot.jobId, profile);
    return snapshot;
  }

  async status(jobId: string): Promise<CureJobSnapshot> {
    const selected = this.jobProfiles.get(jobId);
    if (selected?.execution) return selected.execution.status(jobId);

    for (const profile of this.profiles) {
      if (!profile.execution) continue;
      try {
        const snapshot = await profile.execution.status(jobId);
        if (snapshot.profileId !== profile.id) continue;
        this.jobProfiles.set(jobId, profile);
        return snapshot;
      } catch {
        // A persisted job may belong to a later adapter in the catalog.
      }
    }
    throw new Error('El trabajo de reparación no existe en ningún perfil instalado');
  }
}
