import { describe, expect, it, vi } from 'vitest';
import type { CureJobSnapshot, ScanResult } from '../shared/contracts';
import { CureEngine, type CureProfileAdapter } from './cure-engine';

const compatible = (serial: string): ScanResult => ({
  serial,
  verdict: 'COMPATIBLE',
  stage: 'plan-congelado',
  reason: 'Perfil exacto.',
});

const job = (profileId: string): CureJobSnapshot => ({
  jobId: '1787950269674-b1ef7b6f3cd1e492',
  serial: 'device-1',
  profileId,
  state: 'PREFLIGHT',
  progress: 2,
  message: 'Revalidando.',
  startedAt: '2026-08-28T18:00:00Z',
  updatedAt: '2026-08-28T18:00:00Z',
  done: false,
});

describe('CureEngine', () => {
  it('walks ordered adapters until one claims the specimen', async () => {
    const first = { id: 'profile-no-match', inspect: vi.fn(async () => null) };
    const second: CureProfileAdapter = { id: 'profile-exact-match', inspect: vi.fn(async (serial) => compatible(serial)), execution: {
      start: vi.fn(async () => job('profile-exact-match')),
      status: vi.fn(async () => job('profile-exact-match')),
    } };
    const engine = new CureEngine([first, second]);

    expect((await engine.inspect('device-1')).verdict).toBe('COMPATIBLE');
    expect(first.inspect).toHaveBeenCalledOnce();
    expect(second.inspect).toHaveBeenCalledOnce();
  });

  it('forwards profile inspection progress without changing the verdict', async () => {
    const report = vi.fn();
    const engine = new CureEngine([{
      id: 'profile-exact-match',
      inspect: async (serial, reportProgress) => {
        reportProgress?.({ serial, stage: 'firmware', completed: 1, total: 2, message: 'Verificando.' });
        return compatible(serial);
      },
      execution: {
        start: vi.fn(async () => job('profile-exact-match')),
        status: vi.fn(async () => job('profile-exact-match')),
      },
    }]);

    expect((await engine.inspect('device-1', report)).verdict).toBe('COMPATIBLE');
    expect(report).toHaveBeenCalledWith(expect.objectContaining({ stage: 'firmware', completed: 1, total: 2 }));
  });

  it('routes cure and status through the adapter selected by inspection', async () => {
    const execution = {
      start: vi.fn(async () => job('profile-exact-match')),
      status: vi.fn(async () => ({ ...job('profile-exact-match'), progress: 48 })),
    };
    const engine = new CureEngine([{
      id: 'profile-exact-match',
      inspect: async (serial) => compatible(serial),
      execution,
    }]);

    await engine.inspect('device-1');
    const started = await engine.start('device-1');
    const current = await engine.status(started.jobId);
    expect(execution.start).toHaveBeenCalledWith('device-1');
    expect(current.progress).toBe(48);
  });

  it('stops at a matched refusal instead of trying a looser profile', async () => {
    const later = vi.fn(async (serial: string) => compatible(serial));
    const engine = new CureEngine([
      {
        id: 'profile-known-unsafe',
        inspect: async (serial) => ({ serial, verdict: 'REFUSE', stage: 'huella', reason: 'Variante conocida pero no segura.' }),
      },
      { id: 'profile-looser-match', inspect: later },
    ]);

    expect((await engine.inspect('device-1')).reason).toContain('no segura');
    expect(later).not.toHaveBeenCalled();
  });

  it('fails closed when no installed profile claims the specimen', async () => {
    const engine = new CureEngine([{ id: 'profile-no-match', inspect: async () => null }]);
    const result = await engine.inspect('third-specimen');
    expect(result.verdict).toBe('REFUSE');
    expect(result.stage).toBe('catálogo-de-perfiles');
  });

  it('rejects duplicate adapter identifiers', () => {
    const adapter = { id: 'profile-duplicate', inspect: async (): Promise<null> => null };
    expect(() => new CureEngine([adapter, adapter])).toThrow('Perfil duplicado');
  });
});
