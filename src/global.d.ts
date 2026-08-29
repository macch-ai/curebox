import type { CureBoxApi } from './shared/contracts';

declare global {
  interface Window {
    curebox: CureBoxApi;
  }
}

export {};
