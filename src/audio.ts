const STORAGE_KEY = 'curebox-music-muted';
const musicUrl = new URL('./assets/8bit-dungeon-boss.mp3', import.meta.url).href;

export const MUSIC_ATTRIBUTION = 'Música: “8bit Dungeon Boss” — Kevin MacLeod (incompetech.com), CC BY 4.0 · creativecommons.org/licenses/by/4.0/';

export class KeygenMusic {
  private readonly audio = new Audio(musicUrl);
  private muted = localStorage.getItem(STORAGE_KEY) === 'true';

  constructor() {
    this.audio.loop = true;
    this.audio.preload = 'auto';
    this.audio.volume = 0.18;
    this.audio.muted = this.muted;
  }

  isMuted(): boolean {
    return this.muted;
  }

  toggleMuted(): void {
    this.muted = !this.muted;
    this.audio.muted = this.muted;
    localStorage.setItem(STORAGE_KEY, String(this.muted));
  }

  async start(): Promise<void> {
    try {
      await this.audio.play();
    } catch {
      // Chromium may defer playback until the first user gesture.
    }
  }
}
