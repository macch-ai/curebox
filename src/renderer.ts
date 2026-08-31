import type {
  CureJobSnapshot,
  DeviceCandidate,
  DiscoveredCureMark,
  ScanResult,
  ScanProgress,
  StationStatus,
} from './shared/contracts';
import { Volume2, VolumeX } from 'lucide-static';
import { KeygenMusic, MUSIC_ATTRIBUTION } from './audio';

const $ = <T extends HTMLElement>(selector: string): T => {
  const element = document.querySelector<T>(selector);
  if (!element) throw new Error(`Missing UI element: ${selector}`);
  return element;
};

const deviceList = $('#device-list');
const scanButton = $<HTMLButtonElement>('#scan-button');
const cureButton = $<HTMLButtonElement>('#cure-button');
const headline = $('#headline');
const subline = $('#subline');
const log = $('#event-log');
const badge = $('#verdict-badge');
const audioToggle = $<HTMLButtonElement>('#audio-toggle');
const audioIcon = $('#audio-icon');
const audioLabel = $('#audio-label');
const prepareLanButton = $<HTMLButtonElement>('#prepare-lan-button');
const refreshButton = $<HTMLButtonElement>('#refresh-button');
const cureProgress = $<HTMLProgressElement>('#cure-progress');
let selectedSerial: string | null = null;
let stationRefreshInFlight = false;
let scanInFlight = false;
let lastStationSignature = '';
let lastScanResult: ScanResult | null = null;
let cureInFlight = false;
let lastCureState = '';

const clearFacts = (): void => {
  $('#facts').replaceChildren();
};

const music = new KeygenMusic();

const renderAudioState = (): void => {
  const muted = music.isMuted();
  audioToggle.setAttribute('aria-pressed', String(muted));
  audioToggle.setAttribute('aria-label', muted ? 'Activar música' : 'Silenciar música');
  audioToggle.title = muted ? 'Activar música' : 'Silenciar música';
  audioIcon.innerHTML = muted ? VolumeX : Volume2;
  audioLabel.textContent = muted ? 'ACTIVAR' : 'SILENCIAR';
};

audioToggle.addEventListener('click', () => {
  music.toggleMuted();
  renderAudioState();
  void music.start();
});

renderAudioState();
void music.start();

const unlockMusic = (): void => {
  void music.start();
};
window.addEventListener('pointerdown', unlockMusic, { once: true });
window.addEventListener('keydown', unlockMusic, { once: true });

const verdictLabels: Record<string, string> = {
  BOOTING: 'INICIANDO',
  REFUSE: 'NO COMPATIBLE',
  WAITING: 'LISTO',
  CONNECTED: 'CONECTADO',
  SCANNING: 'VERIFICANDO',
  DEEP_SCAN_REQUIRED: 'VERIFICACIÓN NECESARIA',
  COMPATIBLE: 'COMPATIBLE',
  ALREADY_CURED: 'YA REPARADO',
  CURING: 'REPARANDO',
  COMPLETE: 'REPARACIÓN VERIFICADA',
  FAILED: 'DETENIDA',
};

const lanLabels: Record<StationStatus['lanBootstrap']['state'], string> = {
  NOT_STARTED: 'SIN INICIAR',
  NEEDS_PRIVILEGE: 'AUTORIZANDO',
  RUNNING: 'ESPERANDO BOX',
  LEASED: 'BOX CONECTADA',
  FAILED: 'REVISAR',
  UNSUPPORTED: 'NO DISPONIBLE',
};

const renderLanBootstrap = (status: StationStatus['lanBootstrap']): void => {
  $('#lan-value').textContent = lanLabels[status.state];
  const setup = $('#lan-setup');
  setup.dataset.state = status.state;
  $('#lan-setup-detail').textContent = status.detail;
  const title = $('#lan-setup-title');
  title.textContent = status.state === 'LEASED'
    ? 'Red lista y TV box conectada'
    : status.state === 'RUNNING'
      ? 'Red lista: conectá LAN y alimentación'
      : status.state === 'NEEDS_PRIVILEGE'
        ? 'Aprobá el permiso del sistema'
        : status.state === 'FAILED'
          ? 'No se pudo preparar la red aislada'
          : status.state === 'UNSUPPORTED'
            ? 'Helper de red pendiente para esta plataforma'
            : 'Prepará la red antes de conectar la box';
  prepareLanButton.disabled = status.state === 'NEEDS_PRIVILEGE'
    || status.state === 'RUNNING'
    || status.state === 'LEASED'
    || status.state === 'UNSUPPORTED';
  prepareLanButton.textContent = status.state === 'FAILED' ? 'REINTENTAR' : 'PREPARAR LAN';
};

const factLabels: Record<string, string> = {
  hardware: 'hardware',
  model: 'modelo',
  fingerprint: 'huella de compilación',
  uid: 'uid',
  wifi: 'wifi',
  routes: 'rutas',
  secureProperties: 'secure/debuggable/adb secure',
  maintenance: 'mantenimiento',
  recoveryReceipt: 'recibo de recovery',
  launcher: 'launcher RC8',
  profile: 'perfil de hardware',
  isolation: 'aislamiento',
  partitionLayout: 'tabla de particiones',
  bootChain: 'cadena de arranque',
  firmware: 'firmware fuente',
  bundle: 'paquete firmado',
};

const appendLog = (message: string): void => {
  const stamp = new Date().toLocaleTimeString([], { hour12: false });
  const row = document.createElement('div');
  row.textContent = `[${stamp}] ${message}`;
  log.append(row);
  log.scrollTop = log.scrollHeight;
};

const setVerdict = (kind: string, title: string, detail: string): void => {
  badge.dataset.kind = kind;
  badge.textContent = verdictLabels[kind] || kind.replaceAll('_', ' ');
  headline.textContent = title;
  subline.textContent = detail;
};

const selectDevice = (device: DeviceCandidate, element: HTMLButtonElement): void => {
  const continuingScan = scanInFlight && selectedSerial === device.serial;
  selectedSerial = device.serial;
  deviceList.querySelectorAll('button').forEach((button) => button.classList.remove('selected'));
  element.classList.add('selected');
  if (continuingScan) return;
  if (lastScanResult?.serial !== device.serial) {
    lastScanResult = null;
    clearFacts();
    cureButton.disabled = true;
    cureButton.title = 'Primero verificá el dispositivo.';
  }
  scanButton.disabled = device.state !== 'device';
  setVerdict('CONNECTED', device.model || 'Dispositivo Android', device.serial);
  appendLog(`Dispositivo seleccionado: ${device.serial}.`);
};

const addDeviceRow = (device: DeviceCandidate): HTMLButtonElement => {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'device-row';
  const state = device.state === 'device' ? 'AUTORIZADO' : device.state.toUpperCase();
  const name = document.createElement('span');
  const serial = document.createElement('code');
  const stateLabel = document.createElement('em');
  name.textContent = device.model || device.product || 'TV BOX DESCONOCIDA';
  serial.textContent = device.serial;
  stateLabel.textContent = state;
  button.append(name, serial, stateLabel);
  button.addEventListener('click', () => selectDevice(device, button));
  deviceList.append(button);
  return button;
};

const renderCureMark = (mark: DiscoveredCureMark): void => {
  selectedSerial = null;
  lastScanResult = null;
  scanButton.disabled = true;
  cureButton.disabled = true;
  $('#platform-value').textContent = 'LISTO';
  $('#adb-value').textContent = mark.source === 'LAN' ? 'RECIBO LAN' : 'RECIBO USB';
  setVerdict(
    'ALREADY_CURED',
    'Este dispositivo ya fue reparado',
    `Recibo CureBox firmado y verificado automáticamente por ${mark.source}.`,
  );
  const row = document.createElement('button');
  row.type = 'button';
  row.className = 'device-row selected';
  row.disabled = true;
  const name = document.createElement('span');
  const transport = document.createElement('code');
  const state = document.createElement('em');
  name.textContent = 'CUREBOX RC8';
  transport.textContent = mark.transport;
  state.textContent = 'YA REPARADO';
  row.append(name, transport, state);
  deviceList.append(row);

  const facts = $('#facts');
  facts.replaceChildren();
  const values: Record<string, string> = {
    conexión: mark.source,
    recibo: mark.receiptId,
    bundle: mark.bundleId,
    hardware: mark.hardware,
    completado: new Date(mark.completedAt).toLocaleString(),
    clasificación: 'Remediado con riesgo residual',
  };
  Object.entries(values).forEach(([label, value]) => {
    const fact = document.createElement('div');
    const term = document.createElement('dt');
    const description = document.createElement('dd');
    term.textContent = label;
    description.textContent = value;
    fact.append(term, description);
    facts.append(fact);
  });
  appendLog(`YA REPARADO: recibo firmado ${mark.receiptId} verificado por ${mark.source}.`);
};

const renderStatus = (status: StationStatus): void => {
  deviceList.replaceChildren();
  $('#platform-value').textContent = 'LISTO';
  $('#adb-value').textContent = status.adb.available ? 'LISTA' : 'NO DISPONIBLE';
  renderLanBootstrap(status.lanBootstrap);

  if (status.curedDevices.length > 0) {
    renderCureMark(status.curedDevices[0]);
    return;
  }

  if (!status.adb.available) {
    $('#platform-value').textContent = 'REVISAR';
    setVerdict('REFUSE', 'No se pudo iniciar la conexión', 'Verificá la instalación y volvé a intentar.');
    appendLog('No se pudo iniciar la conexión.');
    return;
  }

  if (status.devices.length === 0) {
    selectedSerial = null;
    lastScanResult = null;
    clearFacts();
    cureButton.disabled = true;
    setVerdict(
      'WAITING',
      'Conectá una TV box',
      'Encendela y conectala por LAN o por un puerto USB compatible. CureBox buscará su recibo firmado.',
    );
    appendLog('Todavía no se encontró un recibo CureBox firmado.');
    return;
  }

  if (status.lan.state === 'UNAUTHORIZED') {
    setVerdict(
      'WAITING',
      'La estación no está autorizada',
      'Usá la estación CureBox que tiene la clave enrolada para este dispositivo.',
    );
    appendLog('El acceso de mantenimiento respondió, pero rechazó la clave de esta estación.');
  }

  const rows = status.devices.map((device) => ({ device, button: addDeviceRow(device) }));
  const authorized = rows.filter(({ device }) => device.state === 'device');
  if (authorized.length === 1) {
    const { device, button } = authorized[0];
    selectDevice(device, button);
    if (lastScanResult?.serial === device.serial) {
      renderScan(lastScanResult);
    } else {
      void verifyDevice(device.serial);
    }
  }
  appendLog(`Dispositivos detectados: ${status.devices.length}.`);
};

const renderScan = (result: ScanResult): void => {
  lastScanResult = result;
  const title = result.verdict === 'DEEP_SCAN_REQUIRED'
    ? 'Hace falta una verificación adicional'
    : result.verdict === 'COMPATIBLE'
      ? 'Dispositivo compatible'
      : result.verdict === 'ALREADY_CURED'
        ? 'Este dispositivo ya fue reparado'
        : 'Este dispositivo no es compatible';
  setVerdict(result.verdict, title, result.reason);
  appendLog(`${verdictLabels[result.verdict] || result.verdict}: ${result.reason}`);
  cureProgress.hidden = true;

  cureButton.disabled = result.verdict !== 'COMPATIBLE';
  cureButton.title = cureButton.disabled
    ? 'Primero verificá el dispositivo.'
    : 'Listo para iniciar la reparación.';

  const facts = $('#facts');
  facts.replaceChildren();
  Object.entries(result.facts || {}).forEach(([name, value]) => {
    const row = document.createElement('div');
    const term = document.createElement('dt');
    const description = document.createElement('dd');
    term.textContent = factLabels[name] || name;
    description.textContent = value || '—';
    row.append(term, description);
    facts.append(row);
  });
};

const verifyDevice = async (serial: string): Promise<void> => {
  if (scanInFlight || !window.curebox) return;
  scanInFlight = true;
  scanButton.disabled = true;
  cureButton.disabled = true;
  cureButton.title = 'La verificación todavía está en curso.';
  clearFacts();
  cureProgress.hidden = false;
  cureProgress.value = 0;
  setVerdict('SCANNING', 'Verificando el dispositivo', 'CureBox no realizará cambios durante este paso.');
  appendLog(`Verificando ${serial}…`);
  try {
    renderScan(await window.curebox.scanDevice(serial));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    renderScan({
      serial,
      verdict: 'REFUSE',
      stage: 'error-de-verificación',
      reason: `La verificación se interrumpió: ${detail}`,
    });
  } finally {
    scanInFlight = false;
    scanButton.disabled = selectedSerial === null;
  }
};

const renderScanProgress = (progress: ScanProgress): void => {
  if (!scanInFlight || progress.serial !== selectedSerial) return;
  const percent = progress.total > 0
    ? Math.max(0, Math.min(100, Math.round((progress.completed / progress.total) * 100)))
    : 0;
  cureProgress.hidden = false;
  cureProgress.value = percent;
  setVerdict('SCANNING', 'Verificando el dispositivo', progress.message);
};

const refreshStation = async (forceRender = false): Promise<void> => {
  if (stationRefreshInFlight || cureInFlight || !window.curebox) return;
  stationRefreshInFlight = true;
  try {
    const status = await window.curebox.stationStatus();
    const signature = JSON.stringify(status);
    if (forceRender || signature !== lastStationSignature) {
      lastStationSignature = signature;
      renderStatus(status);
    }
  } catch {
    setVerdict('REFUSE', 'No se pudo iniciar CureBox', 'Cerrá la aplicación y volvé a abrirla.');
    appendLog('No se pudo iniciar la conexión.');
  } finally {
    stationRefreshInFlight = false;
  }
};

refreshButton.addEventListener('click', () => {
  if (!window.curebox) {
    appendLog('Todavía no se detectó ningún dispositivo.');
    return;
  }
  appendLog('Buscando dispositivos…');
  void refreshStation(true);
});

prepareLanButton.addEventListener('click', async () => {
  if (!window.curebox) return;
  prepareLanButton.disabled = true;
  appendLog('Preparando la red aislada…');
  try {
    const status = await window.curebox.prepareLan();
    renderLanBootstrap(status);
    appendLog(status.detail);
    await refreshStation(true);
  } catch {
    appendLog('No se pudo preparar la red aislada.');
    prepareLanButton.disabled = false;
  }
});

scanButton.addEventListener('click', () => {
  if (!selectedSerial) return;
  lastScanResult = null;
  void verifyDevice(selectedSerial);
});

const renderCureJob = (snapshot: CureJobSnapshot): void => {
  cureProgress.hidden = false;
  cureProgress.value = snapshot.progress;
  setVerdict(
    snapshot.state === 'COMPLETE' ? 'COMPLETE' : snapshot.state === 'FAILED' ? 'FAILED' : 'CURING',
    snapshot.state === 'COMPLETE'
      ? 'Reparación verificada'
      : snapshot.state === 'FAILED'
        ? 'La reparación se detuvo de forma segura'
        : 'Reparando el dispositivo',
    snapshot.error ? `${snapshot.message} Revisá el registro técnico.` : snapshot.message,
  );
  if (lastCureState !== `${snapshot.state}:${snapshot.progress}:${snapshot.message}`) {
    lastCureState = `${snapshot.state}:${snapshot.progress}:${snapshot.message}`;
    appendLog(`${snapshot.progress}% · ${snapshot.message}`);
    if (snapshot.state === 'FAILED' && snapshot.error) appendLog(`Detalle técnico: ${snapshot.error}`);
  }
};

const monitorCure = async (initial: CureJobSnapshot): Promise<void> => {
  let snapshot = initial;
  do {
    renderCureJob(snapshot);
    if (snapshot.done) break;
    await new Promise((resolve) => window.setTimeout(resolve, 2_000));
    snapshot = await window.curebox.cureStatus(snapshot.jobId);
  } while (!snapshot.done);
  renderCureJob(snapshot);
  cureInFlight = false;
  refreshButton.disabled = false;
  if (snapshot.state === 'COMPLETE') {
    appendLog('Control final aprobado: recibo firmado y puertos raíz cerrados.');
    await refreshStation(true);
  } else {
    cureButton.disabled = false;
    scanButton.disabled = false;
  }
};

cureButton.addEventListener('click', async () => {
  if (!selectedSerial || !window.curebox || lastScanResult?.verdict !== 'COMPATIBLE' || cureInFlight) return;
  cureInFlight = true;
  cureButton.disabled = true;
  scanButton.disabled = true;
  prepareLanButton.disabled = true;
  refreshButton.disabled = true;
  lastCureState = '';
  appendLog('Iniciando reparación con el plan exacto congelado. No desconectes la alimentación.');
  appendLog(MUSIC_ATTRIBUTION);
  try {
    await monitorCure(await window.curebox.startCure(selectedSerial));
  } catch (error) {
    cureInFlight = false;
    refreshButton.disabled = false;
    const detail = error instanceof Error ? error.message : String(error);
    setVerdict('REFUSE', 'La reparación se detuvo de forma segura', detail);
    appendLog(`ERROR: ${detail}`);
  }
});

if (window.curebox) {
  window.curebox.onScanProgress(renderScanProgress);
  void window.curebox.prepareLan()
    .then((status) => {
      renderLanBootstrap(status);
      appendLog(status.detail);
    })
    .finally(() => refreshStation(true));
  window.setInterval((): void => void refreshStation(), 4_000);
} else {
  $('#platform-value').textContent = 'LISTO';
  $('#adb-value').textContent = 'LISTA';
  setVerdict(
    'WAITING',
    'Conectá una TV box',
    'CureBox la detectará automáticamente.',
  );
  appendLog('Esperando un dispositivo.');
}
