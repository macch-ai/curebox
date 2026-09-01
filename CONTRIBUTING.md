# Contribuir a CureBox

## Setup

```sh
npm ci
npm start          # levanta la app Electron en modo desarrollo
```

Node `>=22` (ver `engines` en `package.json`). Al correr `npm install`/`npm ci`
se instala un git hook de pre-commit (`husky` + `lint-staged`) que corre
`eslint --fix` sobre los `.ts` que quedan en stage.

## Antes de abrir un PR

```sh
npm run lint
npm run typecheck
npm test              # o npm run test:coverage para ver cobertura
```

Los tres corren en CI (`.github/workflows/ci.yml`) en cada push/PR; un PR con
alguno en rojo no se mergea.

## Reglas del proyecto

Este no es un proyecto de "muevo rápido y rompo cosas": manipula firmware de
terceros y su diseño entero es *fail-closed* — ante cualquier duda, se
rechaza en vez de intentar algo parecido. Antes de tocar el motor de reparación
o agregar un dispositivo nuevo, leé:

- `docs/ARCHITECTURE.md` — la máquina de estados, los límites entre proceso
  principal/renderer/preload, y por qué nunca se interpola un string del
  renderer en un shell.
- `docs/PROFILE-ONBOARDING.md` — cómo se agrega un `CureProfileAdapter` nuevo
  bajo `src/profiles/` sin debilitar los predicados de uno existente.

Puntos que no son negociables en una revisión:

- Un adapter de perfil que no matchea exactamente devuelve `null`, nunca cae a
  un perfil "parecido".
- Nada de IPC nuevo sin validar el remitente (`assertTrustedSender` en
  `src/main.ts`) y el tipo/rango de cada argumento que llega del renderer.
- Los comandos hacia el dispositivo van por `execFile` con `shell: false` y
  argumentos en array — nunca construyendo un string de shell.
- Un perfil o adaptador nuevo necesita sus tests junto al archivo
  (`*.test.ts`), no un chequeo manual una sola vez.

## Estructura rápida

- `src/main.ts` — proceso principal de Electron: IPC, ADB, estado de la LAN.
- `src/engine/` — máquina de estados y lógica de decisión, sin acceso directo
  a hardware.
- `src/profiles/` — adapters específicos por familia de dispositivo.
- `src/adapters/` — wrappers de bajo nivel (ADB, red, descubrimiento de marca
  de cura).
- `src/renderer.ts` — UI, sin Node ni acceso directo a ADB.
