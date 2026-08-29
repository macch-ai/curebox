import { describe, expect, it } from 'vitest';
import { buildLiveFinalizeScript } from './cure-workflow';

const stage = '/data/local/tmp/.curebox-live-1787950269674-b1ef7b6f3cd1e492';

describe('buildLiveFinalizeScript', () => {
  it('verifies every removal before unlinking the root helpers', () => {
    const script = buildLiveFinalizeScript(stage);
    const verifyHiMac = script.indexOf('verify_file "7910459284ffeb8e18272179d03b2e5840308c4d98a5f6fd122bf31202b5dae3" "/system/app/HiMac/HiMac.apk"');
    const removeHiMac = script.indexOf('rm "/system/app/HiMac/HiMac.apk"');
    const removeCmdRoot = script.indexOf('rm "/system/bin/cmd_root"');
    const removeSu = script.indexOf('rm "/system/xbin/su"');
    const result = script.indexOf('echo "RESULT=PASS"');

    expect(verifyHiMac).toBeGreaterThan(0);
    expect(removeHiMac).toBeGreaterThan(verifyHiMac);
    expect(removeCmdRoot).toBeGreaterThan(removeHiMac);
    expect(removeSu).toBeGreaterThan(removeCmdRoot);
    expect(result).toBeGreaterThan(removeSu);
  });

  it('rejects a stage path that could become shell input', () => {
    expect(() => buildLiveFinalizeScript(`${stage}; reboot`)).toThrow('Ruta de staging live inválida');
  });
});
