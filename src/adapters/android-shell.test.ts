import { describe, expect, it } from 'vitest';
import { asRootShellCommand, quoteAndroidShellArgument } from './android-shell';

describe('Android shell quoting', () => {
  it('keeps a root script in one adb shell argument', () => {
    expect(asRootShellCommand("cat '/data/chunk' >> '/cache/package'"))
      .toEqual(["su 0 sh -c 'cat '\"'\"'/data/chunk'\"'\"' >> '\"'\"'/cache/package'\"'\"''"]);
  });

  it('quotes apostrophes without exposing shell operators', () => {
    expect(quoteAndroidShellArgument("a'b")).toBe("'a'\"'\"'b'");
  });
});
