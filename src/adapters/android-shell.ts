export const quoteAndroidShellArgument = (value: string): string =>
  `'${value.replace(/'/g, `'"'"'`)}'`;

/**
 * ADB rebuilds `shell` arguments into a remote command line. Keep the complete
 * privileged shell invocation in one argument so operators such as `>>` are
 * parsed by the root shell, not by the outer unprivileged Android shell.
 */
export const asRootShellCommand = (script: string): string[] => [
  `su 0 sh -c ${quoteAndroidShellArgument(script)}`,
];
