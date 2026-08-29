# Launcher hardening v2

This revision preserves the normal HOME and ALLAPPS entry points while closing
the factory remote-loader path at both code and component layers.

- Removes the unconditional `UpdateService` / proxy updater start from
  `MyApplication.onCreate()`.
- Keeps both updater services, both deep-link updater activities, and the
  updater boot receiver disabled and non-exported.
- Disables and unexports both package-install result receivers.
- Disables and unexports the inert fake ContactDirectory/Firebase provider.

The launcher remains platform-signed for compatibility with its existing
`android.uid.system` identity. The system UID is a residual trust limitation,
so the image must still be restricted to the exact profiled device and tested
with the full post-flash regression harness.
