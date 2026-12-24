# Changelog

## Unreleased

- Add `--native-anti-debug-seed` to guard converted method entries and run a
  background monitor thread that aborts when a debugger is attached, at start-up
  or later. It combines independent per-platform techniques and resists the
  common anti-anti-debug bypasses: Linux reads `/proc/self/status`
  (`TracerPid`, parent `comm`) through raw syscalls so an `LD_PRELOAD`
  file/`ptrace` hook cannot hide the tracer, scans `/proc/self/maps` for
  dynamic-instrumentation artifacts (`frida`, `gum-js-loop`), and sets
  `PR_SET_DUMPABLE=0`; Windows cross-checks
  `IsDebuggerPresent`/`CheckRemoteDebuggerPresent` against raw PEB, three
  `NtQueryInformationProcess` vectors and the `Dr0`–`Dr3` hardware-breakpoint
  registers, and hides its monitor with `ThreadHideFromDebugger`; macOS checks
  `sysctl P_TRACED` and the parent process name, and sets `PT_DENY_ATTACH`.
  Two independent sites terminate on detection; the seed only diversifies
  generated symbol names. It avoids `PTRACE_TRACEME` self-tracing, which would
  disturb the host JVM's signal handling. To keep the response as hook-resistant
  as the reads, it parses the status buffer without libc string functions, gates
  the `Dr` check on an enabled `Dr7` slot, and terminates with a direct
  `exit_group`/`TerminateProcess` rather than `abort()`. The self-integrity
  (anti-tamper) scan now watches the entry windows of the detection,
  enforcement, and termination routines, instead of the probe function alone, so
  a software breakpoint or inline patch on any of those entries is caught — the
  one vector no usermode, kernel, or hypervisor stealth tool hides.
- Resist a static on-disk patch of the Linux anti-debug detectors. The detector
  functions are compiled into a dedicated section whose FNV-1a hash is baked into
  the stripped library after linking; the runtime recomputes it over the loaded
  section and terminates on a mismatch, so neutralising a detector on disk (for
  example forcing it to report "no debugger") is caught. Enabled with the
  anti-debug seed, no new flag, and fails open on a clean build. Windows and
  macOS keep the in-memory self-scan only.
- Fold the anti-debug code hash into the ChaCha string key on Linux when both
  `--native-anti-debug-seed` and `--native-string-seed` are set. The post-link
  seal XORs the detector-section hash into the key material; the decoder folds the
  same hash back in at run time, so an intact build recovers the real key and a
  patched detector decrypts strings and the JNI registration table to garbage.
  Unlike the integrity check, there is no stored expected hash to update, so this
  cannot be bypassed by patching out a branch — only by reconstructing the key
  binding from the original library. The seal is now a hard build error (rather
  than a warning) on these builds, since a skipped fold would ship broken strings.
- Import JNIC XML method and annotation rules with `--jnic-selection` or `selection.jnicSelection`.
- Reject a missing `--llvm-plugin` file during option parsing instead of failing inside `opt`.
- Stage custom and preset LLVM function lists once for parallel target builds.
- Apply `--jvm-keep` to pre-remap class names so class maps no longer bypass it.
- Encrypt direct native string loads through the class-file length limit with per-site ChaCha20. Report literals that remain in JVM class structures.
- Verify ChaCha20 against independent Java and C vectors and inspect compiled JARs for plaintext across native target formats.
- Compare `String.equals(Object)` in bounded UTF-16 regions. Use JVM bridges for `charAt(int)` and `hashCode()` to preserve bounds messages and the cached hash.
- Support more JDK bootstrap constants through JVM bridges and protect String-to-String `explicitCast` dynamic literals in eligible methods.
- Keep private members whose names appear as string constants anywhere in the archive, so cross-class reflective lookups survive renaming.
- Diversify flattened dispatch state labels with a seeded mask.
- Added macOS x64 and ARM64 JNI builds, LLVM protection, and staged verification.
- Added LLVM 22 and 23 plugin builds, pass verification, scoped presets, and
  randomized native differential tests.
- Expanded JNI coverage for reference constants, alternate lambda factories,
  straight-line constructor expressions, JDK dynamic null constants,
  synchronized methods, and volatile publication.
- Added compiler timeouts, native-library size limits, and benchmark budgets.
- Added a release distribution version, SHA-256 manifests, SPDX inventory for
  bundled JVM dependencies, and signed provenance for versioned archives.
