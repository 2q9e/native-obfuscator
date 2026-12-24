# Changelog

## Unreleased

- Add `--native-anti-debug-seed` to guard converted method entries with a cached,
  per-platform debugger check (Linux `TracerPid`, Windows `IsDebuggerPresent`,
  macOS `P_TRACED`) that aborts the process when a debugger is attached. The seed
  only diversifies generated symbol names.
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
