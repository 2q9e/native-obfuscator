# Changelog

## Unreleased

- Reject a missing `--llvm-plugin` file during option parsing instead of failing inside `opt`.
- Run `opt` in the build workspace for custom pipelines that scope by `functions-file`.
- Apply `--jvm-keep` to pre-remap class names so class maps no longer bypass it.
- Encrypt `--native-string-seed` literals with a per-site ChaCha20 keystream and cover them in the differential test.
- Translate exact `String.equals(Object)` calls without a JVM round trip and cover the edge cases in the differential test.
- Translate exact `String.charAt(int)` and `String.hashCode()` calls without a JVM round trip and cover them in a regression script.
- Keep private members whose names appear as string constants anywhere in the archive, so cross-class reflective lookups survive renaming.
- Copy custom `functions-file` lists into the build workspace before `opt` runs, keeping relative lists working.
- Compare `String.equals` from UTF-16 buffers instead of per-chunk string regions.
- Encode flattened dispatch state labels with a seeded mask.
- Cover multi-block, maximum-length, and bridged native string literals, and assert masked plaintext is absent from the packaged library.
- Add a ChaCha20 known-answer test from RFC 8439 A.2.
- Added macOS x64 and ARM64 JNI builds, LLVM protection, and staged verification.
- Added LLVM 22 and 23 plugin builds, pass verification, scoped presets, and
  randomized native differential tests.
- Expanded JNI coverage for reference constants, alternate lambda factories,
  straight-line constructor expressions, JDK dynamic null constants,
  synchronized methods, and volatile publication.
- Added compiler timeouts, native-library size limits, and benchmark budgets.
- Added a release distribution version, SHA-256 manifests, SPDX inventory for
  bundled JVM dependencies, and signed provenance for versioned archives.
