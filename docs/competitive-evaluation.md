# Comparative evaluation

## Current Linux ARM64 run

The December 12 run measured Native Obfuscator with the compiler changes through `f432db5` against Radioegor146 and Hikari. It used Temurin 25.0.5.1, GCC 16.2.1, Clang/LLVM 22.1.8, and a Fedora Asahi Linux ARM64 host. `taskset -c 4-7` pinned processes to the four performance cores.

Each runnable case used five builds, 31 startup samples, seven steady-state forks, five warmups, and nine trials of 524,288 updates. Build and startup times are wall-clock medians. RSS is the median command peak. The recorded samples include the distribution hash and both changed compiler source hashes. The benchmark snapshot's license predates the final sentence about generated output. [Recorded samples and hashes](../benchmarks/results/current-competitive-linux-arm64-2026-12-12.json)

### Java-to-native conversion

The current project converted all seven selected methods, matched every fixture probe, and reproduced the same JAR bytes across all five builds.

| JVM case | Build ms | Startup ms | Peak build RSS KiB | Peak runtime RSS KiB | JAR bytes | Native payload bytes | Native methods | Per-call ns/update | Batch-32 ns/update |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Native Obfuscator | 323.55 | 58.48 | 70,848 | 45,760 | 16,159 | 67,952 | 7/7 | 5.00 | 1.39 |
| Radioegor146 3.5.4r | 1,706.64 | — | 121,552 | — | 21,313 | 68,848 | 7/7 | — | — |

Radioegor146 3.5.4r at revision `b3b3a40` built five identical artifacts and converted 7/7 selected methods. The probe raised `IllegalAccessError` when `AnalysisWorkload` accessed private `AnalysisWorkload$Kernel.state`. The runner recorded a failed comparison and withheld startup and steady-state timings for that case. [Probe result](../benchmarks/results/current-competitive-linux-arm64-2026-12-12.json)

### Matched LLVM pass comparison

The matched C cases used Clang 22 to compile the same workload to LLVM IR at `-O2` and lower it at `-O0`. Hikari used its substitution pass. Native Obfuscator used `native-mix` with seed 42, an eight-site cap, and the `workload_` function prefix. All three cases passed their checksum probes and reproduced identical outputs across five builds.

| C case | Build ms | Startup ms | Peak build RSS KiB | Peak runtime RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update | Linked kernels changed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Clang 22 control | 78.12 | 0.439 | 85,488 | 1,040 | 72,136 | 1.500 | 3.048 | 2.972 | — |
| Hikari LLVM 22 port | 86.44 | 0.425 | 85,472 | 1,040 | 72,136 | 1.761 | 3.380 | 2.998 | 2/3 |
| Native Obfuscator, `native-mix` | 84.71 | 0.435 | 85,488 | 1,040 | 72,136 | 3.707 | 5.370 | 3.308 | 3/3 |

Hikari changed the per-call and batch kernels. Native Obfuscator changed all three measured kernels relative to the Clang control.

## Other obfuscator measurements

### O-MVLL 1.11.1

The separate December 12 run used the official x64 compiler and plugin under QEMU 11.1.3 with an Ubuntu Base 24.04.4 x64 userspace. Both cases built static Android API 24 ARM64 executables and ran them directly on the Linux ARM64 host. Build measurements include emulation. Both cases reproduced across three builds and matched all workload checksums.

| Tool | Build ms | Build peak RSS KiB | Startup ms | Runtime peak RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Android NDK r29 control | 1,859.86 | 231,504 | 2.518 | 544 | 2,140,584 | 1.008 | 1.354 | 1.343 |
| O-MVLL 1.11.1, two rounds | 2,499.69 | 272,336 | 1.497 | 544 | 2,140,648 | 2.742 | 1.344 | 3.675 |

The linked step and batch kernels grew from 16 to 36 and from 56 to 100 instruction bytes. The per-call kernel kept its 40-byte encoding. The timings apply to this NDK pair. [Samples and artifact hashes](../benchmarks/results/omvll-android-arm64-2026-12-12.json)

The [official O-MVLL Linux 1.11.1 release](https://github.com/open-obfuscator/o-mvll/releases/tag/1.11.1) used SHA-256 `841e6fb4a1b114da0f72db66b269657c66adf73838e091534cec65e359812886` with [Android NDK r29](https://github.com/android/ndk/releases/tag/r29).

The adapter used seed 42 and two arithmetic substitution rounds on the three benchmark kernels. Its configuration and command are preserved with the original comparison. [Android benchmark adapter and configuration](https://github.com/2q9e/native-obfuscator/commit/c8b61ae88b71d8359b1dc8e230b69fc3fba502d3)

### Radioegor146 and Hikari revisions

The Java lane used [Radioegor146 revision b3b3a40](https://github.com/Radioegor146/native-obfuscator/commit/b3b3a40ac27c78e343631b078fa62f932edd09ff). Its `obfuscator` and `annotations` sources were compiled with `javac --release 8` and their Maven Central dependencies. The adapter includes the generated class initializer in the whitelist, then builds and packages the host JNI library. The current fixture exposes a private-field access failure that prevents timing.

The C lane used the [Hikari LLVM 22 port at edb82a2](https://github.com/ioctl-codex/Hikari/commit/edb82a24f15be27ec7573b12bef931e7d0ba7f4a). The out-of-tree build used C++17, `-O2 -DNDEBUG -fPIC`, LLVM 22 headers, and `libLLVM.so.22.1`. Its substitution pass used the `sub` kernel annotation and AES seed 42.

### Unmeasured configurations

The Obfuscator-LLVM 4.0 branch at `42f732c` did not produce a runnable compiler in prior compatibility builds. The current machine did not have a local Tigress installation. Neither tool has a completed result in this comparison.

## Interpreting these results

The runner reports startup and steady-state timings when artifacts match fixture outputs. LLVM pass diagnostics establish that IR changed. Linked-kernel hashes show whether the measured instruction encodings changed. Runtime, size, and memory describe costs for these fixtures.

A protection-effectiveness study would require blinded artifacts, a held-out ground truth, controlled analyst access, and a repeatable scoring procedure. No independent recovery scores were measured here. The existing [Ghidra helper recovery exercise](analysis-resistance.md#headless-decompiler-recovery) measures a narrower call-recovery task.
