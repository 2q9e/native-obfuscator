# Comparative benchmarks

Run the installed distribution with Python 3.11 or newer, JDK 21 or newer, and a C compiler.
Pass `--zig` on Windows, or when using Zig as the native compiler. The output directory must be new.

```sh
./gradlew installDist
python3 benchmarks/compare.py --include-c --output build/comparison
python3 benchmarks/test-comparison.py
```

## Compare utility padding

Use two installed CLI distributions and a new report directory. The default smoke run
builds 12 padding classes with seed 42 on each of two runnable fixtures. The mixed
fixture adds a second class with native methods to the arithmetic fixture.

```sh
python3 -B benchmarks/compare-padding.py --baseline /path/to/old/install/native-obfuscator \
  --candidate /path/to/new/install/native-obfuscator --output build/padding-comparison
```

For a larger comparison, add `--count 0 --count 12 --count 100 --count 1000 --seed 42
--seed 91 --repeats 2`. Use `--fixture arithmetic` or `--fixture mixed` to select one
input. Set `CC` or pass `--zig PATH` to use a shared native compiler. Keep the baseline
distribution in a separate directory so candidate builds cannot overwrite it.

The runner snapshots both distributions' JARs before building. It uses the same compiled
input bytes, exact method selectors, and padding settings for both tools. It times
`harden` through staged verification and checks protected stdout
against the original for each fixture entry point. Reports record input, distribution JAR,
compiler, protected JAR, and scanner hashes. Each run preserves its archive, command logs,
verified generated-class inventory, and full `ArchiveCheck` output locally.

`summary.json` reports uncompressed class sizes, class shapes, shared Java method bodies,
JAR size, build time, repeated-build equality when measured, and true positives, false
positives, and missed generated classes. Both tools use the same blind scanner and its
fixed thresholds. Classes outside the inventory include the injected runtime. These are
fixture-specific measurements. A low flag count only reflects the patterns that
`ArchiveCheck` measures. See [padding heuristics](../docs/padding-heuristics.md).

## Compare Java and native execution

`compare.py` checks every distinct successful build output against the original for its lane.
Untimed probes record separate 64-bit digests for each operation across multiple input seeds.
The JVM probes enable bytecode verification and JNI checks. The report includes these digests,
the startup and steady-state checksums, the tool commands and their captured
output, build attempts and successful-build medians, artifact hashes and sizes, and JVM native
method coverage. Coverage counts native access flags from the packaged classes for the seven
requested methods. When a tool renames these methods or their owner, the coverage result is
unavailable. Each successful build attempt records its own coverage. The coverage `workloads`
map identifies the selected method for each timed workload and marks it `native`, `retained`,
or `unavailable`. Startup calls the same method as `step`. When a build emits JVM bridge counts, the report also records
`jvmBridgeFootprint` for the selected fixture methods. This distinguishes native
declarations that generate Java bridge bodies from those that generate none.
The field describes static translation output, with no estimate of recovery time.
It also records GNU time's command peak RSS where available. This is a per-command peak rather
than the sum of process-tree memory. Reports include the samples behind each median.

The JVM lane begins with one JAR compiled once for Java 21. The C lane begins with one C11
source file and a same-host `--cc` baseline compiled at `-O2`. The runner compares the digests
and timed checksums for the shared wrapping 32-bit arithmetic across both lanes. Probes exercise
the batch recurrence with counts from 1 through 32. JVM probes also exercise conditional,
instance-state, array, monitor, and exception behavior. Compare runtimes and sizes within a
lane. JNI transitions, JIT compilation, JAR packaging, and linked executable contents make
cross-lane performance and size ratios difficult to interpret.

### Java batch sweep

Use `--batch-sweep` to measure the same arithmetic recurrence at 1, 2, 4, 8,
16, 32, 64, and 128 updates per call. The direct `mix` workload remains a
separate reference. Each batch uses the same `batch` method and the runner
requires its checksum to match `mix`. C fixtures keep their standard workloads.

```sh
python3 benchmarks/compare.py --batch-sweep --include-c --output build/batch-sweep \
  --build-runs 3 --startup-runs 15 --forks 7 --warmups 9 --trials 9 --iterations 2097152 \
  --native-limit minNativeCoveragePercent=100 --native-limit minTimedNativeCoveragePercent=100
```

Choose an iteration count divisible by 128 for the sweep. Compare the same batch size
between cases so each row performs the same number of calls. The report includes per-fork
samples and median absolute deviation. These timings describe the arithmetic fixture and
host. A Minecraft frame includes rendering, allocation, and game I/O outside this workload.

To compare LLVM presets, use Java adapters with the same seven method signatures recorded
in `selected-methods.txt`, padding off, and matching Clang, `opt`, and plugin paths. Add a
control adapter using `--profile balanced --llvm-passes verify` and use it as `relativeTo`
for the Balanced, Aggressive, and Maximum adapters. This keeps the Clang frontend, backend,
and link settings the same across the LLVM cases. Use the same `--seed` for each preset.

### Published Linux ARM64 runs

The December 12 batch and profile runs used the compiler changes through `f432db5`,
Temurin 25.0.5.1, GCC 16.2.1, and CPUs 4–7. The profile run used LLVM 23.1.5 `llvm-objdump`
for disassembly. Both used 21 startup samples, seven timing forks, seven warmups per fork,
and nine measured trials of 1,048,576 updates per fork.

```sh
./gradlew installDist
taskset -c 4-7 python3 benchmarks/compare.py --batch-sweep \
  --output build/readme-batch-sweep --build-runs 5 --startup-runs 21 \
  --forks 7 --warmups 7 --trials 9 --iterations 1048576 \
  --native-limit minNativeCoveragePercent=100 --native-limit minTimedNativeCoveragePercent=100
taskset -c 4-7 python3 benchmarks/analysis-resistance.py \
  --llvm-objdump /path/to/llvm-objdump --startup-runs 21 \
  --forks 7 --warmups 7 --trials 9 --iterations 1048576
```

Use CPU IDs available on the host. The analysis runner prints the location of its new
`build/analysis-benchmark-*/summary.json` and runs the JVM control, JNI with the analysis
profile off, and Balanced and Maximum with seeds 0 and 42. It checks that the profile's
reported helper transfers appear in the linked binary. The literal scan matches six
known fixture constants in JVM bytecode and ARM64 disassembly. It measures literal
presence in the scanned artifacts. [Batch sweep report](results/jni-batch-sweep-linux-arm64-2026-12-12.json) ·
[Analysis profile report](results/analysis-profiles-linux-arm64-2026-12-12.json)

## External adapters

Use `--adapters PATH` with a JSON array. Each entry names one pinned tool configuration.
The example uses a regular C compiler as a control.

```json
[
  {
    "name": "c-control",
    "lane": "c",
    "version": ["cc", "--version"],
    "build": ["cc", "-std=c11", "-O2", "{input}", "-o", "{output}"],
    "limits": {
      "minBuildSuccessPercent": 100,
      "maxArtifactGrowthPercent": 0
    }
  }
]
```

- `lane` is `java` or `c`. The default reference is `java-original` or `c-original`.
  Set `relativeTo` to a different case in the same lane, such as `native-obfuscator`.
  The original for that lane still determines semantic equivalence.
- The runner executes argument arrays directly in a case-specific working directory.
  Put an adapter executable on `PATH` or give its absolute path. Wrapper scripts can assemble
  multi-step compiler workflows. The `version` command should print the tool revision, compiler
  version, and any other version needed to reproduce the build.
- Supply `{input}` and `{output}` as individual arguments. The Java input is the original Java 21
  JAR and the C input is the common C11 source. Emit a runnable JAR or executable at `{output}`.
  Optional `{work}` is the case directory and `{selection}` is the exact JVM method list.
  For a Java-to-native tool, preserve the JAR's main class and apply the method selection
  to that tool's configuration. Package the native library inside the JAR.
- A C adapter should apply protection to `workload_step`, `workload_mix`, and `workload_batch`
  and preserve the timing and checksum harness. With a plugin or patched compiler, use the
  corresponding unmodified compiler version as `--cc` when available.
- Repeatable builds use the same filenames and work directory on each attempt. An adapter should
  rebuild each attempt from its input and record any cache policy. The runner saves each distinct
  artifact outside the build timer. The latest successful attempt supplies the timing samples.
  Each distinct earlier output runs the same probes plus one startup and one steady-state check.
  The report lists the saved artifact and semantic result for each successful build attempt and
  identifies the latest output in `artifactAttempt`.

Radioegor146/native-obfuscator belongs in the Java lane. Its adapter needs to include JNI source
generation, platform compilation, and JAR repackaging in the timed build. Obfuscator-LLVM,
Hikari, O-MVLL, and an authorized local copy of Tigress belong in the C lane. Supply a wrapper
for the exact version and transformation settings being tested. Java coverage has no C-lane
equivalent. The runner does not bundle these tools or publish reference results for them.

`llvm-adapter.py` provides a concrete C-lane adapter for this project's plugin. Register
two cases with build commands using these arguments followed by `{input}` and `{output}`.
Use the same tool options followed by `--version` as each case's version command.

```sh
python3 /repo/benchmarks/llvm-adapter.py --clang /llvm/bin/clang \
  --backend-opt 2 --disable-backend-llvm-passes
python3 /repo/benchmarks/llvm-adapter.py --clang /llvm/bin/clang \
  --backend-opt 2 --disable-backend-llvm-passes \
  --opt /llvm/bin/opt --plugin /build/NativeEncode.so \
  --passes "native-mix<seed=42;max=8;prefix=workload_>"
```

Set the protected case's `relativeTo` to the first adapter. This uses the same Clang
frontend settings and backend for both cases, with the plugin invoked between them.
The paired flags shown above match the machine-code optimization flags of the project's JNI
LLVM backend. Omit both flags to use the adapter's default Clang `-O0` backend and reproduce
the earlier matched C reports. The adapter's `--version` output records the backend flags,
the adapter script's SHA-256, and the Clang version. When a plugin is configured, it also
records the `opt` version and the plugin's SHA-256.

## Budgets and interpretation

Use `--native-limit minNativeCoveragePercent=85` to require at least 85% of the selected
methods to be native in every successful build of the built-in case. Add
`--native-limit minTimedNativeCoveragePercent=100` to also require all three timed methods
to be native in every successful build. Adapters can set the same metrics in `limits`.
If any successful build has unavailable coverage, its corresponding coverage budget fails.

Available metrics include `maxBuildMs`, `minBuildSuccessPercent`, `minNativeCoveragePercent` and
`minTimedNativeCoveragePercent` (Java only),
`maxArtifactGrowthPercent`, `maxStartupIncreaseMs`, `maxRuntimeOverheadPercent`, and
`maxPeakRssOverheadPercent`. A successful build command exits zero and produces a nonempty
artifact. The build time cap applies to the median elapsed time of those commands.
Startup uses the median process wall time from launch through exit. The report also records
the duration of the first call measured inside the process. To show timing variability, `madProcessMs`
gives the median absolute deviation of startup wall times in milliseconds. For each steady-state
workload, `madNsPerUpdate` gives the median absolute deviation of the per-fork medians in nanoseconds
per update. A single sample or fork reports zero. Budgets use the existing medians.
The runtime cap applies to each workload.
Use `maxStepOverheadNs` to limit the absolute cost of the small JNI boundary
probe. Use `maxPerCallOverheadPercent` and `maxBatchOverheadPercent` for the
arithmetic workloads. The CI limits use an absolute boundary cost because the
original Java step can take less than a nanosecond on x64.
The RSS cap uses the median across steady-state forks. An unavailable required metric is a
budget violation. A nonzero exit indicates a build, semantic, or budget failure. The report
keeps failed build attempts and withholds a case's timing results if any of its outputs fails
execution or checksum checks.

Startup uses fresh processes with potentially warm filesystem caches. Measuring RSS wraps
commands in GNU time and includes its launch overhead in process wall time. Treat sub-millisecond
process differences cautiously. For comparable runs, keep versions, target, CPU, JVM, input,
build settings, and sample counts fixed. Prefer multiple independent runs before adopting
machine-specific CI thresholds.

Use `analysis-resistance.py` to check application method transformations and linked-code evidence.
Use the `ghidra/` benchmark to measure helper recovery. A comparative reconstruction study needs a
common ground truth, controlled analyst access, and a reproducible scoring procedure. See the
[analysis resistance guide](../docs/analysis-resistance.md#measurements) for these measurements.

The [comparative evaluation](../docs/competitive-evaluation.md) gives measured
results and build settings for Radioegor146 and Hikari. Pass `--llvm-objdump`
to collect instruction counts and encoding hashes for the three named C kernels.
For each workload, `workloadKernelEncodingStatus` reports whether its kernel's linked encoding
is `changed`, `unchanged`, or `unavailable` relative to the chosen reference. The hashes can
also reflect layout and relocation differences.

## Integer VM comparison

Build installed distributions from the two revisions to compare. The recorded
run used the VM in `5ba60fcd6` as the baseline and the VM in `95ea8fed` as
the candidate. Run the comparison from the repository root.

```sh
taskset -c 4-7 python3 -B benchmarks/vm-benchmark.py \
  --baseline /path/to/baseline/build/install/native-obfuscator \
  --baseline-revision 5ba60fcd6 \
  --candidate build/install/native-obfuscator \
  --candidate-revision 95ea8fed \
  --cc /usr/bin/gcc \
  --fixture branch-loop --fixture switch --fixture mixed-long \
  --output build/vm-comparison
```

Choose a CPU set appropriate for your host or omit `taskset` if it is
unavailable. Set `JAVA_HOME` to the JDK under test. Add `--smoke` to validate
the setup with shorter runs. The runner snapshots both distributions, builds
one input JAR, and uses the candidate for the direct JNI reference. Each
fixture compares its verified Java probe and all timed checksums before
reporting medians. The switch and mixed-width fixtures omit the baseline VM
because that release cannot virtualize them. Measurements include the
fixture's timing harness and do not measure startup in isolation.

Add `--candidate-mode register --candidate-mode dual` to compare the new
backends with the candidate's stack interpreter. These modes share the same
method selection, input checksum checks, and paired samples. The report keeps
`new-vm` as the stack result and adds `register-vm` and `dual-vm`. Each entry
includes JAR size and ratios to stack, direct JNI, and Java. Omit `--baseline`
to run only the candidate modes and their references.

### Stack superinstruction follow-up

A Linux ARM64 run compared the stack VM at `a365581` with the seeded
superinstructions and instruction word encoding at `cece663`. The run used
Temurin 21.0.13.1, GCC 16.2.1, CPU affinity 4–7, and the full sampling profile
of 12 forks, five warmups, and seven trials of 262,144 calls. The benchmark
matched the JVM probe and timed checksums in every case.

| Fixture | Original stack VM | Updated stack VM | Register VM | Dual VM | Direct JNI |
| --- | ---: | ---: | ---: | ---: | ---: |
| Branch loop | 488.315 | 316.008 | 407.627 | 368.120 | 43.704 |
| Switch | — | 52.141 | 85.984 | 73.500 | 13.675 |
| Mixed long | — | 58.372 | 91.104 | 73.328 | 12.295 |

Values are median nanoseconds per call. The paired branch loop median ratio
was 0.646× the original stack VM. Its protected JAR grew from 14,131 to
14,464 bytes. The runner uses the old distribution for the branch loop.
Across the three fixtures, the updated stack VM took 3.71–7.21× as long as
direct JNI by paired median ratios. These results describe the measured
kernels on this host.

### Stack operand reads

The same full sampling profile compared `17b2d9d` with `dd666e6` on all three
stack fixtures using Temurin 21.0.13.1, GCC 16.2.1, and CPU affinity 4–7.
Each build matched the JVM probe and timed checksums. The branch loop median
fell from 225.45 to 212.41 ns per call with a paired median ratio of 0.943×.
Its protected JAR shrank by 47 bytes. The two acyclic fixtures,
switch and mixed long, produced byte-identical JARs between builds and had
paired median ratios of 0.995× and 1.000×. This run isolates operand loading
from the JNI coverage and LLVM pass changes.

## Archive and verification throughput

A Linux ARM64 run compared `17b2d9d` with the archive and staged verification
changes through `73b8985`. Both distributions used Temurin 21.0.13.1, GCC
16.2.1, and CPU affinity 4–7. Each pair used the same arithmetic fixture and
archive. The small-entry case added 12,000 resources of 387 to 847 bytes, and
the payload case added two 24 MiB resources. Each case alternated baseline and
candidate order across nine fresh invocations per build, discarding the first
two as warmups.

| Fixture | Command | Baseline median (ms) | Candidate median (ms) |
| --- | --- | ---: | ---: |
| Small entries | `inspect-jar` | 295.90 | 225.42 |
| Small entries | `harden` | 2,165.96 | 1,003.78 |
| Large payload | `inspect-jar` | 102.16 | 95.48 |
| Large payload | `harden` | 1,637.02 | 1,626.21 |

Both inspection reports and both protected JARs matched byte for byte between
the builds. The entry-heavy result measures a workload with many small ZIP
entries. The large payload run showed a smaller difference.

## Register VM and LLVM reporting throughput

The Linux AArch64 comparison starts at `f1c1d78`. The register VM candidate
forwards a local into its consumer when the value, control flow, and exception
ordering permit it. The comparison includes the dual wrapper's use of that
register backend. Both builds used Temurin 21.0.13.1, GCC 16.2.1, and `-O2`.
Each pair ran on CPU 2 with six alternating forks and five measured trials
of 262,144 calls per fork. The original JVM and both builds produced the same
probe and timed checksums.

| Fixture | Mode | Baseline ns/call | Candidate ns/call | Median paired time ratio | Native text change |
| --- | --- | ---: | ---: | ---: | ---: |
| Branch loop | Register | 651.18 | 498.65 | 0.784 | −32 B |
| Branch loop | Dual | 561.51 | 492.25 | 0.877 | −32 B |
| Switch | Register | 155.29 | 133.87 | 0.863 | −32 B |
| Switch | Dual | 139.18 | 123.35 | 0.884 | −32 B |
| Mixed long | Register | 143.86 | 100.46 | 0.698 | −16 B |
| Mixed long | Dual | 102.93 | 94.77 | 0.921 | −32 B |

A separate `opt` benchmark used a generated 50,000-function LLVM module and
45,000 per-function reports. It alternated 12 measured runs per version and
plugin, sending diagnostics to a regular file and writing bitcode on every
run. Buffered reports reduced stderr writes from 1,125,033 to 45,033. Both
the diagnostic files and the output bitcode matched byte for byte.

| LLVM | Baseline median | Candidate median | Median paired reduction |
| --- | ---: | ---: | ---: |
| 22.1.8 | 1,064.6 ms | 361.0 ms | 66.2% |
| 23.1.5 | 1,066.6 ms | 366.6 ms | 65.8% |

## Bytecode analysis and C emission

The December 12 Linux ARM64 run compared `9364646` with the translation
changes in `f432db5`. It used Temurin 25.0.5.1 and CPU affinity 4–7, with
eight alternating pairs and the first pair discarded. Both versions ran
`protect --emit-c` against the same Java 21 fixture JAR. The JAR contained
20 generated classes, each with 30 arithmetic methods and 15 arithmetic
methods with division and an exception handler. Each run selected one
group by method name. GNU `time` recorded peak RSS, and the generated C
matched byte for byte in both groups.

| Fixture | Methods | Baseline → candidate wall time | Baseline → candidate peak RSS |
| --- | ---: | ---: | ---: |
| Arithmetic | 600 | 302.6 → 302.0 ms | 145,056 → 127,472 KiB |
| Arithmetic with handlers | 300 | 386.1 → 355.1 ms | 153,168 → 150,976 KiB |

The paired median wall-time ratios were 1.004× and 0.920×, respectively.
The run measures analysis and C emission on generated methods. Native
compilation and protected application runtime have separate benchmarks.
[Raw samples and SHA-256 digests](results/compiler-analysis-linux-arm64-2026-12-12.json)

## Matched optimization runs

The December 12 optimization comparison used `ffa2add` as the baseline and
Linux ARM64 CPUs 4–7. The C emission run isolated the writer and metadata
changes at `4a466aa`. The VM run compared through `ac40b98` with Java 21 and
GCC 16.2.1. The JNI API run used Java 25 and GCC 16.2.1.

```sh
taskset -c 4-7 python3 benchmarks/emit-throughput.py \
  --baseline /path/to/baseline/installDist --candidate /path/to/candidate/installDist \
  --output build/emission-comparison
taskset -c 4-7 python3 benchmarks/vm-benchmark.py \
  --baseline /path/to/baseline/installDist --candidate /path/to/candidate/installDist \
  --match-baseline-modes --candidate-mode register --candidate-mode dual \
  --fixture branch-loop --fixture switch --fixture mixed-long --output build/vm-comparison
taskset -c 4-7 python3 benchmarks/jni-api-benchmark.py \
  --baseline /path/to/baseline/installDist --candidate /path/to/candidate/installDist \
  --output build/jni-api-comparison
```

The emission runner compiles one fixed 2,304-method input JAR before timing,
alternates fresh process order, and discards the first pair. It uses GNU time
for peak RSS on Linux and hashes every emitted source file. The VM runner
reports paired ratios within each fixture and backend. The JNI API runner
checks two input seeds under `-Xcheck:jni` and interleaves the JVM control and
both protected JARs. Bit permutation uses a compress and expand per update.
The reference cases exercise same handles, null comparisons, and distinct
handles. The raw reports contain the samples, checksums, and distribution hashes.

The [broader comparison](results/optimization-comparison-linux-arm64-2026-12-12.json)
used `compare.py --batch-sweep` with five builds, 21 fresh process samples, and
seven timing forks. The report records the exact adapter commands, including
the previous distribution, Hikari, and both LLVM plugins. For another machine,
set the paths in those command arrays to the locally installed tools.

### LLVM no-wrap shifts

[The IR fixture](llvm-nowrap/cases.ll) contains scalar and vector left shifts
with `nuw`, `nsw`, and both flags. For each plugin build, use the matching
LLVM 22 or 23 toolchain with both seeds 42 and 49. Count transformations in
the pass summary and use `llvm-nm -S --defined-only --radix=d` to sum the
sizes of the six `method_` symbols on each target.

```sh
opt -load-pass-plugin /path/to/NativeEncode.so -verify-each \
  -passes='native-mix<seed=42;max=1;prefix=method_>,verify' \
  benchmarks/llvm-nowrap/cases.ll -o build/nowrap.bc
llc -mtriple=aarch64-linux-gnu -O=2 -filetype=obj build/nowrap.bc -o build/nowrap-arm64.o
llc -mtriple=x86_64-linux-gnu -O=2 -filetype=obj build/nowrap.bc -o build/nowrap-x64.o
llvm-nm -S --defined-only --radix=d build/nowrap-arm64.o build/nowrap-x64.o
cc -O2 benchmarks/llvm-nowrap/check.c build/nowrap-arm64.o -o build/nowrap-check
build/nowrap-check
```

The check executable runs on Linux ARM64 and tests defined inputs. The LLVM
regression suite also checks the overflow classification of transformed
small-width shifts. [Measurements](results/llvm-nowrap-shifts-2026-12-12.json)

## Dependency JAR throughput

Run both distributions on Linux ARM64 with the same JDK and host compiler.
The published run used Java 25, GCC 16.2.1, and CPUs 4–7. Nine measured pairs
follow one warmup pair, with alternating order. The benchmark stages and
verifies one protected method using a classfiles-only dependency and then
the same dependency with 96 MiB of expanded resources. GNU time reports
peak RSS. Each artifact is hashed and both protected fixtures run under
`-Xcheck:jni`. [Published samples](results/hierarchy-throughput-linux-arm64-2026-12-12.json)

```sh
taskset -c 4-7 python3 benchmarks/hierarchy-throughput.py \
  --baseline /path/to/baseline/installDist --candidate /path/to/candidate/installDist \
  --output build/hierarchy-comparison
```
