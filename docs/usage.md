# Using Native Obfuscator

See the [project overview and benchmarks](../README.md) and the [release installation guide](releases.md).

## Quick start

The commands below use a Linux or macOS shell, JDK 21 or 25, an installed Gradle 9.3.1, and a C11 compiler on `PATH`. Set `GRADLE_HOME` or add Gradle to `PATH` before building.

```sh
git clone https://github.com/2q9e/native-obfuscator.git
cd native-obfuscator
./gradlew installDist
```

Build the bundled arithmetic fixture, check one method, and run the protected JAR:

```sh
tool=build/install/native-obfuscator/bin/native-obfuscator
mkdir -p build/quickstart
javac --release 21 -d build/quickstart src/test/fixtures/Arithmetic.java
jar --create --file build/quickstart.jar --main-class Arithmetic -C build/quickstart .

"$tool" analyze --input build/quickstart.jar --include 'Arithmetic#calcInt(III)I'
"$tool" protect --input build/quickstart.jar --output build/quickstart-protected.jar \
  --include 'Arithmetic#calcInt(III)I'

java --enable-native-access=ALL-UNNAMED -jar build/quickstart-protected.jar
```

The protected fixture prints `55cfd63f18498e67`, the same checksum as the original.

## Protect your own JAR

The default `java` profile handles ordinary applications. Use
`native-obfuscator inspect-jar --input input.jar` before selecting methods.
The JSON report counts class file versions, nested JARs, versioned classes,
and `.class` entries treated as resources. It also reports manifest entry
points and signature and mod metadata markers. Protection preserves the
bytes of `.class` entries stored under a different name, such as bytecode
bundled as data for an application class loader.

Run `analyze` first to see which methods can be converted. Use the names and descriptors from the final input JAR, especially if a build step renamed or remapped the classes.

```sh
javap -p -s -classpath input.jar com.example.internal.Math
"$tool" analyze --input input.jar --include 'com/example/internal/Math#mix(II)I'
"$tool" protect --input input.jar --output protected.jar \
  --include 'com/example/internal/Math#mix(II)I'
```

- Select methods as `internal/Class#method(descriptor)`. Repeat `--include` or `--exclude` to combine patterns. Quote patterns containing `*` or `?`.
- To reuse existing JNIC rules, pass [`--jnic-selection rules.xml`](#import-jnic-method-rules).
- The default policy fails if a selected method uses unsupported bytecode. Use `--unsupported retain` to leave those methods in Java. The CLI reports each decision as JSON.
- Use `--min-instructions 8` to skip compatible methods below eight JVM instructions. Analysis and build reports include bytecode instruction and branch counts for compatible methods.
- Use `--report-native-sizes` on a build with at least one Linux target to add exact pre-strip function sizes to the JSON report. This measures what the compiler emitted. It adds a diagnostic link for each Linux target.
- Protect an unsigned input JAR, then sign the output if your release process requires signing. Use `--emit-c` to inspect the generated C.
- For repeatable builds, keep your [options in a JSON file](#reuse-one-configuration) and use `--config`.

## Reuse one configuration

Gradle projects can use the [Native Obfuscator plugin](../gradle-plugin/README.md)
to run `protectJar` against the Java archive or a remapped Fabric archive.

Keep the input and protection settings in a shared JSON file. Group settings
under `files`, `application`, `selection`, `native`, `llvm`, `jvm`, `analysis`, `padding`,
`metadata`, or `workflow`. Add only the groups you use. Run `native-obfuscator --help-config`
for all field names and types, or `native-obfuscator --help-config verify` to
see the options that command can use. The command-specific list omits fields a
command always rejects even though a shared file may carry them; the unfiltered
list above shows every field.

```json
{
  "files": {
    "input": "input.jar"
  },
  "selection": {
    "include": ["com/example/internal/Math#mix(II)I"],
    "unsupported": "retain"
  },
  "native": {
    "layout": "bundle"
  },
  "padding": {
    "count": 0
  }
}
```

Save this as `protection.json` and pass each command its own destination:

```sh
"$tool" harden --config protection.json --output staged.jar
"$tool" verify --config protection.json --staged staged.jar
"$tool" apply --config protection.json --staged staged.jar --output release.jar
```

A command-line option overrides the same setting in the file. If you supply a
repeatable option on the CLI, its values replace the corresponding JSON array.
Pass `--config` more than once to share a base file and supply environment or
release overrides. Later files replace individual fields. A later empty array
clears an earlier list, and `false` turns off an earlier boolean option.

```sh
"$tool" harden --config protection.json --config release.json --output staged.jar
"$tool" verify --config protection.json --config release.json --staged staged.jar
```

Verification accepts build settings in a shared file and uses the settings it
needs to check the staged artifact. Existing flat keys such as `nativeLayout` and `padding-count` still work. Each setting
can appear only once in the file, including across flat and grouped keys.
Relative paths resolve from the working directory. The [standalone protect
example](../examples/protect.json) also shows how to put the output path in
the file when you only use it with one command.

## Spring Boot JARs and WARs

Run `protect-jvm` on an unsigned Spring Boot executable JAR or a WAR after
packaging it. It applies the selected JVM passes to application classes in
`BOOT-INF/classes/` or `WEB-INF/classes/`. The output keeps its launcher classes,
manifest, classpath and layer indexes, and nested libraries. Signatures on
nested dependencies remain valid because their JAR bytes are preserved. The nested library
order, storage method for uncompressed JARs, and Spring Boot unpack markers
are preserved and checked by `verify-jvm`.

```sh
native-obfuscator protect-jvm --input app.jar --output app-protected.jar --jvm-noise-seed 42
native-obfuscator verify-jvm --input app.jar --staged app-protected.jar --jvm-noise-seed 42
java -jar app-protected.jar
```

Use `.war` for a WAR output and deploy it as usual. Use package names such as
`com/example/App` in `--jvm-keep` for classes called by reflection or framework
configuration. Keep the application class directory prefix out of the keep
file. For Spring Boot archives with shell launch scripts, use the `java -jar`
entry point after protection.
[Spring Boot archive layout](https://docs.spring.io/spring-boot/specification/executable-jar/nested-jars.html)

For JNI protection, select methods using their ordinary JVM owner names.
`harden` stores the loader and native libraries under the application class
directory, where the application class loader can find them. It verifies the
archive outside that directory, including the launcher, dependency order,
and nested library metadata. Use `--unsupported retain` for methods that need
to stay on the JVM. `verify`, `apply`, `split-native`, `extract-native`, and
`repack-native` support the resulting archive. Split outputs keep the `.war`
extension for WAR inputs.

```sh
native-obfuscator harden --input app.jar --output app-native.jar \
  --include 'com/example/internal/Kernel#*' --unsupported retain
java --enable-native-access=ALL-UNNAMED -jar app-native.jar
```

Use `--hierarchy-jar` for dependency classes needed in JNI type proofs. The
embedded dependencies keep their original storage and are loaded by the
application at runtime. Spring Boot layer indexes cover the new JNI entries.

Use `generate-class-map` and `--class-map` to rename selected internal classes
inside the packaged archive. Select owners such as `com/example/internal/Kernel`.
Aliases stay in the same package and references in other application classes
follow the alias. The tool updates explicitly listed class paths in the Spring
Boot layer index. Launcher classes and nested dependencies retain their bytes.

Choose internal classes with callers inside the application class directory.
Manifest entry points, service registrations, and classes named in application
configuration keep their names. Annotated classes also keep their names because
frameworks can derive component names from their class names.
[Spring component naming](https://docs.spring.io/spring-framework/reference/core/beans/classpath-scanning.html#beans-scanning-name-generator)

## Modular and multi-release JARs

Use the ordinary `protect-jvm` or `protect` workflow for a named module. JNI
conversion gives each protected module its own internal runtime package and
adds that package to the descriptor's package list when present. Module names,
exports, opens, dependencies, and service declarations retain their values.
Include your runtime dependencies on the module path. With JNI, allow native
access for each named module that contains converted methods.

```sh
"$tool" harden --input app.jar --output app-protected.jar \
  --include 'com/example/App#kernel*'
java --enable-native-access=com.example.app \
  --module-path app-protected.jar:lib -m com.example.app/com.example.App
```

JVM passes apply to the base class and each eligible version-specific class
in a multi-release JAR. The output retains the multi-release layout, and
`--jvm-keep` keeps every copy of the named class outside those passes. `verify-jvm` checks each
entry using the original archive and seeds. The same JVM passes are available
when you also convert methods to JNI.

JNI conversion in a multi-release output covers classes with no
version-specific overrides and updates the root and active versioned module
descriptors. Use `select-release` for JNI conversion of version-specific
methods. It creates
a release-specific JAR by selecting the highest applicable override for
each class or resource, including `module-info.class`. The selected entries
move to their ordinary paths, and the output has no versioned tree. Start
from an unsigned input JAR.

```sh
"$tool" select-release --input app-multi.jar --java-release 21 --output app-java21.jar
"$tool" protect-jvm --input app-java21.jar --output app-java21-protected.jar --jvm-noise-seed 42
```

The release argument selects the archive view. It does not recompile
classes or retarget their bytecode. Rebuild distributions that use recorded
module hashes so their hashes reflect the protected module artifacts.
Validate the resulting modules together on the intended Java version.
[JAR file specification](https://docs.oracle.com/en/java/javase/25/docs/specs/jar/jar.html#multi-release-jar-files)

## Import JNIC method rules

Pass `--jnic-selection PATH` or set `selection.jnicSelection` in JSON. The
[example file](../examples/jnic-selection.xml) selects the two-int overload
of `Arithmetic.calcOverload` from the [quick start](#quick-start). The
overload taking two longs stays in Java.

```sh
"$tool" analyze --input build/quickstart.jar --jnic-selection examples/jnic-selection.xml
"$tool" protect --input build/quickstart.jar --output build/overload.jar \
  --jnic-selection examples/jnic-selection.xml
```

Each `<match>` under `<include>` or `<exclude>` accepts three optional Java
regular expressions. Each supplied expression must match its entire field.
For example, `className="app/Math"` matches the JVM internal class name,
`methodName="add|sum"` matches either method name, and `methodDesc="\(II\)I"`
matches two int parameters and an int result. Escape the parentheses because
they are literal characters in JVM descriptors. Multiple matches are alternatives.

The importer requires at least one include match or an `<includeAnnotation>`.
With only an inclusion annotation, it selects annotated methods and classes.
To select all eligible methods before exclusions, write
`<include><match/></include>` explicitly. Constructors, interface methods,
abstract and native methods, and enum `values` methods are outside this selection.

Within the XML, method annotations take precedence over class annotations,
which take precedence over pattern rules. At each level, exclusion wins a tie.
Use the full annotation name in `<includeAnnotation>` and `<excludeAnnotation>`,
with dots or slashes. The importer leaves annotations in the archive.

Use this option in place of `--include`, `--include-regex`, and
`--include-annotation`. Native Obfuscator's `--exclude`, `--exclude-regex`,
and `--exclude-annotation` can still remove matches. Repeat the selection for
`verify` and `apply`. Set compiler options and targets in Native Obfuscator.
The importer skips JNIC's `<options>` and `<targets>` sections. XML files are
limited to 1 MiB and must omit document type declarations.

## Method selection and native build options

- `--include-regex` and `--exclude-regex` match the full `owner#name(descriptor)`
  signature. Like the glob options, they can be repeated. JSON accepts arrays
  under `includeRegex` and `excludeRegex`.
- `--include-annotation app.Convert` and `--exclude-annotation app.Keep` read
  annotations from class files without loading the classes. Use annotations with
  class or runtime retention. Inclusion from an annotation or a signature rule
  is sufficient. An exclusion overrides either one. A class annotation selects
  its concrete Java methods and leaves initializers alone. Loader exclusions
  and the unsupported method policy still apply. JSON keys are
  `includeAnnotation` and `excludeAnnotation`.
- Set `--annotation-match simple` to match the final segment of the annotation's
  binary name across packages. An annotation `a.Mark` and an annotation `b.Mark`
  both match `Mark`. For a nested annotation use a spelling such as `Outer$Mark`.
  The default `full` match compares the complete class name. The grouped JSON
  key is `selection.annotationMatch`.
- `--native-jobs 2` builds up to two targets concurrently. Use
  `--native-jobs auto` or `"jobs": "auto"` in the native JSON group to use the
  available processors up to the target count. Output ordering is the same
  as in a serial build. The default is one job.
  `--native-optimization size` optimizes native code for size, including
  machine-code lowering in LLVM builds. The default is `speed`. JSON keys are
  `nativeJobs` and `nativeOptimization`.
- Use `--native-target-optimization aarch64-linux=size` to override optimization
  for one target. Repeat for other targets or use the JSON array
  `native.targetOptimization`. Values are `speed` (`-O2`) and `size` (`-Os`).
  An explicit target setting applies to native compilation and, with LLVM,
  to the frontend and both the baseline and transformed machine-code lowering.
  Other targets use the build's normal settings. A shared config can contain
  overrides for targets absent from an individual build.
  Use `host` in `--target` or a target-specific optimization to select the
  current platform without spelling out its name.
- `--native-layout bundle` stores the native libraries in one resource that the
  enclosing JAR compresses. The loader extracts only the matching library and
  checks its SHA-256 sidecar. The default `separate` layout lets the loader
  open a library directly. Bundle size and startup can vary with the target
  set. Repeat the layout for `verify` and `apply`. JSON key is `nativeLayout`.
- `--native-flow-seed 32` routes explicit bytecode branches, switches, and
  caught exception transfers through a seeded switch in the generated C. It
  works with the default C pipeline and `--emit-c`. Measure hot loops before
  using it in production. JSON key is `nativeFlowSeed`.
- `--native-anti-debug-seed 42` guards every converted method entry with a
  debugger enforcer and starts a background monitor thread, so a debugger
  attached after start-up is still caught, not only one present at load. It
  combines several independent techniques per platform and terminates the
  process on any positive result:
  - **Linux** reads `TracerPid` and the parent `comm` from `/proc/self/status`
    with raw `openat`/`read` syscalls rather than `fopen`/`open`, parses the
    buffer without libc string functions, and terminates with a direct
    `exit_group` syscall rather than `abort()`, so an `LD_PRELOAD` shim that
    hooks libc file, `ptrace`, `strstr` or `abort` symbols cannot hide the
    kernel-written tracer or keep the process alive; scans `/proc/self/maps`
    (raw syscalls, streamed) for dynamic-instrumentation artifacts (`frida`,
    `gum-js-loop`); and sets `PR_SET_DUMPABLE=0` to hinder attachment. It
    deliberately does
    **not** use `PTRACE_TRACEME` self-tracing, which would hijack the host JVM's
    own signal handling. Note that `PR_SET_DUMPABLE=0` also disables the HotSpot
    attach API (`jcmd`, `jstack`, `jmap`, async-profiler) and core dumps for the
    protected process — intended here, but a behaviour change to be aware of.
  - **Windows** cross-checks `IsDebuggerPresent` and
    `CheckRemoteDebuggerPresent` against a raw PEB `BeingDebugged`/`NtGlobalFlag`
    read, three `NtQueryInformationProcess` vectors, and the `Dr0`–`Dr3`
    hardware-breakpoint registers via `GetThreadContext`, hides its monitor
    thread with `ThreadHideFromDebugger`, and enumerates running processes
    through a dynamically resolved `CreateToolhelp32Snapshot` for dedicated
    reverse-engineering tools running alongside it (x64dbg, OllyDbg, IDA,
    WinDbg, dnSpy, de4dot, Scylla, PE-sieve, Cheat Engine, Cutter and similar),
    excluding dual-use sysadmin and network tools so a clean machine is not
    terminated. It additionally **verifies the detection APIs themselves have not
    been neutralised**: the prologues of `IsDebuggerPresent`,
    `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`,
    `NtSetInformationThread`/`NtQueryInformationThread`, `NtClose` and
    `DbgUiRemoteBreakin` are inspected for a software breakpoint (`0xCC`) or an inline
    jump; a jump is followed to its target and flagged only when it lands in
    anonymous/private memory (a hand-built trampoline), while a jump into a mapped,
    named module is tolerated so endpoint-protection shims on a managed machine do not
    trip it. This is the direct counter to the standard bypass — defeating those very
    APIs with an anti-anti-debug tool (ScyllaHide, TitanHide, x64dbg's hide) or a
    breakpoint — turning "trust the OS answer" into "detect that the answer was
    tampered with". A clean export begins with none of these, so it is noise-free.
  - **macOS** reads the `P_TRACED` flag and the parent process name
    (`lldb`/`debugserver`/…) through `sysctl` and sets `PT_DENY_ATTACH`.
  - **All platforms** also time a tiny deterministic block: under single-step or
    heavy instrumentation every instruction traps, so the minimum over several
    runs balloons past a high floor, while taking the minimum filters scheduler
    preemption so a clean (even loaded) process never trips it (`CLOCK_MONOTONIC`
    on Linux and macOS, `QueryPerformanceCounter` on Windows). This vector targets
    the debugger's effect on the target rather than an OS flag, so the usermode
    anti-anti-debug hooks (which fake `TracerPid`, the PEB and
    `NtQueryInformationProcess`) do not address it. On **Linux** a personality
    check additionally catches the common "disable ASLR to debug" setup (gdb and
    `setarch -R` run the target with `ADDR_NO_RANDOMIZE`).
  - **All platforms** also detect a Java-level attacker, not just a native one,
    since a JVMTI agent or a JDWP debugger is at least as likely an attack on
    JNI-based protection: the launch command line and the `JAVA_TOOL_OPTIONS`,
    `_JAVA_OPTIONS` and `JDK_JAVA_OPTIONS` variables HotSpot also honors are
    scanned for `-javaagent`, `-agentlib`, `-agentpath` and `-Xrunjdwp`. Linux
    reads `/proc/self/cmdline` and `/proc/self/environ` with raw syscalls; Windows
    uses `GetCommandLineA`/`GetEnvironmentVariableA`; macOS reads its own `argv`
    and `environ` via `_NSGetArgv`/`_NSGetEnviron`.
  - **The method entry guard** additionally runs a JNI anti-hook check: it
    verifies that representative `JNIEnv` function-table entries (`FindClass`,
    `NewObject`, and others) still resolve into a real loaded module (`dladdr` on
    Linux/macOS, `GetModuleHandleEx` on Windows) rather than an anonymous or
    heap-allocated trampoline, the shape of the JNI-table hook Frida's Java bridge
    and similar tools install. It runs only at the entry guard, because a `JNIEnv`
    is valid only on the thread that obtained it (the monitor thread owns none). It
    proves the pointer lands in some mapped module, not that the module is the
    genuine JVM — a hook packaged as its own named, mapped module would still pass,
    the accepted limit of this check. On Linux this is what adds `-ldl` to the link.
  - **All platforms** also run a self-integrity (anti-tamper) scan: at start-up
    it snapshots a window at the entry of each detection, enforcement, and
    termination routine and later re-compares them, so a software breakpoint or
    inline patch on any of those entries trips detection. This is the one vector
    no usermode,
    kernel, or hypervisor stealth tool (ScyllaHide, TitanHide, HyperHide) hides,
    because they fake the OS's answers about the debugger, not the target's own
    code. This live scan catches a debugger patching the loaded process in
    memory; on Linux a separate static check (below) also catches an on-disk
    patch.
  - **Linux (ELF) and Windows (PE)** additionally resist a *static* on-disk patch
    of the detector code. The detector functions are compiled into a dedicated
    section whose FNV-1a hash is computed from the linked library and baked into it
    after stripping; at run time the integrity routine locates the loaded section
    per format (Linux `__start`/`__stop` symbols, a Windows `__ImageBase` header
    walk) and recomputes the hash. Patching any detector on disk — for example
    rewriting a check to always report "no debugger" — changes the section, so the
    hash no longer matches and the process terminates through the same path as a
    live detection. The detector code carries no load-time relocations, so its
    bytes match on disk and in memory. This closes the gap the live scan leaves for
    the detector code; patching the enforcer or terminator routines themselves
    remains the accepted limit of any in-process check. It needs no new flag — it
    is enabled whenever the anti-debug seed is set — and fails open (never aborts a
    clean build) if the post-link bake is skipped or the section cannot be located.
    **macOS** is wired through the same path (reading its `__TEXT` section via
    `getsectiondata`) but is currently inert: the Mach-O linker folds the named code
    section into `__text`, and arm64 dylibs are ad-hoc-signed, which the post-link
    seal must not invalidate — so macOS keeps the live scan only. The Windows and
    macOS paths are cross-compiled and statically verified on a Linux host; validate
    the sealed output on real hardware before relying on it.

  On any positive result the process waits a short, run-varying interval
  (roughly 20–420 ms, derived from a monotonic clock reading XORed with the baked
  integrity constant so it depends on nothing an attacker controls) and then
  terminates. The pause keeps the gap between a check firing and the process
  dying from itself pointing at which check tripped — the "delayed response" a
  cracker watching for an immediate exit would otherwise use to localise the
  check. Both the entry enforcer and the monitor thread terminate on detection, so
  neutralising one call site is not enough. The seed only diversifies the
  generated symbol names, so a build carries no fixed detection symbol; the
  detection logic is the same for every seed. It raises the bar against live
  debugging and the common anti-anti-debug bypasses. On Linux and Windows the
  static integrity check above extends that to an attacker who patches the detector
  code in the shipped library; on macOS, and for the enforcer and terminator
  routines everywhere, a determined static patch of the native library is still the
  limit. When combined with `--native-string-seed` on Linux and Windows, the
  detector code hash is also folded into the ChaCha key that decrypts strings and
  the JNI registration table (see below), so patching a detector corrupts
  decryption rather than leaving only a branch to neutralise — there is no stored
  expected hash to update, so defeating it requires reconstructing the key binding
  from the original library, not a one-line patch. Works with the default C pipeline and
  `--emit-c`, and fold the same seed into `verify` and `apply`. JSON key is
  `nativeAntiDebugSeed`.
- `--native-anti-vm-seed 42` adds virtualization detection to the anti-debug
  enforcer and so requires `--native-anti-debug-seed`. The VM detectors run through
  the same detection path as the debugger checks, so the entry guard, the
  background monitor, the static integrity seal and the ChaCha key-fold all cover
  them: a static patch of a detector is caught (and, with `--native-string-seed`,
  corrupts decryption) exactly as for the debugger probes. Detection sums
  independent signals into a conservative score; a clean bare-metal host scores
  zero and is never aborted. On x86-64 it checks the CPUID hypervisor-present bit
  (leaf 1), the hypervisor vendor leaf `0x40000000` (VMware, KVM, VirtualBox, Xen,
  QEMU/TCG, bhyve, Parallels, ACRN), the CPU brand string, and CPUID VM-exit
  timing — CPUID always traps under hardware virtualization, so its latency far
  exceeds a non-trapping RDTSC baseline. **Firmware identity is read first and gates
  the CPUID hypervisor and timing signals**, which is what keeps a bare-metal host
  from being flagged. Modern Windows runs the OS itself on a hypervisor whenever
  Hyper-V, VBS, WSL2, Credential Guard or memory integrity is enabled — the default
  on most Windows 10 and 11 machines — so the hypervisor-present bit, a `Microsoft
  Hv` vendor and a trapping CPUID are all present on genuine hardware and were the
  one remaining false-positive path. The detector reads the platform firmware
  (SMBIOS on Windows, `/sys/class/dmi/id` on Linux, `hw.model` on macOS): a VM marker
  (`VMware`, `QEMU`, `Virtual Machine`, `Hyper-V`, …) is decisive, while a recognized
  OEM name (ASUS, Dell, Lenovo, HP, Gigabyte, Apple, Surface, …) with no VM marker
  positively identifies real hardware and **suppresses** the CPUID hypervisor-present,
  Hyper-V-child and VM-exit-timing scores entirely. A foreign hypervisor vendor in
  CPUID (VMware, KVM, VirtualBox, Xen, QEMU/TCG, bhyve, Parallels, ACRN) is reported
  by no physical CPU, so it stays decisive even against firmware spoofed to look like
  an OEM machine. The Hyper-V partition-privilege leaf (`0x40000003`) still
  distinguishes a bare-metal root partition from a guest child, and on a positively
  identified root the timing probe is skipped (the hypervisor synthesizes CPUID for
  the host too). Where firmware is unreadable or unrecognised, the CPUID signals run
  as before, so a stealth guest is still caught: VM-exit timing is tiered — an extreme
  CPUID-trap ratio, impossible on bare metal, is decisive on its own, while a moderate
  ratio only corroborates another signal. Timing is the one vector the VM-hiding tools
  cannot remove, because they rewrite static artifacts (registry, DMI, firmware) and
  not instruction latency. On Linux it also reads guest-tool device nodes through raw
  syscalls, checks for a `/sys/hypervisor/type` node (which Xen exposes on any
  architecture), and matches common virtual-NIC MAC prefixes against a fixed list of
  interface names — covering an arm64 KVM/QEMU guest whose firmware never fills in DMI,
  where the x86 CPUID path cannot run. On macOS a readable `hw.model` with no VM
  marker is treated as real hardware, covering Apple Silicon where there is no CPUID.
  Because it still aborts inside a genuine VM — legitimate cloud hosts and analysis
  sandboxes alike — it is opt-in and separate from anti-debug. Like the integrity
  seal, the x86 and non-Linux paths are statically verified from a Linux host and
  should be validated on the real target. JSON key is `nativeAntiVmSeed`.
- `--native-anti-dump-seed 42` hardens the native library against memory dumping and
  requires `--native-anti-debug-seed`. It runs once at start-up through the shared
  enforcer (so it is placed in the sealed code section and covered by the integrity
  check) and layers three defences. It denies acquisition — core dumps are disabled
  (`RLIMIT_CORE`, plus the `PR_SET_DUMPABLE` clear anti-debug already applies, which
  also blocks `/proc/self/mem` and `process_vm_readv` for non-root; ptrace-based
  dumps are caught by the tracer check). On Linux it additionally marks the **whole
  library** — every `PT_LOAD` segment, code and data, not only the detector section —
  `MADV_DONTDUMP` (so a core dump or live snapshot that bypasses `RLIMIT_CORE`, such as
  a widened `coredump_filter`, carries none of our mapped image) and marks the sealed
  detector section `MADV_DONTFORK` (so it is not carried into a child, closing the
  fork-then-dump trick); `MADV_DONTDUMP` affects only dump capture, so it never changes
  execution. On Windows it also suppresses the error-reporting "stopped working" dialog
  (`SetErrorMode`), so a fault does not offer an attacker a "Debug" button or an
  automatic minidump; this sets process error-mode state, not an exception handler, so
  it does not interfere with the host JVM's own SEH/VEH use. It spoils reconstruction —
  on Linux the runtime-unused fields of the in-memory ELF header (section-header table
  and `e_ident` padding) are scrambled; on Windows the loader **locates its own image
  even when the payload is reflectively mapped** (scanning page-aligned to the MZ/PE
  header when it is absent from the module list) and scrubs the DOS stub, the PE
  signature, the section-header names and the Export, Import, IAT and Debug data
  directories — exactly the fields the dump-repair tools (Scylla, PE-sieve) rebuild an
  import table and section map from. The loader has already applied relocations,
  resolved imports and resolved the exports `RegisterNatives` needed, so none of those
  fields is read again in-process; the x64 unwind table (registered via
  `RtlAddFunctionTable`), TLS, base relocations and Load Config are left intact, so
  execution is unaffected. And the payload a dump would yield is already native,
  virtualized and string-encrypted. The ELF scramble restores the segment's exact
  original protection and only edits a non-executable header page, so it never drops
  execute permission on code. macOS denies the core dump only, as its Mach-O header is
  read-only and ad-hoc-signed. Like the integrity
  seal, the x86/PE and macOS paths are statically verified from a Linux host and
  should be validated on the real target. JSON key is `nativeAntiDumpSeed`.
- `--native-string-seed 42` encrypts direct string loads emitted in converted
  methods, including empty strings and any length representable in a class-file
  string constant. For Java 21 or newer class files, this also covers a
  chain of `ConstantBootstraps.explicitCast` dynamic constants that cast a
  literal String to String at every step. The decoder preserves UTF-16 code
  units, including embedded nulls and unpaired surrogates, and interns the result.
  It clears the temporary native UTF-16 buffer after passing it to JNI. The
  interned Java string remains visible to application code.
  The same option encrypts per-class JNI registration resources with distinct
  key and nonce derivation for each class. The loader checks the stored bytes
  against the native registration digest before decoding them for JNI.
  The native library also encrypts class, field, method, and generated bridge
  lookup names and descriptors emitted by method translation. It decodes them
  as modified UTF-8 immediately before the JNI lookup, clears the temporary
  buffer, and keeps the successful field or method ID when the site uses an
  invocation-local cache.
  Java declarations still carry the names and descriptors required by the JVM.
  When `--native-anti-debug-seed` is also set, on Linux and Windows the key material
  is placed in a section whose words the post-link seal XORs with the anti-debug code
  hash, which the decoder folds back in at run time; an intact build cancels to the
  real key, and a patched detector yields garbage (see the anti-debug option above).
  Repeat the option for `verify` and `apply`. JSON key is `nativeStringSeed`.
- **Resource names are per-build, not fixed literals.** The archive already nests every
  generated resource under a per-build directory (`META-INF/Runtime<hex>/`), and the
  payload-seed and string-share resources inside it are now named by a token derived from
  the loader's own per-build class name rather than the old fixed `layout.bin` /
  `string-material.bin`. Since the tool is open source, the point is that a static crack
  script keyed on a resource name from one build matches no other build whose seeds or
  inputs differ — the names move with the loader identity. This is tied to the loader
  identity (which varies with inputs and seeds), so it is consistent with reproducible
  builds: identical options still produce a byte-identical JAR, while a different seed
  yields a different directory *and* different resource names. (The `registration/`,
  `.sha256` and `.mac` names remain structural, as the staged `verify`/`apply`/`repack`
  tooling matches them by pattern.)
- `--native-key-password TEXT` binds both the loader's string keystream and the
  payload key (`--native-payload-seed`) to a passphrase that is **not stored in the
  JAR**. This is the one thing that raises either key above obfuscation: every other
  input to those keys — the loader's per-build class name, its own class bytes, the
  masked seed resource, the per-target key — ships in the artifact, so a reader
  who only has the file can recompute the key exactly as the loader does (loader-hash
  binding stops a *patched* loader, not a read). The passphrase is folded in as
  `SHA-256` of its UTF-8 bytes — XORed into the string keystream seed and mixed into
  the payload key's `SHA-512` preimage — so the keys become a function of a secret the
  file does not contain. At run time the loader reads it from the `NATIVE_OBFUSCATOR_KEY`
  environment variable (or `-Dnativeobfuscator.key`); hand it to licensed users
  out-of-band. A missing or wrong phrase derives the wrong key and the build fails
  closed (the loader cannot resolve its own resource names or decrypt the payload). It
  needs no server and does not tie the build to one machine, so a single artifact is
  still distributable. Honest limits: it is not a license check and nothing verifies
  the phrase — a correct guess simply works; the passphrase lives in the launch
  environment, so a dynamic attacker who can read that environment, or dump the process
  after launch, still reaches the plaintext; and it is the operator's job to keep the
  phrase off the command line and out of logs. Leaving it unset reproduces the earlier
  self-contained build byte for byte. JSON key is `nativeKeyPassword`.

  Because `verify`/`apply` validate the plaintext native image and cannot reproduce an
  out-of-artifact secret, `harden` refuses a passphrase-bound or `--native-payload-seed`
  build up front (and `--output-directory` refuses an encrypted payload); build these with
  plain `protect` and attest/verify the finished artifact separately.

  **Supplying the build key without putting it in argv or a saved config.** Passing the
  phrase as `--native-key-password <phrase>` places it in the process command line and in
  any config file that stores it. Prefer one of these out-of-band channels instead (choose
  exactly one; mixing sources is refused, and a requested source that yields nothing is an
  error rather than a silent keyless build):
  - `--native-key-password-env NAME` (JSON `nativeKeyPasswordEnv`) reads the phrase from the
    named environment variable.
  - `--native-key-password-file PATH` (JSON `nativeKeyPasswordFile`) reads the first line of
    a file (UTF-8, trailing newline stripped).
  - `--native-key-password-stdin` (JSON `nativeKeyPasswordStdin`) reads the first line from
    standard input, e.g. `printf '%s' "$PHRASE" | native-obfuscator protect ... --native-key-password-stdin`.
- **Keyless at-rest encryption warns loudly.** Because `--native-key-password`
  is the only input that puts a secret outside the artifact, a build that sets
  `--native-payload-seed` or `--native-string-seed` *without* it has a key fully
  reproducible from the JAR — obfuscation at rest, not a secret. The build still succeeds with
  no extra input, but prints a prominent multi-line stderr warning so a "protected" build with
  no real protection can never go out unnoticed. Pass `--insecure-no-passphrase` (JSON key
  `insecureNoPassphrase`) to acknowledge an obfuscation-only build and silence the warning.
- **Passphrase delivery is the new attack surface.** The passphrase itself fully defeats the
  recompute-the-key-from-the-JAR attack, but it has to reach the runtime somehow —
  `NATIVE_OBFUSCATOR_KEY` in the environment, a launcher script, a config file. Whatever
  carries it there becomes the thing an attacker targets instead of the JAR. The passphrase
  moves the secret out of the artifact; it does not solve secret storage on the deployment
  host. Pipeline authors should protect that channel (and not bake the phrase into a shipped
  launcher) with the same care they would any other deployment secret.
- With `--native-payload-seed`, the key derivation and decryption no longer run in the Java
  loader. The build ships a small, stripped, **unencrypted** native bootstrap stub
  (`bootstrap.dll` / `libbootstrap.so` / `libbootstrap.dylib`) beside the payload; the loader
  loads it and hands it the stored blob and key material, and the stub derives the key,
  authenticates the container and decrypts, all in compiled machine code. The loader itself no
  longer contains the SHA-512 key derivation or the counter-mode decryption, so that logic has no
  readable-bytecode form to lift and replay — recovering it means reverse-engineering the stub.
  The container is authenticated encrypt-then-MAC: a `bootstrap.dll`-side `HMAC-SHA256` tag over
  the ciphertext (keyed by an independent SHA-512 derivation, stored as `protected.*.mac`) is
  verified before any decryption, so a tampered payload is rejected before it becomes a runnable
  image. The stub ships in clear (it is the one thing that must), so this raises recovery to
  native reverse-engineering; it is not a wall, and only `--native-key-password` removes a key
  input from the artifact outright. By default the stub also maps the decrypted payload **entirely
  in memory**, so no decrypted library is written to disk: on Windows through a built-in reflective
  PE loader (sections, base relocations, imports, the x64 exception table, TLS callbacks and
  `DllMain`), on Linux through an anonymous `memfd_create` descriptor `dlopen`'d from
  `/proc/self/fd`. It then links the payload's JNI entry points with `RegisterNatives`, since an
  in-memory image is invisible to by-name native resolution. Where in-memory mapping is unavailable
  (currently macOS, or any mapping failure) it falls back to the earlier behavior — a locked,
  owner-only, delete-on-exit temp that POSIX unlinks the instant it is loaded — so nothing breaks,
  it only loses the no-disk property there. Inert without `--native-payload-seed` (plain builds ship no stub).
- The CLI uses [RFC 8439 ChaCha20](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.3)
  through Java's cryptography provider. SHA-512 derives the per-site key and nonce
  from the seed, full method identity, generated symbol, instruction index, and
  UTF-16 contents. The native library stores masked key words and the JAR
  carries a separate archive share. The loader checks and installs that share
  before registering native methods. Both shares are distributed with the
  application, so this protects against extracting full keys from the native
  image alone. It does not provide secrecy against someone who controls the
  complete JAR or the running process. Identical inputs and settings reproduce
  the result. Repeated literals and loop loads can share up to 32 invocation-local JNI handles per
  method, and distinct loads share the JNI lookup for `String.intern()` within
  that invocation. Each invocation has independent state, so unloading a class
  loader requires no string cache cleanup.
- JSON lines report protected native load sites and distinct encrypted JNI
  lookups. They also count retained
  JVM loads, generated bridge loads, field constant values, bootstrap string
  arguments, and concatenation recipes. These counts precede the optional JVM
  string pass, which reports its own result.
  Retained methods, constructor-expression bridges, bootstrap recipes and
  arguments, field `ConstantValue` attributes, annotations, and resources can
  still expose text. Inlined static constants are eligible where they become
  direct loads in a converted method. The original field constant and copies
  in other classes remain independently visible. Changing field or bootstrap
  data can change initialization, linkage, or what existing callers observe.
  `--jvm-string-seed` covers eligible loads in JVM bodies and bridges and the
  direct string arguments of standard concat bootstraps on Java 11 or newer
  class files.
- The native library ships the material it needs to decrypt its literals.
  Anyone who can inspect the binary or observe the running application can
  recover them. Keep credentials, API keys, and other secrets out of shipped
  artifacts. Use `audit-release --scan-native` to check for known literals.

The CLI requires Java 21 or later. The injected JNI loader and analysis
manifest are compiled for Java 8. Applications built for Java 8 can run after
protection on a Java 8 runtime with the matching native library. The protected
application still requires the Java version and APIs used by its own classes
and dependencies. Use the native access flag in the examples on modern Java
versions that support it.

## Select a static initializer

Use an exact signature such as `--include 'app/Numbers#<clinit>()V'` with
`analyze` first. A supported initializer writes at least one of its own private,
mutable, nonvolatile static fields and ends with a single return. The native
compiler can translate primitive and reference fields, array and object
construction, eligible calls, loops, switches, and exception handlers.
The JVM owns initialization locking and failure propagation. It registers
the native methods and calls the private helper from the original initializer.

Initializers that access another class's static fields directly, write final
fields, or exceed the initializer limits stay in Java with
`--unsupported retain`. Calls through a verified bridge keep the JVM's usual
linkage and initialization order. Class annotation selection skips initializers.

## Native numeric VM

Use `--native-vm-seed 42` to virtualize selected numeric method bodies. The
seed controls the instruction encoding. The generated native function executes
a custom instruction stream. Both static and instance methods are eligible,
including synchronized methods. The JVM owns the method monitor. Eligible
bodies can take any primitive (`boolean`, `byte`, `char`, `short`, `int`,
`long`, `float`, `double`) or reference parameter, and return a primitive
value, a reference, or `void`. Narrow primitives are marshalled as their JNI
type and widened into an int cell on entry, exactly like the native path. The VM accepts up to 256
executable instructions, with up to 64 JVM stack slots and 64 JVM local slots.
It handles conditional branches, backward jumps, dense and sparse switches,
and multiple returns. The compiler checks stack types, depth, and local
initialization across reachable paths. The stack interpreter also checks depth
and capacity before rearranging stack values. Both interpreters throw
`InternalError` on an invalid opcode or if execution leaves the instruction
table without returning. Each method stores its instruction words in a
seeded column order and decodes them using a mask that depends on the
instruction position. The generated interpreter contains the decoding
parameters.

Use `--native-vm-lazy-decrypt` (`native.vmLazyDecrypt` in JSON) with
`--native-vm-seed` to encrypt the instruction words in eight-instruction
chunks. Stack, register, and dual interpreters generate one ChaCha20 block
when execution enters a different chunk. Each dispatch decodes its own words
using that block. The interpreter keeps one block of keystream per invocation,
so concurrent calls do not share decoded state. The program table remains
ciphertext throughout execution. Repeat the option for `verify` and `apply`.

This option adds work on chunk transitions. Its key material ships in the
native library, and the cipher covers the instruction words.

When `--native-anti-debug-seed` is also set, on Linux and Windows the VM program
key material is placed in the post-link seal's section (the same one the string
key material uses; see `--native-string-seed` above): the seal XORs the anti-debug
code hash into it and the program decrypter folds the hash back in. An intact build
recovers the real key, while a patched detector or a dumped library has a different
code hash and so decrypts the virtualized program to garbage, in addition to any
anti-debug response. This binding does not require `--native-string-seed`; string
masking, when also on, shares the same section and seal.

Independently of this option, whenever a method is virtualized its long and
double constant pool, its switch tables (case keys, branch targets, and
fallbacks), and its exception handler tables (handler targets, the try-region
map, and the caught-type matchers) are stored masked with a per-method
keystream, so those values are not directly readable in the output. Integer and
long comparisons are compiled to barriered sign-bit tests rather than plain
relational operators.

The VM handles integer arithmetic, shifts, bitwise operations, local increments,
integer narrowing, and all legal category-1 and category-2 stack permutations. Division and remainder
preserve Java's overflow and divide-by-zero behavior.

The VM can allocate primitive and reference arrays, read or write their
elements, and compare references for identity or against `null`. It checks
null and bounds before element access. It supports verified field accesses
and calls, with generated Java bridges for operations that require JVM
linkage. JNI member IDs are cached for the invocation. Exceptions from
supported operations follow the method's ordered handler table and propagate
to the JVM caller when no handler matches.

The VM virtualizes object construction too. A trivial `new T(...)` with simple
pushes becomes one allocation bridge inline; any richer allocation, where the
constructor arguments are themselves expressions (method calls, field reads,
numeric operations, nested `new`, or forward branches), is outlined into a
single typed bridge that the VM calls with the expression's captured locals, so
the method stays virtualized instead of lowering to ordinary native code. This
matches the native path's constructor coverage. In practice this lifts VM
coverage on ordinary libraries from a numeric-method core to nearly every
selected method: on a representative run over Gson, 877 of 888 selected methods
virtualized (99%), the rest being `synchronized` blocks, a few methods past the
instruction cap, and a rare covariant-return edge, all of which fall back
safely under `--native-vm-fallback native`.

The VM uses JVM bridges for supported dynamic call sites and constants.
`--allow-custom-invokedynamic` also enables eligible third-party bootstraps
in the VM. The JVM performs lazy linkage and owns call site updates and
constant identity. Stack, register, and dual modes all use the same policy.
Select the same methods and seed in `harden`, `verify`, and `apply`
(grouped JSON key `native.vmSeed`). Standard staged verification checks
the selected declarations, archive structure, and native registrations.
Benchmark representative callers before enabling the mode on hot paths.

Unsupported VM input follows the normal unsupported policy. The mode
uses a stack interpreter by default. It combines selected runs of three to
five nonthrowing instructions into method-specific handlers. Each combined
instruction uses one dispatch and has a seed-dependent opcode. Jump, switch,
and exception handler entries keep their own instruction boundaries.
In methods with a loop, handlers decode the operand word only when they need
it. Acyclic methods that use operand words keep the eager dispatch layout.
Set `--native-vm-mode register` for an interpreter with explicit source and
destination registers. It can fold local loads and stores into adjacent
instructions when no other branch can enter between them and the merge
preserves exception handling. It also folds signed-byte constants into eligible
integer operations and shift instructions, including long shifts. The folded
instructions still use the selected encoding and dispatch settings.
All three modes accept verified returns that discard unused operand-stack
values in the current frame.
With `--native-vm-mode dual`, each method has both implementations and alternates
between them using a thread-safe counter. Measure size and throughput on your
own workload before choosing a mode.

Rotating dispatch is the VM default: whenever `--native-vm-seed` is set, each
invocation gets its own computed-jump handler table seeded with decoy handlers,
rather than a plain `switch`. Pass `--native-vm-no-rotate-dispatch`
(`native.vmRotateDispatch: false` in JSON) to fall back to the plain switch,
which emits lower-overhead and more portable C; `--native-vm-rotate-dispatch`
still names the default explicitly and the two flags cannot be combined. The
generated dispatcher swaps handler slots at entry and repeatedly as it runs. The interval
between swaps is not a fixed period: it is re-derived from the per-call random
state at each swap (a value in roughly the 9–40 dispatch range), so the table
mutates on a moving stride rather than a constant one a static or dynamic reader
could lock onto. Each swap fixes up the tag-to-slot indirection so dispatch stays
correct, so the varying cadence changes only when the table mutates, never what it
resolves to. It checks
the opcode and mapped slot before jumping to a compiler-generated handler label.
The option works with stack, register, and dual modes and can be combined with
`--native-vm-lazy-decrypt`. It adds per-call table setup and per-dispatch work.

The table also carries a few decoy handlers for opcodes the method does not use. They have real
labels and shuffle alongside the live handlers, but no instruction ever dispatches to them, so a
static reader cannot tell which handlers are live without tracing. They never run, so they do not
affect behaviour or per-dispatch cost.
Repeat the option for `verify` and `apply`.

Use `--native-vm-register-ratio 40` (`native.vmRegisterRatio` in JSON) to put
approximately 40% of the virtualized methods in register mode and the rest in
stack mode. The ratio accepts integers from 0 through 100 and replaces
`--native-vm-mode`. Sampling uses the seed and method signature independently
of `--native-vm-ratio`, which decides whether a method uses the VM at all.
Repeat the register ratio for staged verification.

Use `--native-vm-include-annotation NAME` and `--native-vm-exclude-annotation NAME`
to gate virtualization independently of the main JNI selection. The gate
accepts annotations on a method or its class, including class-retained
annotations. VM exclusions win. Use full names by default or
`--native-vm-annotation-match simple` to match package-independent names.
An annotated method still needs to pass the normal method selection and the
VM signature filters.

Use `--native-vm-backend MODE=GLOB` to assign `stack`, `register`, or `dual`
to a method already selected for virtualization. The last matching assignment
wins. `--native-vm-dual-ratio 15` samples the remaining VM methods independently
and sends approximately 15% to dual mode. The other methods follow the
register split or the build-wide VM mode. Explicit rules take precedence over
both backend ratios.

```json
{
  "native": {
    "vmSeed": 42,
    "vmIncludeAnnotation": "com.example.Virtualize",
    "vmExcludeAnnotation": "com.example.HotPath",
    "vmBackend": ["register=com/example/Kernel#*", "dual=com/example/Kernel#verify(I)I"],
    "vmDualRatio": 15,
    "vmRegisterRatio": 40
  }
}
```

The policy above leaves methods marked `HotPath` on ordinary JNI, applies the
ordered rules to virtualized kernel methods, and samples VM backends for
the remaining methods. `native.vmAnnotationMatch` sets annotation matching
in JSON. Pass the same config to `analyze`, `harden`, `verify`, and `apply`.

The VM also handles float and double arithmetic, comparisons, negation, and
numeric conversions. Differential tests cover edge values, NaNs, infinities,
and seeded inputs. A contiguous object construction sequence can use a JVM
bridge when `NEW` is followed by `DUP`, local loads or primitive constants,
and the matching constructor. The JVM allocates and initializes the object,
and the VM handles any exception through the original exception table.
Constructor argument expressions that need calls or branches, and explicit
`monitorenter` and `monitorexit`, follow the configured unsupported or VM
fallback policy.

`--native-vm-include` and `--native-vm-exclude` are repeatable signature globs
that narrow virtualization within the normal method selection. Exclusions
override VM inclusions. Other selected methods use ordinary JNI. Set
`--native-vm-fallback native` to try ordinary JNI if a method in the VM scope
uses an unsupported operation. Its report includes the VM rejection reason.
`--native-vm-ratio 50` deterministically virtualizes about half of the methods
left in that scope; the rest use ordinary JNI. Below 100, the selection is
value-weighted: the methods in scope are ranked by complexity (instruction
count weighted by branch count) and the budget covers the most complex ones
first, so a partial VM budget protects the logic worth protecting rather than a
uniform random subset. The ranking is a pure function of the scoped classes and
the seed, so it is stable for the same inputs and staged verification binds the
ratio. Use an integer from 0 to 100. The default is 100, which virtualizes every
eligible method in scope with no ranking. A ratio below 100 can be
combined with native flow or string masking for methods routed to JNI.
Use `--native-string-seed` with any VM mode to encrypt its JNI lookup strings.
Analysis resistance remains a separate
native mode. Repeat the VM settings for `verify` and `apply`. The grouped
JSON keys are `native.vmMode`, `native.vmFallback`, `native.vmInclude`, and
`native.vmExclude`, and `native.vmRatio`.

Use `analyze --compare-native-vm` to check ordinary JNI and the chosen VM mode
against the same input and method selection. Specify `--native-vm-seed` and
optionally backend assignments or ratios. The command
analyzes every selected method in both backends, so VM filters, the VM-to-JNI
ratio, and VM fallback are unavailable in this mode. The report includes each
method's requested VM backend, eligibility, and JVM bridge
footprint, then a summary with counts and rejection reasons. The analysis
retains unsupported methods in the report and writes no artifacts. Use
`workflow.compareNativeVm` for the equivalent JSON setting.

```sh
"$tool" analyze --input input.jar --include 'my/mod/**' \
  --compare-native-vm --native-vm-seed 42 --native-vm-mode register
```

## Outlining constructor suffixes

`--outline-constructors` opts eligible constructors into native suffix
translation. The JVM keeps the receiver initialization call and final-field
assignments. A native helper receives the initialized object and constructor
arguments, then runs the eligible suffix. This preserves Java's requirement
that superclass or delegated construction and final-field writes happen in the
constructor. `harden`, `verify`, and `apply` must use the same option.

The retained prefix can compute primitive constructor arguments and can use
branches and switches for final-field assignment after receiver initialization.
It must reach the split with an empty operand stack and unchanged locals.
Branches or exception handlers that cross the split, local-variable changes in
the prefix, explicit monitors in the prefix, and suffixes that cannot be
verified follow `--unsupported`. Use `analyze --outline-constructors` to see
which constructors are eligible before building.

## Custom C intrinsics

`--native-intrinsics PATH` loads a local JSON manifest and its sibling C source.
The manifest maps exact external static method signatures to C function names.
Parameters can be primitives, objects, or arrays. Results also support `void`.

```json
{
  "source": "intrinsics.c",
  "mappings": {
    "example/MathOps#mix(II)I": "native_mix",
    "example/MathOps#checked(I)I": {"function": "native_checked", "jniEnv": true},
    "example/ArrayOps#transform([I)[I": {"function": "native_transform", "jniEnv": true}
  }
}
```

The C function must use matching JNI types. For example, use
`static jint native_mix(jint left, jint right)` or
`static jintArray native_transform(JNIEnv *env, jintArray values)`. Use
`jobject` for object types and `jobjectArray` for object and multidimensional
arrays. The generated C checks the function prototype at compile time. The
hook must return a reference of the declared Java type. The CLI bounds the
manifest and source sizes and binds both files to staged verification with a
SHA-256 fingerprint. It accepts self-contained C source without preprocessor
directives or includes.

An eligible external `INVOKESTATIC` call inside a loop first uses a Java
bridge. After a successful call, subsequent executions of the same site in
that invocation can use the hook. The JVM performs linkage and class
initialization through the bridge. Cold calls and Integer VM calls use their
normal linkage paths.

Set `jniEnv` to `true` in a mapping object to pass `JNIEnv *` as the first C
parameter, for example `static jint native_checked(JNIEnv *env, jint value)`.
The translator gives the call a local reference frame and sends pending Java
exceptions through the original call site's exception handlers. It promotes
the returned reference to the caller's frame and releases the temporary
references. Hooks without `JNIEnv *` can return references they borrow from
the inputs.

Keep the manifest and source beside each other, and provide the same files and
`--native-intrinsics` option to `harden`, `verify`, and `apply`. Treat the C
source as trusted build input. The intrinsic implementation is native code
compiled into the generated library; it is not sandboxed.

## Custom dynamic call sites

Use `--allow-custom-invokedynamic` (`selection.allowCustomInvokedynamic`) to
convert methods with eligible third-party `invokedynamic` calls. The bootstrap
must be a static method taking a lookup, name, and method type at the start of
its signature, and declaring a supported call-site return type. The compiler
keeps the call site in a bridge in the original caller class. Java still owns
bootstrap execution, access checks, linkage failures, and mutable call-site
updates. The bridge counts toward `--max-jvm-bridge-instructions` and can appear
in stack traces. Custom bootstrap bodies run when the application links the
site. Repeat the option in staged verification. Constructor-expression bridges
and the integer VM keep their existing call-site eligibility rules.

The same option accepts eligible third-party `ConstantDynamic` loads. The
static bootstrap must take a lookup, name, and class as its first parameters.
Primitive and reference results are supported, including bounded nested
constant arguments. The bridge retains the original `ldc` in the calling
class so the JVM resolves the constant lazily and caches the result or linkage
failure as usual.

## Optional file padding

Use `--padding-count N` to add between 0 and 1,000 utility classes. A positive count enables padding. `--padding on` defaults to 12 classes when no count is supplied. `--padding off` and `--padding-count 0` disable it. Conflicting combinations are rejected. Interactive JAR builds prompt when neither option is supplied, and non-interactive builds default to off. JSON accepts `"paddingCount": 12` and `"paddingSeed": 42`, as well as the legacy `"padding": "on"` or `"off"`.

`--padding-seed 42` reproduces the generated class set from the same input and selection options independently of the LLVM `--seed`. The generator adds utility classes before the final native plan. At least one meaningful method per generated class must complete native conversion, registration, and the target build with the selected LLVM profile. Generated classes have normal classpath entries. Classpath scanners can discover them.

Use the same padding count and seed with `protect`, `harden`, `verify`, and `apply`. Verification regenerates expected classes from the original JAR and these trusted options, checks their resulting bytecode and native registrations, and rejects missing classes, extra classes, and unexpected native methods. The verification report includes the expected generated entry names for a local inventory. [Padding details](padding.md)

## Optional analysis resistance

Use `--analysis-resistance balanced` to package executable utility methods, outline eligible native operations, and bind the resource manifest to native registration. `maximum` increases helper depth and utility diversity. Both profiles extend preset LLVM pipelines when a toolchain is configured. The default is `off`. Configure seeds and limits independently of padding and markers. [Analysis resistance guide](analysis-resistance.md)

## Staged release workflow

Use harden to create a protected staging JAR and run structural checks on its method coverage, runtime resources, native libraries, and SHA-256 sidecars. Each native library must export the JNI registration function for that build. The --dry-run option reports eligible methods without writing output.

The final JSON record includes `methodSelection`. It separates selected input
methods from generated utility methods and counts exclusions and unsupported
methods by reason. Methods outside `--include` do not enter these counts.
Input methods can still be small wrappers. Use the per-method instruction counts
and original source to decide which conversions protect application logic.
A dry run measures eligibility. A staged result also passes archive verification.

    "$tool" harden --input input.jar --output staged.jar \
      --include 'my/mod/Math#mix(II)I'
    "$tool" verify --input input.jar --staged staged.jar \
      --include 'my/mod/Math#mix(II)I'
    "$tool" apply --input input.jar --staged staged.jar --output release.jar \
      --include 'my/mod/Math#mix(II)I' --confirm-overwrite
    "$tool" restore --output release.jar

When replacing an existing release, apply saves a backup under `~/.native-obfuscator/state` by default and restricts its permissions on POSIX systems. Use `--state-dir PATH` to choose another location. Restore checks the promoted file hash before replacing or removing it. Repeat target, selection, analysis, padding, and marker options from harden during verify and apply. The default target is the host. Run application checks separately to verify runtime equivalence.

### Check for known plaintext

Run `native-obfuscator audit-release --input release.jar --rules literals.txt` before publishing. Supply one
exact case sensitive literal per nonempty UTF-8 line and keep the rules file separate from the release. The
report identifies affected entries and rule line numbers. Findings or unreadable recognized text fail the check.
The default scan covers JVM string constants and recognized UTF-8 resources.
Add `--scan-native` to check shared libraries and native bundles for literal bytes
in UTF-8, UTF-16LE, and UTF-16BE. Add `--scan-paths` to search JAR entry names,
including directory entries, and every classfile UTF-8 constant for the same
literal rules. This includes class names, descriptors, debug filenames, and unused
constant-pool entries that can remain after stripping. Reports withhold entry
names that contain a matching literal. Audit only checks the literals and formats
listed here. Scan nested dependencies separately.

### Embed a release watermark

Pass `--watermark project:build-42` (JSON `watermark`) to a JAR build to add a visible,
reproducible ID under `META-INF/`. Read it with `native-obfuscator read-watermark --input release.jar`.
Repeat the ID when verifying or applying the staged output. The mark is a label. Use a
signed attestation to authenticate the release bytes and keep confidential data out of the ID.

### Sign a release attestation

Run `native-obfuscator attest --input release.jar --output release.attestation.json --private-key private.pem`
after all JAR changes, including any JAR signing. The detached sidecar binds the exact file length and SHA-256
digest to an Ed25519 signature. Use an unencrypted PKCS#8 private key in PEM format and keep it outside the release.

Recipients can run `native-obfuscator verify-attestation --input release.jar --attestation release.attestation.json --public-key public.pem`
with a separately trusted X.509 Ed25519 public key in PEM format. A successful check authenticates the exact
artifact bytes against that key. Structural verification and loader checks are separate release checks.

To require that signature before promotion, attest the staged JAR and pass the
sidecar and a separately trusted public key to `apply`:

```sh
"$tool" attest --input staged.jar --output staged.attestation.json --private-key private.pem
"$tool" apply --config protection.json --staged staged.jar --output release.jar \
  --attestation staged.attestation.json --public-key trusted-public.pem
```

`apply` checks that the attestation and structural verification cover the same
bytes before it can write the release. The grouped configuration fields are
`workflow.attestation` and `workflow.publicKey`. This is a release check. The
packaged native loader still checks its resource hashes when it loads a library.

### Launch an authenticated release

Install the verifier and its JDK from a trusted location. Supply a publisher
public key from deployment configuration outside the application JAR. Sign
the final JAR once, after all packaging changes. Start a self-contained
executable JAR through the verifier.

```sh
native-obfuscator launch-verified --input release.jar \
  --attestation release.attestation.json --public-key /trusted/publisher.pem \
  --expected-sha256 "$APPROVED_RELEASE_SHA256" -- --app-option
```

The verifier authenticates the detached Ed25519 statement, copies and hashes
the approved bytes into a private snapshot, then starts the snapshot with
the verifier's JDK. The original input path can change after verification
without changing the file selected by the child JVM. Startup rejects a
mismatched signature, digest, length, or release pin before starting the
application. The launcher drops Java option injection variables, checks
classfiles in the child JVM, forwards application arguments and exit status,
and removes its snapshot when the child exits.

During execution, the parent launcher checks the exact set of staged files,
their filesystem identities, owners, and permissions or ACLs. It also
rehashes the executable JAR, every staged dependency, and the signed inventory
when present. It waits 30 seconds between passes by default. Use
`--integrity-interval-seconds N` to set a delay from 1 to 3600 seconds. Each
pass reads the full contents, so the total scan time depends on release size.
An integrity failure stops the child JVM and makes the launcher exit with
status 1. A final pass runs after the child exits before the launcher returns
the child's status. Add `--integrity-report json` for a JSON failure record
on stderr with `status`, `phase`, `check`, `path`, and `reason`. Application
output and ordinary Java errors keep their original format.

The optional SHA-256 pin authorizes one exact release. Keep it in the same
trusted deployment configuration as the public key, and update it only when
approving a new release. The same option is available on `verify-attestation`
for artifacts loaded by another host. Without a pin, the verifier accepts
any matching release signed by the selected key, including older releases.

The standalone mode expects a `Main-Class` in the signed JAR and rejects
manifest classpath dependencies. Use a signed release inventory for a
classpath made of multiple JARs.

```sh
native-obfuscator manifest-release --artifact app.jar --artifact api.jar > release.json
native-obfuscator attest --input release.json --output release.attestation.json --private-key private.pem
native-obfuscator launch-verified --input app.jar --manifest release.json \
  --attestation release.attestation.json --public-key /trusted/publisher.pem \
  --expected-sha256 "$APPROVED_INVENTORY_SHA256"
```

Place all listed JARs beside the main JAR. Use portable ASCII basenames,
such as `api.jar`, in each manifest `Class-Path`. Every JAR reached from
the main JAR must appear in the same signed inventory, and every listed JAR
must be reachable. The verifier checks the exact size and digest of every
JAR and launches the private copies together, preserving manifest classpath
order. Each dependency must match the inventory even when another version
carries a valid signature. The optional release pin covers the inventory.

Both modes reject launcher agents and JAR indexes. The checks cover the staged
files on disk, and polling detects changes present when the files are read.
The host, JDK, verifier, and deployment configuration are trust anchors.
Loaded class and native code in memory and files or plugins opened separately
by the application are outside the supervisor's scope. A library or mod loaded
by an external launcher needs that launcher to enforce publisher trust.

#### Enforce release sequence and signing policy

Use `manifest-release --sequence 17` when generating the inventory. The
attestations then cover the sequence and the complete artifact set together.
Set `--minimum-sequence 17` in trusted launch configuration to refuse lower
sequences and inventories without a sequence. Assign one sequence per release
and raise the minimum as you approve new versions. The minimum is managed by
the deployment. You can also pin the inventory digest to require one exact
release with that sequence.

Set `--release-state-directory DIR` to remember the highest accepted sequence
and its inventory digest across launches. Use a dedicated, existing private
directory for each release channel, with mode `0700` on POSIX systems or an
owner-only ACL. Keep the directory in trusted deployment storage outside the
release directory. The launcher verifies all release files and then records
the approval before starting the JVM. A lower sequence, a different inventory
with the same sequence, or a missing or invalid state record after initialization
stops launch. The state remains advanced if a fully verified release fails to
start. Use `--minimum-sequence` to set the initial floor on a new deployment.

Each signer runs `attest` over the same inventory using a distinct key. Pass
their sidecars with repeated `--attestation` options and configure the trusted
public keys independently with repeated `--public-key` options. For example:

```sh
native-obfuscator launch-verified --input app.jar --manifest release.json \
  --attestation release-a.json --attestation release-b.json \
  --public-key /trusted/publisher-a.pem --public-key /trusted/publisher-b.pem \
  --signature-threshold 2 --minimum-sequence 17
```

Only distinct trusted keys count toward the threshold. To rotate or revoke
a key, update the deployment's trusted key list and replace that signer's
sidecar as needed. Store the list, threshold, minimum sequence, and any
digest pin outside the release directory. A launcher verifies against the
configuration supplied for that invocation.

#### Verify a standard JAR publisher signature

Sign each finished JAR in the standard JAR signature format before computing
its detached attestation or inventory. Then set `--jar-publisher-sha256` to the
64 lowercase hexadecimal digits of the SHA-256 fingerprint of the publisher's
DER encoded leaf certificate. Each payload entry in every JAR must verify under
that certificate. This includes bundled native libraries and their checksum
resources. The launcher checks the certificate's current validity and signing
usage. Certificate trust comes from the supplied fingerprint. The detached
attestation still binds the exact archives, including the manifest used to
configure launch. Rotate the certificate by updating the trusted fingerprint.

The injected native runtime rereads the extracted library and checks its
digest immediately before loading it. On its own, the bundled digest checks
consistency with the archive. Verified launch supplies publisher authenticity
by checking the archive that carries the library and its expected digest.
When launched through `launch-verified`, newly built JARs extract their native
libraries inside the private launch workspace. The launcher removes them even
when an integrity failure forces it to stop the JVM.

#### Enable kernel integrity on Linux

Point `--snapshot-directory` at an existing directory on a filesystem with
kernel file integrity support. Supply a trusted executable with
`--kernel-integrity-tool`. The executable must accept `enable --hash-alg=sha256 FILE`
and `measure FILE`. Measurement output starts with `sha256:` and the 64 digit
lowercase kernel digest. The launcher refuses to start if it cannot enable or
measure protection on a staged file.

The launcher binds each kernel measurement to the authenticated bytes at
startup. The kernel verifies file data when it is read or mapped. The
supervisor continues to check directory entries and metadata, but reads the
kernel measurements instead of rehashing each file during every pass. The
native runtime in JARs built with this version also enables kernel integrity
on newly extracted libraries before loading them. Earlier JARs need to be
rebuilt to gain that extraction behavior.

### Verify a release with multiple JARs

Create the inventory after packaging. Each filename must be unique within the release.

```sh
native-obfuscator manifest-release --artifact app.jar --artifact api.jar > release.json
native-obfuscator verify-release-manifest --manifest release.json --artifact app.jar --artifact api.jar
```

The check compares the exact set of basenames, file sizes, and SHA-256 hashes. To authenticate
the inventory, run `attest` on `release.json` and verify its signature with a separately trusted
public key before checking the JAR set.

## Optional JVM layout changes

Set `--jvm-layout-seed 42` (JSON `jvmLayoutSeed`) to reorder eligible private members and add a small
layout attribute to eligible original classes. The JVM ignores the namespaced attribute. Loader metadata,
generated runtime classes, and known loader entry points and Mixin references stay outside
the pass. Repeat the seed with `verify` and `apply` so they can reconstruct the expected layout.

Set `--jvm-integer-seed 42` (JSON `jvmIntegerSeed`) to encode integer and long literal loads in
eligible retained JVM method bodies. Method eligibility excludes initializers, native methods,
synthetic methods and annotated methods. Switch keys and field constants retain their original values
and encoding. Use the same seed for verification.

Set `--jvm-string-seed 42` (JSON `jvmStringSeed`) to mask eligible JVM string loads.
The generated decoder has a seeded name and restores an interned string when the instruction
runs. A key per literal site and a changing mask per UTF-16 code unit avoid repeating one XOR
key across an entire literal. On Java 11 or newer class files, eligible
`StringConcatFactory.makeConcatWithConstants` recipes and direct string arguments
also use the decoder. The JVM resolves and caches the decoded values when it
links the concatenation site. Field constants, annotation values, other bootstrap
arguments, constructors and class initializers stay outside the pass. Eligible Kotlin
interface bodies can use their own private decoder on Java 9 or newer
classfiles. Synthetic and bridge methods on those interfaces stay outside
the pass. The JAR contains everything needed to reverse the mask. Direct loads
add allocation and decoding work on each use. Keep secrets out of the
release and use the same tool version and seed for staged verification.

For a workflow without native code, run `native-obfuscator protect-jvm --input input.jar --output protected.jar --jvm-layout-seed 42`.
Select any combination of JVM seeds and an optional `--class-map`. This path needs a JDK and skips native
compilation. It applies the same debug metadata cleanup and keeps nested JAR compression. Run
`native-obfuscator verify-jvm --input input.jar --staged protected.jar --jvm-layout-seed 42` with the same
options to reconstruct the entries and detect missing, changed, or unexpected data.

Use the **high-noise JVM profile** with `--jvm-noise-seed 42` (JSON `jvmNoiseSeed`) to enable
all three passes together. It changes the layout and encoding of eligible bytecode while protecting
loader metadata and known loader classes. The report gives each pass's application count. Use the
same profile seed when you verify or promote the output.

Commands that write JARs with these passes or a class map print a compatibility warning
to stderr. Protect classes that use dynamic names with keep rules and run the protected
artifact under the intended loader before release.

Use `--jvm-keep keep.txt` (JSON `jvmKeep`) for classes referenced by reflection, runtime plugins,
or custom loader metadata. Put one slash-separated internal class name per line, using its final
name after any class map; the pre-remap name is accepted as well. Lines beginning with `#` are comments. This list applies to the optional
JVM passes. Use `--exclude` for JNI conversion and repeat the keep file when verifying the output.

Set `--jvm-private-method-seed 42` (JSON `jvmPrivateMethodSeed`) to rename eligible private
methods. The pass updates intra-class calls and supported lambda references. It skips classes
with JNI methods, nests, reflection lookups, Kotlin metadata, and unsupported bootstrap methods.
List classes that external tools discover by method name in the JVM keep file. The renamer can
run with the high-noise profile and uses the same verification options.

Set `--jvm-private-field-seed 42` (JSON `jvmPrivateFieldSeed`) to rename eligible private static
fields and update their JVM references. The same class checks apply. Instance fields, known
serialization fields, and fields with annotations or recognizable name references keep their names.

Set `--jvm-branch-seed 42` (JSON `jvmBranchSeed`) to invert eligible conditional branches and
exchange the primitive literal arms. This covers simple ternaries and matching direct returns.
The pass keeps the existing branch targets and stack effects. It runs before integer masking
and can be used with the high-noise profile.

Use `--jvm-all-seed 42` (JSON `jvmAllSeed`) to select every optional JVM pass in one build:
layout changes, integer and string masking, private method and static field renaming, and
branch inversion. Each pass still checks class eligibility. This profile accepts keep rules,
a class map, and a release watermark. Repeat the seed and other options during verification.

## Optional metadata decoys

Set `--metadata-decoy-seed 42` (JSON `metadataDecoySeed`) to give eligible classes
long, synthetic source filenames and add custom class attributes with up to
256 bytes of generated text and framing. The same seed also generates 128 inert
entries with long, unusual names and contents under `META-INF/`. Use `--metadata-decoy-count 384` (JSON
`metadataDecoyCount`) to choose 0 to 1,000 entries. Zero enables just the class
metadata. Identical inputs and settings reproduce the same decoys.

For unusual class names as well, generate a class map for eligible Java classes.

```sh
"$tool" generate-class-map --input mod.jar --include 'my/mod/internal/Kernel' \
  --seed 42 --style absurd > aliases.map
"$tool" protect-jvm --input mod.jar --output decorated.jar --class-map aliases.map \
  --metadata-decoy-seed 42 --metadata-decoy-count 384
```

With `protect` or `harden`, select native methods by their names after the class
map. Repeat the map, seed, and count on `verify-jvm`, `verify`, or `apply`.
Verification reconstructs the expected classes and resource bytes and rejects
missing, changed, or unexpected entries.

The mode runs after the usual debug cleanup and uses the JVM keep rules.
Loader entry points and Mixin classes keep the metadata they need. Existing
resources retain their paths and contents. Synthetic source filenames can appear
in stack traces. Use `audit-release --scan-paths` with your original package
paths and source filenames to check what still appears in the archive. Add
`--scan-native` for the native libraries. Repeat staging and verification with
the same tool version because the generated metadata format can change.

## Minecraft mods

Set `--application-profile minecraft` for a packaged mod. In shared JSON, use
`"application": {"profile": "minecraft"}` or the flat `applicationProfile`
key. Use the same profile for planning class maps, staging, verification,
and promotion. Add it to existing mod builds to keep loader-aware protection.

Every protection composes with the profile. Code virtualization, string and
payload encryption, the native anti-tamper seal, and the JVM bytecode
transforms all apply to the mod's own classes. Fabric and Quilt entrypoint
classes keep their name and still implement their entrypoint interface, but by
default their method bodies are virtualized too, so the init logic is protected
rather than shipped as readable bytecode; the registration call the tool inserts
at the head of each rewritten class's static initializer binds the native
methods before the loader can construct the class or call `onInitialize`. Pass
`--minecraft-keep-entrypoints` to keep entrypoint classes fully as bytecode.
Mixin classes, mixin plugins, language adapters, access transformers, and Forge
entrypoints stay as plain bytecode so the loader can instantiate them and the
Mixin processor can weave them; their annotations, members, and signatures are
preserved intact. See `examples/entrypoint-vm` for a runnable proof. The profile also
defaults `--unsupported` to `retain`, because a mod almost always contains
methods the numeric VM cannot take whole (modern `invokedynamic` string
concatenation, some lambda-metafactory shapes); those stay as bytecode instead
of failing the build, so a mod protects without extra flags. Pass
`--unsupported fail` to restore the strict default.

Two distribution guards fire under this profile. Anti-VM (`--native-anti-vm-seed`)
makes a protected method abort when it detects a virtual machine; Minecraft
servers almost always run on virtualized hosts and some players run the game in
a VM, so the build warns that anti-VM will refuse to run for legitimate users of
a publicly distributed mod. Drop the seed unless every target is bare metal;
anti-debug and anti-dump stay safe to keep. Separately, Fabric jar-in-jar
(`META-INF/jars`) and Forge JarJar (`META-INF/jarjar`) nested archives are
preserved byte-for-byte but their classes are not virtualized or obfuscated, so
the build lists any it finds and warns that code bundled there ships readable.
Keep only third-party dependencies in nested jars; move the mod's own logic into
the top-level jar to have it protected.

Give Native Obfuscator the mod in its production mappings. For Fabric Loom,
use the `remapJar` output. Select methods by their final names and use
`analyze` to see which classes the loader metadata keeps in Java.
`inspect-jar --application-profile minecraft` reports three distinct views:
`minecraftNativeKeeps` is the raw set of detected loader registrations and their
reasons (kept stable for existing clients); `minecraftClassKeeps` is the set of
class names the build preserves; and `minecraftEffectiveNativeExclusions` is the
subset that stays wholly excluded from JNI under the active policy. By default a
single Fabric or Quilt entrypoint appears in `minecraftNativeKeeps` and
`minecraftClassKeeps` but **not** in `minecraftEffectiveNativeExclusions`, because
its method bodies are converted while its class name is preserved — exactly what
the build does. Pass `--minecraft-keep-entrypoints` to `inspect-jar` to preview the
whole-class keep policy, which adds those entrypoints to the effective exclusions.
Forge roles stay in all three. Use `minecraftEffectiveNativeExclusions` to answer
"which classes stay entirely in Java?"; use `minecraftNativeKeeps` only for the raw
detected metadata.

The tool reads Fabric and Quilt entrypoints, language adapters, declared Mixin
configs, and access wideners. For Forge and NeoForge it checks annotated mod
classes, manifest core plugins and tweakers, access transformers, and Mixin
configs declared in the manifest or mod TOML. In-archive `@Mixin` targets keep
their Java bodies and local variable tables. Class maps also preserve types named
in selectors, refmaps, and access descriptors. Keep code referenced by dynamic
loader plugins, coremod scripts, or custom metadata with explicit exclusions.

The [Fabric 1.21.11 example](../examples/fabric/README.md) includes a `protectFabricJar` Gradle task and a bootstrap test that exercises the generated JNI code, a Mixin accessor, and an access widener. Place the protected JAR in your Fabric instance's `mods` directory.

Production bootstrap checks exercised Minecraft 1.21.11 with Fabric Loader 0.18.4,
Quilt Loader 0.30.2, Forge 61.2.5, and NeoForge 21.11.48 on Java 21.
Fabric and Quilt exercised JNI, a Mixin accessor, and an access widener.
Forge and NeoForge discovered and initialized the protected mod and matched its
original JNI and retained JVM fixture results. These checks stop before world
startup. Run your mod on its actual loader with its dependencies before releasing it.

## Rename internal class paths

Supply `--class-map path/to/classes.map` (JSON key `classMap`) to rename internal classes before JNI translation. Use one original and replacement JVM class name per line:

```text
app/internal/Kernel=q7/A8
app/internal/Kernel$Worker=q7/A8$C6
```

Use `native-obfuscator generate-class-map --input input.jar --include 'my/mod/Internal' --seed 42 > classes.map`
to generate a reproducible map for explicitly selected top level internal classes. Repeat `--include`
to select more owners. The generator keeps classes in their packages and checks the map against the
same compatibility rules used in protection. Choose classes whose callers ship with the JAR and
whose names are free of external reflection, serialization, and plugin dependencies.

To hide the original package path as well, generate a relocation map for an
internal package. A matching class selects its whole package, including
nested classes and `package-info` when present. The planner rejects packages
that contain a class reserved by loader metadata or a package-relative
resource. Review the map before using it.

```sh
"$tool" generate-class-map --input input.jar --include 'my/mod/internal/Kernel' \
  --seed 42 --style absurd --relocate-packages > classes.map
"$tool" protect-jvm --input input.jar --output protected.jar --class-map classes.map \
  --metadata-decoy-seed 42
printf '%s\n' 'my/mod/internal/' 'my.mod.internal.' > original-paths.txt
"$tool" audit-release --input protected.jar --rules original-paths.txt --scan-paths
```

The JVM can enumerate the replacement class names. The original paths can
still appear in resources, reflection strings, nested dependencies, or external
copies. Add exact literals for paths you need to check and keep the map out of
the distributed artifact.

Select methods by their new names, for example `--include 'q7/A8#mix(II)I'`. Use the same map for `analyze`, `protect`, `harden`, `verify`, and `apply`. Keep the map outside the release JAR.

The tool rewrites JAR entries, bytecode references, descriptors, generic signatures, and class metadata together. Nested classes must map under their new enclosing class name. Member, local, and anonymous class metadata stays intact. Select internal classes whose callers ship in the same JAR, and keep names used by reflection, serialization, other mods, or custom resources. Fabric metadata targets, manifest entrypoints, and service providers keep their names.

In multi-release JARs, rename internal classes within their existing packages.
A single mapping renames the base entry and each release-specific copy, and
references in other variants follow the mapping. For ordinary JARs and
single-release named modules, you can also relocate an entire internal package.
Map every class in the source package into one unused package. The tool updates
the package list in the module descriptor when present. Classes in exported or
explicitly opened module packages, module main classes, and types named in
`uses` or `provides` declarations keep their names. Relocation requires module
descriptors that use attributes the remapper can read. Use a Kotlin-aware external
remapper for Kotlin classes.

## Strip build metadata

`protect` and `harden` strip build metadata when packaging a JAR. Use `strip-metadata`
to apply the same cleanup to an unsigned loader or runtime as a standalone step.

```sh
native-obfuscator strip-metadata --input build.jar --output clean.jar
```

The cleanup strips source filenames, source maps, and line tables from class files and removes
known Gradle compiler cache entries. It preserves method parameter names for reflection
and local variable tables on declared Mixin classes for name-based injection. Classes with opaque
attributes keep their original constant pool and instruction offsets, so unused strings can remain
in those classes. Nested JARs and ordinary resources retain their original bytes and paths.
Class entry names and references follow JVM binary names. Use a class map to rename supported
internal classes and their paths.

Add `--class-map path/to/classes.map` when you have verified aliases for internal classes and packages.
The same remapping checks apply as in `protect`. Apply the map before native translation if it changes
any owners or descriptors used by JNI.

### Keep only file entries needed for distribution

Use `--strict-paths` on the unsigned input JAR before adding native code or
metadata decoys. It drops explicit ZIP directory entries and compacts class
constant pools after removing debug metadata. It also removes common build
provenance fields from the manifest, including `Build-Path` and `Built-By`.
It rejects opaque class
attributes and nested JARs or ZIPs, where cleanup cannot reliably inspect or
rewrite the original paths. This mode preserves real resources and JVM
metadata used for loading, reflection, and Mixin integration. Use it only if
your application can run without explicit directory entries.

```sh
"$tool" strip-metadata --input build.jar --output clean.jar --strict-paths \
  --class-map classes.map --path-rules original-paths.txt
```

With `--path-rules`, a match in a remaining entry name, class constant, known
text resource, or native library prevents the tool from writing the output.
List one exact literal per line. Include slash-separated package names,
dotted names, and original source filenames as appropriate. Use `clean.jar`
as the input to `protect` or `harden` and select methods by the new names.
Omit metadata decoys and padding when you want the smallest name surface.

## Native targets

| Platform | x64 | ARM64 |
| --- | --- | --- |
| Linux | `x86_64-linux` | `aarch64-linux` |
| Windows | `x86_64-windows` | `aarch64-windows` |
| macOS | `x86_64-macos` | `aarch64-macos` |

A default build targets the host OS and the architecture of the JVM running the CLI. On macOS, the host build uses the C compiler and SDK from Xcode or the Command Line Tools. The resulting libraries target macOS 11 or later. Set `CC` to use another compatible compiler. Use [Zig 0.15.2](https://ziglang.org/download/) for Windows builds and cross-compilation. `--target all` builds all six libraries. Repeat `--target` to select a smaller set. An explicit `--zig` overrides
`NATIVE_OBFUSCATOR_ZIG`. When a build needs Zig and neither is set, the CLI checks
`PATH`.

For a Zig build targeting macOS with `--analysis-resistance` enabled, install LLVM's `ld64.lld` and make it available on `PATH` or set `LD64_LLD` to its executable path. The linker preserves the executable sections and read-only binding data checked during staging and verification.

Use `--managed-zig DIR` (`native.managedZig`) to install and reuse the pinned
host compiler from a cache you control. The first install uses `curl` and `tar`.
It checks the exact archive size and SHA-256 before extraction. POSIX cache
directories require mode `0700`. Use `install-zig --cache-directory DIR`
to install explicitly, or supply `--archive PATH` to that command to install
the same pinned release without a network connection. `--zig` and `--managed-zig`
are mutually exclusive.

```sh
"$tool" protect --input input.jar --output protected.jar \
  --include 'my/mod/Math#mix(II)I' --target all --zig /path/to/zig
```

Packaged Linux and macOS libraries omit local symbols. Windows builds suppress PDB references. The loader selects the library for the current OS and JVM architecture and checks its checksum. For example, an x64 JVM running through Rosetta loads the x64 macOS library. JNI registration names and descriptors are stored with the Java-side registration data. They remain visible in the JAR's Java declarations. End users need a compatible JVM. On Java 25, enable native access with `--enable-native-access=ALL-UNNAMED` for classpath launches or name the module containing the loader for modular launches.

To build the combined JAR and a JAR for each target in one invocation, use
`protect --output-directory NEW_DIR` (`files.outputDirectory` in JSON).

```sh
"$tool" protect --input input.jar --output-directory distribution \
  --include 'my/mod/Math#mix(II)I' --target all --zig /path/to/zig
```

The destination must be new and its parent must already exist. The tool compiles
each target once, validates the combined archive, and publishes the directory
after writing `combined.jar` and the `<target>.jar` variants. For a WAR, the
files use `.war` instead. The final JSON record lists their paths. Use either
`--output` or `--output-directory`.

`split-native --input protected.jar --output-directory NEW_DIR` produces a JAR
for each packaged target without recompiling. It checks checksums and native
registration bindings before publishing the new directory. Each result keeps
the selected library's original bytes and layout. Use an unsigned build as input,
verify each result with its target and original build settings, and sign the
derived releases separately.

Use `extract-native --input protected.jar --output-directory NEW_DIR` to
export the validated libraries from an unsigned protected JAR. It handles
both native layouts and reports the output path for each target. Each library
keeps its original name under a target directory, for example
`NEW_DIR/aarch64-linux/libprotected.so`.

After processing a library with an external tool, use `repack-native --input
protected.jar --output repacked.jar --library TARGET=PATH` to substitute it.
Repeat `--library` for multiple targets. The replacement must keep the
expected target format and registration bindings. Verify the repacked artifact
with the original build settings, then sign the final JAR.

## LLVM obfuscation

Build the [LLVM pass plugin](../llvm/README.md) with the same LLVM version as `clang` and `opt`. The `compatibility` profile builds JNI code with standard optimization. `balanced` adds arithmetic substitutions. `aggressive` adds mixed Boolean-arithmetic substitutions and equivalent conditional paths. `maximum` increases the mixing budget and also flattens eligible functions into a shared dispatcher with seeded state labels. The build verifies IR after each LLVM pass and compares the final executable sections with a matching baseline.

Successful LLVM builds include `llvmPipeline` and a `targets` array in the JSON output. Each target reports the packaged library and executable code sizes, the linked comparison with its baseline, and the plugin's pass counts with rejection reasons. The counts measure IR rewrites. The linked comparison shows whether the executable sections changed across the pipeline.

```sh
"$tool" protect --input input.jar --output protected.jar \
  --include 'my/mod/Math#mix(II)I' \
  --clang /path/to/clang --llvm-opt /path/to/opt --llvm-plugin /path/to/NativeEncode.so \
  --profile balanced --seed 42 --max-growth 25
```

Repeat `--llvm-include` and `--llvm-exclude` with `owner#name(descriptor)` globs to limit preset LLVM passes to particular converted methods. With exclusions alone, all other converted methods remain in scope. Methods outside the LLVM scope still compile to JNI. For an explicit `--llvm-passes` pipeline, use the plugin's own function selectors; a `functions-file=NAME>` selector names a list in the working directory, and the CLI copies it into the build workspace before `opt` runs. JSON configs use arrays under `"llvm-include"` and `"llvm-exclude"`.

The Clang frontend optimizes IR before running the selected passes. The backend
uses optimized machine code generation and skips a second IR optimization
pipeline. The comparison link uses the same backend settings as the protected link.

`--require-llvm-change` fails the build if any target's final executable
sections match the linked baseline byte for byte. In grouped configuration use
`llvm.requireLlvmChange`. This gate measures aggregate executable changes.
Use per-function LLVM reports to inspect which methods the passes selected.
On Linux targets, add `--report-native-sizes` to report each selected method's
linked size and byte hash before and after the pipeline. Changes can include
layout and relocation effects. The report identifies unchanged method bodies
and does not estimate the effort needed to reconstruct them.

`--max-growth` caps executable code growth relative to the LLVM baseline. `--max-native-bytes` caps each packaged native library, including its headers and non-executable sections. `--native-timeout-seconds` sets the timeout for each compiler, linker, or LLVM process. The default is 180 seconds. A violated limit fails the build before it replaces the output. For repeatable comparisons of build time, runtime, memory, and conversion coverage, see the [benchmark runner](../benchmarks/README.md).

`--native-retries 1` or `2` retries a target build after a tool process times out.
Each attempt uses fresh output files. An ordinary compiler error, startup
failure, or size limit stops the build. The default is zero retries. The
grouped JSON key is `native.retries`.

## Verify your build

Set `JAVA_HOME` and `JAVA_RELEASE` to the matching JDK and run the arithmetic differential test. To run the Kotlin fixture, also set `GRADLE_HOME` to Gradle 9.3.1.

```sh
bash src/test/integration.sh "$tool"
bash src/test/kotlin/verify.sh "$tool"
```

See the [coverage and compatibility limits](native-coverage.md), [verification report](verification.md), and [bundled dependency inventory](dependencies.md).
