# Changelog

## Unreleased

- Seal the VM program decryptor into the anti-tamper hash (real anti-devirtualization). The main
  attack on a code-virtualization VM is to patch the interpreter's decrypt routine to log the
  decrypted instruction stream and recover the original bytecode. The ChaCha keystream core
  (`chacha_block`, with `chacha_rotate`/`chacha_quarter` forced inline so the whole round function
  folds into it) and the VM-program chunk decryptor (`vm_program_chunk`) now carry a new `NDBG_CODE`
  attribute placing them in the same `ndbgcode` section the post-link seal hashes and the runtime
  `NAME_integrity`/key-fold recompute. A patch to any of those bytes changes the baked hash, so the
  folded `vm_cipher` key no longer cancels and the VM program decrypts to garbage — the patched
  decryptor dumps noise, not plaintext. This is correctness-safe by construction: the attributes do
  not change computed results, and the seal hashes the actual section bytes at both bake time and run
  time, so a clean build always cancels to the real key (the ChaCha core is pure arithmetic with no
  load-time relocations, so its disk and in-memory bytes match). Active only when the key is already
  bound (anti-debug + lazy-decrypt, or + string masking); `NDBG_CODE` is a no-op otherwise, so an
  unbound build is byte-for-byte unchanged. `noinline` keeps the executed bytes in the sealed
  out-of-line copy. No `TamperSeal` change was needed — it already hashes the whole section, so the
  newly-placed functions are covered automatically.
- Raise and vary the phantom (decoy) dispatch-handler density in the invocation-shuffled VM from
  2-4 to 3-8 per method (still capped by available spare opcode tags). Phantoms never carry a real
  program tag, so a larger decoy set only raises the cost of telling live handlers from dead ones;
  real dispatch is unaffected by construction.
- Mutate the rotate-dispatch handler table by 1 or 2 transpositions per trigger (the count taken
  from the per-call random state) instead of always exactly one, on top of the already runtime-varying
  swap interval. Neither the cadence nor the amount of mutation is now a fixed fingerprint. Each
  transposition is the identical invariant-preserving swap (it swaps two distinct slots in the target
  and tag tables and repairs the tag->slot map for both), so composing one or two still leaves every
  tag resolving to its own handler.
- Broaden the interleaved VM decoy predicates and bodies (predicate shapes 6->10, body shapes 4->8,
  with a fourth derived constant). Each still reads and writes only the isolated, write-only
  `vm_decoy` sink the method result never reads, so every shape is inert by construction; the wider
  shape set makes the decoy class harder to filter by a single signature.
- LLVM obfuscation passes reviewed for depth. The existing passes are already strong (a full MBA
  table for add/sub/mul/and/or/xor/shifts in `native-mix`, modular-inverse encoding, two-path
  diversification, comparison/select/switch rewrites, intrinsic lowering, and real control-flow
  flattening via a shared switch dispatcher with RegToMem demotion, seeded block permutation,
  XOR-masked labels and a 1-4 way partitioned router). The one genuine gap versus the competitor's
  "computed-jump" claim is that the dispatcher is `switch`-based rather than an `indirectbr` /
  `blockaddress` computed goto, which is harder for an optimizer or decompiler to recover. No code
  was changed: writing unverified `indirectbr` lowering into a shipping obfuscator whose differential
  verifier suite cannot be run in this environment (no LLVM/clang toolchain) risks silently
  miscompiling customer binaries. An implementation-ready design is recorded for a toolchained build:
  add an opt-in `jumps=indirect` option to `native-dispatch`, build a `blockaddress` table ordered by
  decoded label and lower the single-router path to `CreateIndirectBr`, re-audit the address-taken
  safety checks (`indirectbr` forces its targets address-taken, which the diversify/dispatch
  eligibility checks currently treat as unsafe), ensure dispatch runs last, handle or reject the
  partitioned path, and re-run the full differential suite on LLVM 22 and 23.
- These VM/seal changes were **not** build-tested as generated C (no C/LLVM toolchain here); the Java
  generator compiles (`gradle compileJava`). Run the VM exact-match suite (stack/register/dual),
  the anti-debug/anti-vm/anti-dump/chacha/native-coverage suites and the six-target differential
  before relying on them. The VM-decryptor sealing in particular should be checked by confirming a
  clean build still decrypts correctly in every mode (a fold mistake would fail the VM exact-match
  suite loudly) and, ideally, that a one-byte patch of `chacha_block` in the linked library makes a
  virtualized method produce wrong output.
- Detect a Java-level attacker in the anti-debug enforcer (`--native-anti-debug-seed`), not only a
  native one. A cracker studying JNI-protected bytecode is at least as likely to attach a JVMTI
  agent or a JDWP debugger as a native debugger, which none of the existing `ptrace`/PEB/`sysctl`
  probes see. A new per-platform check scans the launch command line and the `JAVA_TOOL_OPTIONS`,
  `_JAVA_OPTIONS` and `JDK_JAVA_OPTIONS` variables HotSpot also honors for `-javaagent`,
  `-agentlib`, `-agentpath` and `-Xrunjdwp`, and folds into the shared `NAME_probe` OR-chain so it
  rides the same entry guard, background monitor, integrity seal and key-fold as every other probe.
  Linux reads `/proc/self/cmdline` and `/proc/self/environ` with raw syscalls, using a new
  length-bounded substring search (`NAME_find_n`) because those files pack several NUL-terminated
  fields back to back; Windows uses `GetCommandLineA`/`GetEnvironmentVariableA`; macOS reads its own
  `argv`/`environ` via `_NSGetArgv`/`_NSGetEnviron` (through `<crt_externs.h>`) rather than linking
  the `environ` symbol a bundle should not. Closes the "agent detection" half of the JVMTP
  active-runtime-checks comparison.
- Add a JNI anti-hook check to the anti-debug method-entry guard. Frida's Java bridge and similar
  tools intercept the native/Java boundary by overwriting entries in the `JNINativeInterface_` table
  `*env` points at. The guard now takes a handful of representative entries by name (`FindClass`,
  `GetMethodID`, `NewObject`, and others — so it needs no struct-layout or JNI-version knowledge) and
  checks each resolves into a real loaded module (`dladdr` on Linux/macOS, `GetModuleHandleEx` on
  Windows) rather than an anonymous or heap-allocated trampoline. It runs only at the entry guard,
  since a `JNIEnv` is valid only on the thread that obtained it (the monitor thread owns none), so
  `NAME_enforce` now takes the `JNIEnv *env` the guard already has in scope and the forward
  declaration and emitted call changed to match. It proves the pointer lands in some mapped module,
  not that the module is the genuine JVM — a hook packaged as its own named module still passes, the
  accepted limit matching the file's other checks. On Linux this links `dladdr`, so the native link
  adds `-ldl` when anti-debug is on (a no-op stub on glibc ≥ 2.34, required below it). Closes the
  "JNI anti-hook" half of the comparison.
- Delay the anti-debug termination by a short, run-varying interval (the vendor's "delayed
  response"). The enforcer and monitor terminated the instant a check tripped, so a cracker watching
  for an immediate exit could bisect which check fired. Termination now first sleeps roughly
  20–420 ms, derived from a monotonic clock reading XORed with the baked integrity constant, so it
  varies run to run without depending on anything an attacker controls and is bounded so a clean
  process is never kept waiting. Reuses the clock and sleep calls already present; no new dependency
  or flag.
- Extend anti-VM detection (`--native-anti-vm-seed`) across architectures and platforms. The score
  previously came from x86-only CPUID/timing plus a Linux DMI/device-node scan, blind on arm64 and
  on Windows/macOS firmware. Added, all feeding the same conservative score and the same
  gated/sealed path: Linux `/sys/hypervisor/type` (Xen, any arch) and virtual-NIC MAC-OUI matching
  over a fixed interface list (VMware, VirtualBox, QEMU/KVM, Xen, Parallels) — the two signals that
  now cover an arm64 KVM/QEMU guest with no DMI; a Windows SMBIOS firmware-table scan
  (`GetSystemFirmwareTable`, x64 and ARM64) for the same vendor strings via `NAME_find_n`; and a
  macOS `hw.model`/CPU-brand `sysctlbyname` scan (covers Apple Silicon, which has no CPUID). A new
  `NAME_starts` prefix helper backs the MAC match.
- Extend anti-dump hardening (`--native-anti-dump-seed`). Beyond the existing core-dump denial and
  in-memory header scrub: on Linux the sealed detector section is marked `MADV_DONTDUMP` (excluded
  from any dump that bypasses `RLIMIT_CORE`, e.g. a widened `coredump_filter` or a live snapshot) and
  `MADV_DONTFORK` (kept out of a child, closing the fork-then-dump trick), reusing the same section
  lookup the integrity check trusts; on Windows the error-reporting "stopped working" dialog is
  suppressed (`SetErrorMode`) so a fault offers no "Debug" button or automatic minidump (process
  error-mode state, not an exception handler, so it does not disturb the host JVM's SEH/VEH use).
- Vary the stride of the VM dispatch-table mutation (`--native-vm-rotate-dispatch`). The table
  already swapped two handler slots in the computed-goto dispatcher during execution, but on a fixed
  period (every 16th dispatch) — a constant cadence a dynamic reader could lock onto. The interval
  between swaps is now re-derived from the per-call random state at each swap (a value in roughly
  9–40), so the table mutates on a moving stride. Only the cadence changed; the swap still fixes up
  the tag-to-slot indirection, so a tag always resolves to its own handler. The comparison's
  "dispatch tables that change during execution" row and its stale "runtime handler mutation … not
  implemented" note are corrected to match.
- Verification note: these six changes were **not** build-verified or test-run in the authoring
  environment, which has no C/LLVM toolchain (installing one was blocked). They were written by
  review against the file's existing idioms and the generated-C conventions. Before relying on them,
  run the anti-debug, anti-vm, anti-dump, VM exact-match, chacha and native-coverage suites and the
  six-target differential on a machine with the Zig/Clang toolchain. General junk-instruction
  insertion into the VM program stream was considered and deliberately not attempted here: it needs a
  new opcode in an ordinal-sensitive enum and changes to the stack/register depth bookkeeping that
  cannot be validated without compiling, an unacceptable silent-miscompile risk in this environment.
- Obfuscate the divisor zero-test in the virtualized division and remainder handlers. The handlers
  guarded division with a plain `if (right == 0)`, the one recognizable comparison left among the
  MBA-obfuscated arithmetic handlers and a clean landmark that let an analyst locate and identify
  them at a glance. The test now runs through the sign bit of `right | -right` (set for every value
  but zero), barriered so the native compiler cannot fold it back to a relational operator, using
  unsigned negation so it stays exact and defined for every operand including `INT64_MIN`. Applied to
  all three emitters (stack int, stack long, register int and long). Verified: the exception suite
  confirms division by zero still throws `ArithmeticException`, the exact-match VM suite matches the
  JVM across all three modes, the emitted C carries no plain `right == 0`, and the six targets and
  the broad differential pass.
- Strengthen the interleaved VM decoy predicates. They were constant opaque predicates built from
  textbook always-false parity identities (`n*(n+1) & 1`, `n ^ n`, products of consecutive
  integers), on a barriered constant -- the exact shape a deobfuscator or SMT solver folds to a dead
  branch on sight. Each predicate now reads the running decoy state (`vm_decoy`), which starts at
  zero and changes as earlier decoys fire, so the branch genuinely varies at run time and does not
  present as a constant predicate. The decoy sink stays isolated and write-only, so either branch
  outcome is behaviour-preserving; the exact-match VM suite confirms output is unchanged across all
  three modes, with and without rotated dispatch.
- Decouple the anti-dump VM program key binding from string masking. The binding previously
  activated only when `--native-string-seed` was set alongside `--native-anti-debug-seed` and
  `--native-vm-lazy-decrypt`, because it piggybacked on the string key-fold path. It now activates
  whenever anti-debug and the lazy-decrypt VM are both on: the key-fold accessor is emitted for the
  VM as well as for strings, and the VM program key material is placed in the sealed section (which
  the VM support now defines when string masking is off). An anti-dump build no longer has to also
  encrypt strings to protect the virtualized program. Verified: all four flag combinations
  (anti-debug and string masking each on or off, with the lazy-decrypt VM) run with matching output;
  the strings-off binding places `vm_cipher` in the sealed section, folds the code hash, and emits no
  string key material; and the anti-debug (string and VM bindings), VM, native-strings, chacha and
  native-coverage suites, the six targets and the broad differential pass.
- Add phantom dispatch handlers to the invocation-shuffled VM (`--native-vm-rotate-dispatch`).
  Each method now emits a seed-determined handful of decoy handlers for opcodes it does not use.
  They get real labels, join the computed-goto dispatch table and ride the per-call handler
  shuffle exactly like live handlers, but no program row ever carries their tag, so a static
  reader (or a decompiler) cannot tell which handlers are live without tracing execution. The
  change is safe by construction: the shuffle moves each handler's target, tag and slot together,
  so every real tag always resolves to its own handler regardless of the decoys, and the decoys
  are unreachable because their tags are the complement of the program's tags. It applies only to
  rotate-dispatch builds and leaves the fixed dispatch unchanged. Verified: the VM suites (which
  run under rotate-dispatch) match the JVM across all three modes with phantoms active, an
  end-to-end check matches across modes and seeds, the generated C carries the decoy handlers in
  the table, and native-coverage, the native-build size budgets, the six targets and the broad
  differential pass.
- Obfuscate the virtualized floating-point comparisons (`fcmpl`, `fcmpg`, `dcmpl`, `dcmpg`,
  `--native-vm-seed`). The handler emitted a readable `a < b ? -1 : a > b ? 1 : a == b ? 0 : ...`
  ladder that names the three-way compare and its unordered fallback directly. The ordered
  result is now the barriered difference of the greater-than and less-than predicates
  (`vm_bar_i((jint)(a > b) - (jint)(a < b))`), which is `-1`, `1` or `0` for every ordered pair
  and `0` for `+0` vs `-0`; a NaN on either side is detected by self-inequality and overrides to
  the unordered fallback. This keeps the exact IEEE semantics — including NaN ordering and signed
  zero — without any sign-bit reinterpretation that would mishandle them, completing the
  comparison hiding alongside the integer and long work. Verified: an exhaustive end-to-end check
  over the full matrix of NaN, signalling NaN, `+0`/`-0`, denormals, `MIN`/`MAX` and both
  infinities matches the JVM across all three modes and multiple seeds; the VM suites,
  native-coverage, the six targets and the broad differential pass.
- Route the virtualized widening and truncating conversions (`i2l`, `l2i`, `--native-vm-seed`)
  through the same optimization barrier the other conversion and negate handlers already use, so
  the sign-extend and truncation materialize as distinct operations instead of folding into
  adjacent code. The transforms stay exact (the barrier is an identity); verified end-to-end over
  `Long`/`int` edge values across all three modes and seeds alongside the VM suites.
- Obfuscate the virtualized integer narrowing conversions (`i2b`, `i2c`, `i2s`,
  `--native-vm-seed`). The handlers emitted a readable `narrow_i(...)` helper call or a plain
  `& 65535` / `& 255` mask. They now shift the low byte or half-word to the top of the word
  and back through an optimization barrier (`sar_i(vm_bar_i(x << 24), 24)` and the half-word
  and zero-extending variants), which is the exact sign- or zero-extended value but which
  clang cannot fold back to a recognizable `and`/`movsx`. The result cast on byte, char, and
  short returns uses the same forms. The shared `narrow_i` helper on the ordinary JNI path is
  unchanged. Verified: the VM suites exercise `i2b`/`i2c`/`i2s` and byte/char/short returns
  across the sign and zero-extension boundaries (`Integer.MIN_VALUE`, `-32769`, `-1`, values
  above `127`, `32767` and `65535`) in all three modes, and an end-to-end check matches the
  JVM across modes and seeds; native-coverage, the six targets and the broad differential pass.
- Bind the virtualized VM program key to the anti-tamper hash (anti-dump). When anti-debug
  and string masking are both on, the per-method ChaCha key material (`vm_cipher`) now lives
  in the `ndbgsk` section the post-link seal folds the integrity hash into, and the program
  decrypter XORs the shared anti-debug fold accessor back into the eight key words — exactly
  as the string decrypter already does. An intact build cancels to the real key; a patched
  or dumped library has a different detector-code hash, so the folds no longer cancel and the
  VM program decrypts to garbage. The binding is a no-op (plain key, unchanged output) when
  anti-debug or string masking is off. Verified: the VM suites, native-coverage, anti-debug
  and metadata-decoys (staged tamper) suites, and the broad differential all pass; a bound
  build decrypts correctly across five seeds (which can only happen if the seal folded the
  key and the runtime folded it back); a binding-off build and the twelve-seed end-to-end are
  byte-for-byte unchanged; and all six targets cross-compile with the binding on.
- Obfuscate the virtualized long comparison (`lcmp`, `--native-vm-seed`): the handler
  emitted `bits_j(left) > bits_j(right)` and `< ` directly. It is now computed from two
  barriered 128-bit sign bits that encode the greater-than and less-than results, so the
  operators do not appear; widening to 128 bits keeps the subtraction exact for every
  int64 input. (Float and double comparisons are left as-is to preserve their NaN
  ordering semantics.) Verified across the VM suites, native-coverage, an `lcmp` fixture
  at `Long.MIN_VALUE`/`Long.MAX_VALUE` boundaries across all three modes and four seeds,
  and all six targets.
- Obfuscate the virtualized integer branch comparisons (`--native-vm-seed`): the branch
  handlers emitted their relational operators (`<`, `<=`, `==`, ...) in the clear. Each
  comparison is now computed from the sign bit of a barriered 64-bit signed difference of
  the operands, so the operator no longer appears and the compiler cannot fold it back.
  Sign-extending to 64 bits means the subtraction never overflows, so the transform is
  exact for every input, boundary values included. Verified across the VM suites,
  native-coverage, a fixture exercising all six comparisons (and the compare-to-zero
  forms) at `INT_MIN`/`INT_MAX` boundaries across all three modes and five seeds, the
  twelve-seed end-to-end, and all six targets.
- Mask the virtualized exception tables (`--native-vm-seed`): the handler target program
  counters, the per-instruction try-region map and the caught-type matcher were emitted in
  the clear, exposing the try/catch control-flow structure and which exception types each
  region handles. Each is now stored xored with a per-method keystream and decrypted in the
  exception dispatcher from the runtime program counter, table offset and route index; the
  region map is emitted densely so a masked zero still reads as "no handler". Verified
  across the VM suites (including the exception suite and nested/rethrow fixtures),
  native-coverage, a virtualizable multi-catch fixture across all three modes and four
  seeds, and all six targets.
- Mask the virtualized switch tables (`--native-vm-seed`): the case keys, case targets
  and per-table fallback targets are no longer emitted in the clear, so a virtualized
  `tableswitch`/`lookupswitch` stops exposing the values it compares and its control-flow
  structure. Each is stored xored with a per-method keystream and decrypted in the
  dispatcher from the runtime row/table index; the binary search still orders by the
  decrypted keys. Verified across the VM suites, native-coverage, a dense and sparse
  switch fixture across all three modes and four seeds, and all six targets.
- Mask the virtualized long and double constant pool (`--native-vm-seed`): the 64-bit
  constant pool was emitted in the clear, so every `long`/`double` literal a virtualized
  method used was readable in the binary. Each slot is now stored xored with a per-method
  keystream value and decrypted at the load handlers from the runtime slot index, which
  the native compiler cannot fold. Verified across the VM suites, native-coverage, a
  long/double-constant fixture across five seeds in dual mode, and all six targets.
- Give the MBA handler rewrites varying depth (`--native-vm-seed`): about half of the
  `&`/`|`/`^` leaf terms are expanded one identity level deeper (for example `a & b`
  becomes `(a | b) - (a ^ b)`), chosen from the key, so a handler is no longer a single
  recognizable MBA layer. Both layers are exact and barriered; verified across the VM
  suites, twelve-seed end-to-end and all six targets.
- Deepen the virtualized-handler obfuscation further (`--native-vm-seed`): the increment
  handler now uses the same exact MBA add identity in both VMs, the multiply and shift
  wrappers gained two more forms (four in all, including the double complement `~(~x)`),
  and the decoy sinks are spread over eight volatile slots so they no longer collapse to
  one tell-tale symbol. Exact and verified across the VM suites, native-coverage and all
  six targets.
- Broaden the virtualized-handler obfuscation (`--native-vm-seed`) to the negate,
  multiply and shift handlers in both VMs. Negate becomes `~x + 1`, and multiply and
  the shifts are wrapped in a per-method barriered involution (`(x ^ K) ^ K` or
  `(x + K) - K`), so the handlers that have no cheap MBA identity also stop reading as
  their operators. Exact and verified across the VM suites and all six targets.
- Rework the virtualized-method decoys (`--native-vm-seed`) from one fixed guard per
  method into a seed-driven family of opaque predicates interleaved through the
  handlers. Each predicate is false for every input (consecutive integers multiply to
  an even number, four consecutive to a multiple of eight, a value xored with itself
  is zero -- all exact under 32-bit wraparound) but reads two or more independent
  `asm volatile` barriers that are equal only at run time, so the native compiler keeps
  the branch instead of proving it dead. Shape, constants and dead body are all drawn
  from the key, and a decoy is attached to roughly one in three handlers as well as the
  method entry, so no two decoys share a signature and the class cannot be filtered by
  one pattern or sink. Decoys placed inside the dispatch loop also fold the live `sp` and
  `pc` into their dead bodies, so they read like real handler work. Verified to survive
  `-O2` on all six targets and to leave the VM output unchanged across the suites.
- Harden the code-virtualization handlers (`--native-vm-seed`) with mixed
  boolean-arithmetic (MBA) rewriting. Each add, subtract and and/or/xor handler, in
  both the stack and register VMs, is emitted as an MBA identity that is exact over
  fixed-width two's-complement integers but no longer reads as its operator (for
  example `a + b` becomes `(a ^ b) + 2*(a & b)`), with one of three exact forms per
  operator chosen per method from the seed so every build differs. Each intermediate passes through an inline
  `asm volatile` barrier so the native compiler cannot fold the identity back:
  verified at `-O2` that an add stays `eor`/`and`/`add` instead of a single `add`.
  Semantics are unchanged — the stack, register and dual VM numeric, array,
  exception and member suites pass, native-coverage compares 360 outcomes clean, and
  all six targets cross-compile.

- Harden the anti-debug detection with two less-generic vectors that the usermode
  anti-anti-debug hooks (ScyllaHide and the like) do not address, since they fake the
  OS's answers about a debugger rather than its effect on the target. A timing vector
  times a tiny deterministic block: under single-step or heavy instrumentation every
  instruction traps, so the minimum over several runs balloons past a high floor,
  while taking the minimum filters scheduler preemption so a clean (even loaded)
  process never trips it (`CLOCK_MONOTONIC` on Linux and macOS, `QueryPerformanceCounter`
  on Windows). On Linux a personality check catches the common "disable ASLR to debug"
  setup (gdb and `setarch -R` run the target with `ADDR_NO_RANDOMIZE`). Both run through
  the existing probe on every platform, so they share the termination path, the monitor
  thread, the entry-window self-scan and the post-link integrity seal; no new flag, they
  come with the anti-debug seed.
- Add `--native-anti-dump-seed` to harden the protected native library against
  memory dumping. It extends the anti-debug enforcer (and requires
  `--native-anti-debug-seed`), running once at start-up through the shared, sealed,
  self-scanned code path, so a static patch of the routine is caught by the
  integrity check. It layers three defences. It denies acquisition: core dumps are
  disabled (`RLIMIT_CORE`, plus the `PR_SET_DUMPABLE` clear anti-debug already
  applies, which also blocks `/proc/self/mem` and `process_vm_readv` for non-root;
  ptrace-based dumps are already caught by the tracer check). It spoils
  reconstruction: the runtime-unused fields of the in-memory ELF header — the
  section-header table and `e_ident` padding (on Windows the DOS stub, preserving
  `e_lfanew`) — are scrambled, so a carved dump has no section map to rebuild from,
  which is the step the dump-repair tools (Scylla, PE-sieve) depend on and never do
  perfectly. And the payload a dump would recover is already native, virtualized and
  string-encrypted, which per published analysis is never restored to its original
  form. The ELF scramble restores the segment's exact original protection and only
  touches a non-executable header page, so it never drops execute permission on
  code; it is skipped where the header shares a page with code. macOS denies the
  core dump only, since its Mach-O header is read-only and ad-hoc-signed. The x86/PE
  and macOS paths are cross-compiled and statically verified on a Linux host; the
  no-crash clean run and the header scramble itself are verified on aarch64 Linux.
- Add `--native-anti-vm-seed` to abort when the protected program runs inside a
  virtual machine or sandbox. It extends the anti-debug enforcer (and requires
  `--native-anti-debug-seed`), so the detectors share its kill path, background
  monitor, entry-window self-scan, post-link integrity seal and ChaCha key-fold:
  a static patch of a VM detector is caught by the integrity check and garbles
  string decryption, not merely a branch an attacker can neutralise. Detection
  combines independent signals into a conservative weighted score, so a clean
  bare-metal host scores 0 and is never aborted. On x86-64 it reads the CPUID
  hypervisor-present bit, the hypervisor vendor leaf (VMware, KVM, VirtualBox, Xen,
  Hyper-V, QEMU/TCG, bhyve, Parallels), the CPU brand string, and — the centrepiece
  — CPUID VM-exit timing: CPUID always traps under hardware virtualization, so its
  latency dwarfs a non-trapping RDTSC baseline. That timing signal is the one the
  VM-hiding tools (VBoxHardenedLoader, VMwareCloak) state they cannot scrub, since
  they spoof static artifacts and not instruction latency. On Linux (any
  architecture) it also reads the `/sys/class/dmi/id` vendor strings and guest-tool
  device nodes through raw syscalls. The timing test compares minima (a floor plus
  a large multiple of the measurement overhead) to stay hardware-portable and avoid
  false positives on a slow bare-metal core. Anti-VM is aggressive by nature — it
  also aborts in legitimate VMs and most cloud hosts — so it is opt-in and separate
  from anti-debug. The x86 timing threshold may need per-hardware calibration; the
  x86 and non-Linux paths are cross-compiled and statically verified on a Linux
  host, the no-false-positive bare-metal run is verified on aarch64, and the x86
  timing path should be validated on the real target before you rely on it.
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
- Resist a static on-disk patch of the anti-debug detectors on Linux (ELF) and
  Windows (PE). The detector functions are compiled into a dedicated section whose
  FNV-1a hash is baked into the stripped library after linking; the runtime locates
  the loaded section per format (Linux `__start`/`__stop` symbols, a Windows
  `__ImageBase` header walk, macOS `getsectiondata`), recomputes the hash and
  terminates on a mismatch, so neutralising a detector on disk (for example forcing
  it to report "no debugger") is caught. The detector code carries no load-time
  relocations on either format, so its bytes match on disk and in memory. Enabled
  with the anti-debug seed, no new flag, and fails open on a clean build or where
  the section cannot be located. macOS is wired but currently inert — its linker
  folds the named code section into `__text`, and arm64 dylibs are ad-hoc-signed
  (which the post-link seal must not invalidate) — so macOS keeps the in-memory
  self-scan only. (Windows and macOS are compiled and statically verified on a
  Linux host; validate the sealed output on real Windows/macOS before relying on it.)
- Fold the anti-debug code hash into the ChaCha string key on Linux and Windows when
  both `--native-anti-debug-seed` and `--native-string-seed` are set. The post-link
  seal XORs the detector-section hash into the key material; the decoder folds the
  same hash back in at run time, so an intact build recovers the real key and a
  patched detector decrypts strings and the JNI registration table to garbage.
  Unlike the integrity check, there is no stored expected hash to update, so this
  cannot be bypassed by patching out a branch — only by reconstructing the key
  binding from the original library. The 64-bit hash uses `uint64_t`, not
  `unsigned long` (which is 32-bit on Windows). The seal is a hard build error if
  the sections are malformed, since a skipped fold would ship broken strings; a
  build whose named sections the linker folded away, or a code-signed Mach-O, is
  reported and left to the in-memory scan.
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
