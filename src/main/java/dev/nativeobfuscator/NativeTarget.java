package dev.nativeobfuscator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Pattern;

enum NativeTarget {
    LINUX_X64("x86_64-linux", "x86_64-linux-gnu.2.28", "libprotected.so"),
    LINUX_ARM64("aarch64-linux", "aarch64-linux-gnu.2.28", "libprotected.so"),
    WINDOWS_X64("x86_64-windows", "x86_64-windows-gnu", "protected.dll"),
    WINDOWS_ARM64("aarch64-windows", "aarch64-windows-gnu", "protected.dll"),
    MACOS_X64("x86_64-macos", "x86_64-macos.11.0", "libprotected.dylib"),
    MACOS_ARM64("aarch64-macos", "aarch64-macos.11.0", "libprotected.dylib");

    private static final String MACOS_MINIMUM = "11.0";
    private static final Pattern ZIG_LIB_DIR = Pattern.compile("(?m)^\\h*\\.lib_dir\\h*=\\h*\"([^\\r\\n]*)\",\\h*$");
    private static final Pattern ZIG_PATH_ESCAPE = Pattern.compile("\\\\(?:x([0-9a-fA-F]{2})|([\\\\\"nrt]))");
    private static final Pattern TRANSFORM_FUNCTION =
        Pattern.compile("^native-obfuscator-function: pass=\\S+ function=(\\S+) ");
    private static final Pattern TRANSFORM_SUMMARY = Pattern.compile(
        "^native-obfuscator: (\\S+) candidates=(\\d{1,10}) eligible=(\\d{1,10}) transformed=(\\d{1,10})(?: |$)");
    private static final Pattern PASS_REJECTION = Pattern.compile("\\b(skipped_[a-z_]+)=(\\d{1,10})(?: |$)");
    final String key;
    final String triple;
    final String file;

    NativeTarget(String key, String triple, String file) {
        this.key = key;
        this.triple = triple;
        this.file = file;
    }

    static NativeTarget parse(String key) {
        for (var target : values()) {
            if (target.key.equals(key)) return target;
        }
        throw new IllegalArgumentException("Unknown target " + key);
    }

    static NativeTarget host() {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String arch = switch (System.getProperty("os.arch").toLowerCase(Locale.ROOT)) {
            case "amd64", "x86_64" -> "x86_64";
            case "arm64", "aarch64" -> "aarch64";
            default -> throw new IllegalArgumentException("Unsupported host architecture, specify --target");
        };
        if (os.equals("linux")) return parse(arch + "-linux");
        if (os.startsWith("windows")) return parse(arch + "-windows");
        if (os.equals("mac os x") || os.equals("macos") || os.equals("darwin")) return parse(arch + "-macos");
        throw new IllegalArgumentException("Unsupported host OS, specify --target");
    }

    static String discoverZig(java.util.Set<NativeTarget> targets) {
        String configured = System.getenv("NATIVE_OBFUSCATOR_ZIG");
        if (configured != null && !configured.isBlank()) return configured;
        NativeTarget host = host();
        if (targets.stream().allMatch(target -> target == host && !target.key.endsWith("-windows"))) return null;
        String path = System.getenv("PATH");
        if (path == null) return null;
        String name = host.key.endsWith("-windows") ? "zig.exe" : "zig";
        for (String directory : path.split(Pattern.quote(java.io.File.pathSeparator))) {
            if (directory.isEmpty()) continue;
            try {
                Path candidate = Path.of(directory, name);
                if (Files.isRegularFile(candidate) && Files.isExecutable(candidate))
                    return candidate.toAbsolutePath().normalize().toString();
            } catch (java.nio.file.InvalidPathException ignored) {
                // Invalid PATH entries cannot contain an executable.
            }
        }
        return null;
    }

    private boolean macos() {
        return this == MACOS_X64 || this == MACOS_ARM64;
    }

    private String macosArchitecture() {
        return this == MACOS_ARM64 ? "arm64" : "x86_64";
    }

    Path linkedLibrary(Path workspace) {
        return workspace.resolve(key).resolve(file);
    }

    record LinkedComparison(long baselineExecutableBytes, int baselineLibraryBytes,
                            String baselineExecutableSha256, String executableSha256,
                            boolean executableChanged, List<LinkedMethod> methods) {}

    record LinkedMethod(String method, String status, ElfFunctionSizes.Body baseline,
                        ElfFunctionSizes.Body output) {}

    record Limits(int maxLibraryBytes, int timeoutSeconds, int retries) {
        static final Limits DEFAULT = new Limits(0, 180);

        Limits(int maxLibraryBytes, int timeoutSeconds) {
            this(maxLibraryBytes, timeoutSeconds, 0);
        }

        Limits {
            if (retries < 0 || retries > 2) throw new IllegalArgumentException("Native retries must be between 0 and 2");
        }
    }

    static final class CompilationTimeout extends IOException {
        private static final long serialVersionUID = 1L;

        CompilationTimeout(String stage, int timeout) {
            super(stage + " timed out after " + timeout + (timeout == 1 ? " second" : " seconds"));
        }
    }

    record LlvmPassReport(String pass, long candidates, long eligible, long transformed,
                          Map<String, Long> rejections) {}

    private record LinkedBaseline(long executableBytes, int libraryBytes, String executableSha256) {}

    private record MacToolchain(Path sdk, Path systemStub) {}

    record Build(byte[] binary, long executableBytes, LinkedComparison llvmComparison, List<LlvmPassReport> llvmPasses,
                 int retriesUsed) {
        Build {
            llvmPasses = List.copyOf(llvmPasses);
        }

        Build(byte[] binary, long executableBytes, LinkedComparison llvmComparison, List<LlvmPassReport> llvmPasses) {
            this(binary, executableBytes, llvmComparison, llvmPasses, 0);
        }

        Build withRetriesUsed(int retriesUsed) {
            return new Build(binary, executableBytes, llvmComparison, llvmPasses, retriesUsed);
        }
    }

    // The timeout-retry budget is per target, shared across its build stages: the companion (second) stage
    // continues with whatever the primary build did not spend, so the two stages together retry at most
    // `totalRetries` times rather than each receiving a fresh budget (#22).
    static int remainingBudget(int totalRetries, int retriesUsed) {
        return Math.max(0, totalRetries - retriesUsed);
    }

    Build compile(Path workspace, Path source, Protector.Config config,
                   Map<String, String> selectedSymbols, Consumer<Map<String, Long>> sizes)
            throws IOException, InterruptedException {
        Path canonicalOutput = linkedLibrary(workspace);
        int retries = config.nativeLimits().retries();
        for (int retry = 0;; retry++) {
            // A new attempt never reads files produced by the timed-out process.
            Path output = retry == 0 ? canonicalOutput : workspace.resolve("." + key + "-retry-" + retry).resolve(file);
            Build build;
            try {
                build = compileOnce(workspace, source, output, config, selectedSymbols, sizes);
            } catch (CompilationTimeout timeout) {
                try {
                    discardAttempt(output.getParent());
                } catch (IOException | UncheckedIOException cleanupFailure) {
                    timeout.addSuppressed(cleanupFailure);
                    throw new IOException(timeout.getMessage() + "; could not discard the partial target build", timeout);
                }
                if (retry == retries) throw timeout;
                System.err.printf(Locale.ROOT, "%s; retrying target %s (%d/%d)%n", timeout.getMessage(), key, retry + 1, retries);
                continue;
            }
            if (retry != 0) Files.move(output.getParent(), canonicalOutput.getParent());
            return build.withRetriesUsed(retry);
        }
    }

    private static void discardAttempt(Path directory) throws IOException {
        try (var files = Files.walk(directory)) {
            for (Path path : files.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
        }
    }

    private Build compileOnce(Path workspace, Path source, Path output, Protector.Config config,
                              Map<String, String> selectedSymbols, Consumer<Map<String, Long>> sizes)
            throws IOException, InterruptedException {
        Files.createDirectory(output.getParent());
        Path headers = Path.of(System.getProperty("java.home"), "include");
        if (!Files.isRegularFile(headers.resolve("jni.h")))
            throw new IOException("Run the tool with a JDK containing include/jni.h");
        Path platformHeaders = output.getParent().resolve("jni_md.h");
        // Bind only the platform-specific typedefs and macros expected by the build JDK's JNI header.
        Files.writeString(platformHeaders, """
            #ifndef NATIVE_OBFUSCATOR_JNI_MD_H
            #define NATIVE_OBFUSCATOR_JNI_MD_H
            #if defined(_WIN32)
            #define JNIEXPORT __declspec(dllexport)
            #define JNIIMPORT __declspec(dllimport)
            #define JNICALL
            #else
            #define JNIEXPORT __attribute__((visibility("default")))
            #define JNIIMPORT
            #define JNICALL
            #endif
            typedef int jint;
            typedef long long jlong;
            typedef signed char jbyte;
            #endif
            """);
        String optimization = config.targetOptimization().getOrDefault(this, config.nativeOptimization());
        var flags = List.of("-std=c11", optimization, "-ffp-contract=off", "-fno-fast-math",
            "-fvisibility=hidden");
        var includeFlags = List.of("-I", headers.toString(), "-I", output.getParent().toString());
        String machine = key.substring(0, key.indexOf('-'));
        boolean linux = key.endsWith("-linux");
        String clangTriple = macos() ? macosArchitecture() + "-apple-macosx" + MACOS_MINIMUM
            : machine + (linux ? "-unknown-linux-gnu" : "-w64-windows-gnu");
        LinkedBaseline baseline = null;
        var baselineBodies = new LinkedHashMap<String, ElfFunctionSizes.Body>();
        var protectedBodies = new LinkedHashMap<String, ElfFunctionSizes.Body>();
        Consumer<Map<String, ElfFunctionSizes.Body>> measure = sizes != null && linux ? protectedBodies::putAll : null;
        int timeout = config.nativeLimits().timeoutSeconds();
        MacToolchain mac = macos() ? macToolchain(config, output.getParent(), timeout) : null;
        var llvmPasses = new ArrayList<LlvmPassReport>();
        if (config.llvmPlugin() != null) {
            var frontend = new ArrayList<String>();
            frontend.add(config.clang());
            frontend.addAll(flags);
            Path input = source;
            if (config.zig() != null) {
                input = output.resolveSibling("translated.i");
                var preprocessor = compiler(config, mac);
                preprocessor.addAll(flags);
                preprocessor.addAll(includeFlags);
                preprocessor.addAll(List.of("-E", source.toString(), "-o", input.toString()));
                execute(preprocessor, "Zig preprocessing for " + key, timeout);
                frontend.addAll(List.of("-target", clangTriple));
            } else {
                if (this != host() || (!linux && mac == null))
                    throw new IOException("Use --zig PATH for LLVM target " + key);
                if (mac != null)
                    frontend.addAll(List.of("-target", clangTriple, "-isysroot", mac.sdk().toString()));
                frontend.addAll(includeFlags);
            }
            Path optimized = output.resolveSibling("optimized.bc");
            Path transformed = output.resolveSibling("transformed.bc");
            if (linux) frontend.add("-fPIC");
            frontend.addAll(List.of("-emit-llvm", "-c", input.toString(), "-o", optimized.toString()));
            execute(frontend, "LLVM frontend for " + key, timeout);
            Path optDirectory = LlvmScope.functionsDirectory(workspace, config.llvmPasses());
            String opt = config.llvmOpt();
            if (optDirectory != null && (opt.contains("/") || opt.contains("\\")))
                opt = Path.of(opt).toAbsolutePath().toString();
            var function = TRANSFORM_FUNCTION.matcher("");
            var summary = TRANSFORM_SUMMARY.matcher("");
            var rejection = PASS_REJECTION.matcher("");
            execute(List.of(opt, "-load-pass-plugin=" + config.llvmPlugin(), "-verify-each",
                "-passes=" + config.llvmPasses() + ",verify", optimized.toString(), "-o", transformed.toString()),
                "LLVM protection for " + key, timeout, optDirectory, output.resolveSibling("llvm-protection.log"), line -> {
                    String method = null;
                    if (function.reset(line).find()) {
                        method = selectedSymbols.get(function.group(1));
                    } else if (summary.reset(line).find()) {
                        var rejections = new LinkedHashMap<String, Long>();
                        rejection.reset(line).region(summary.end(), line.length());
                        while (rejection.find())
                            rejections.put(rejection.group(1), Long.parseLong(rejection.group(2)));
                        llvmPasses.add(new LlvmPassReport(summary.group(1), Long.parseLong(summary.group(2)),
                            Long.parseLong(summary.group(3)), Long.parseLong(summary.group(4)),
                            Collections.unmodifiableMap(rejections)));
                    }
                    System.err.println("target=" + key + " " + line + (method == null ? "" : " method=" + method));
                });
            // Keep both links at the same paths so names cannot affect their layout.
            lower(config, optimized, output, clangTriple, linux, mac, measure == null ? null : baselineBodies::putAll);
            byte[] unprotected = readLibrary(output, 0);
            var unprotectedCode = NativeImage.measureExecutable(unprotected, this);
            baseline = new LinkedBaseline(unprotectedCode.bytes(), unprotected.length, unprotectedCode.sha256());
            lower(config, transformed, output, clangTriple, linux, mac, measure);
        } else {
            var compileFlags = new ArrayList<>(flags);
            compileFlags.addAll(includeFlags);
            if (linux) compileFlags.add("-fPIC");
            compileAndLink(config, source, output, compileFlags, linux, mac, measure, timeout);
        }
        if (measure != null) {
            var lengthBySymbol = new LinkedHashMap<String, Long>();
            protectedBodies.forEach((name, body) -> lengthBySymbol.put(name, body.bytes()));
            sizes.accept(lengthBySymbol);
        }
        if (config.nativeAntiDebugSeed() != null) {
            // Bake the static anti-tamper hash of the detector code section into the linked library,
            // and (when string encryption is on) fold it into the ChaCha key material. Covers ELF
            // (Linux), PE (Windows) and Mach-O (macOS); the fold makes the seal load-bearing, so a
            // genuine failure aborts the build rather than shipping a broken or unprotected library.
            // A build whose named sections the linker folded away, or a code-signed Mach-O (which the
            // seal must not edit), is reported and left to the in-memory self-scan.
            try {
                if (!TamperSeal.seal(output, config.nativeAntiDebugSeed())) {
                    // On ELF and PE the detector sections are always present (the `used` attribute keeps
                    // them), so a miss means codegen and the post-link seal disagree on the per-build
                    // section names -- fail loudly rather than ship a silently unsealed library. Only a
                    // code-signed or section-folded Mach-O may legitimately return false.
                    if (key.endsWith("-macos"))
                        System.err.println(key + ": anti-tamper static seal not applied (image signed or sections folded)");
                    else
                        throw new IOException("anti-tamper seal located no detector sections "
                            + "(section-name derivation mismatch between codegen and seal)");
                }
            } catch (IOException sealFailure) {
                throw new IOException("Anti-tamper seal failed for " + key + ": " + sealFailure.getMessage(),
                    sealFailure);
            }
        }
        byte[] binary = readLibrary(output, config.nativeLimits().maxLibraryBytes());
        var protectedImage = baseline == null ? null : NativeImage.measureExecutable(binary, this);
        long protectedCode = protectedImage == null ? NativeImage.executableBytes(binary, this) : protectedImage.bytes();
        LinkedComparison comparison = null;
        if (baseline != null) {
            long baselineCode = baseline.executableBytes();
            System.err.printf(Locale.ROOT,
                "%s executable bytes %d -> %d, library bytes %d -> %d%n",
                key, baselineCode, protectedCode, baseline.libraryBytes(), binary.length);
            if (config.maxGrowth() >= 0 && protectedCode * 100 > baselineCode * (100L + config.maxGrowth()))
                throw new IOException("Native code growth limit exceeded for " + key + ": " + baselineCode
                    + " -> " + protectedCode + " executable bytes (limit " + config.maxGrowth() + "%)");
            String before = baseline.executableSha256();
            String after = protectedImage.sha256();
            var methods = new ArrayList<LinkedMethod>();
            if (measure != null) {
                selectedSymbols.forEach((symbol, method) -> {
                    var original = baselineBodies.get(symbol);
                    var modified = protectedBodies.get(symbol);
                    String status = original == null || modified == null || original.bytes() == 0 || modified.bytes() == 0
                        ? "unavailable" : original.equals(modified) ? "unchanged" : "changed";
                    methods.add(new LinkedMethod(method, status, original, modified));
                });
            }
            comparison = new LinkedComparison(baselineCode, baseline.libraryBytes(), before, after,
                !before.equals(after), List.copyOf(methods));
            if (!comparison.executableChanged()) {
                String message = key + " LLVM pipeline left final executable sections unchanged";
                if (config.requireLlvmChange()) throw new IOException(message);
                System.err.println(message);
            }
        }
        return new Build(binary, protectedCode, comparison, llvmPasses);
    }

    private byte[] readLibrary(Path path, int maxLibraryBytes) throws IOException {
        if (!Files.isRegularFile(path))
            throw new IOException("Compiler did not write the library for " + key);
        long size = Files.size(path);
        if (size == 0 || size > 128L * 1024 * 1024)
            throw new IOException("Invalid native library size for " + key + ": " + size);
        if (maxLibraryBytes > 0 && size > maxLibraryBytes)
            throw new IOException("Native library size limit exceeded for " + key + ": " + size
                + " bytes (limit " + maxLibraryBytes + ")");
        return Files.readAllBytes(path);
    }

    /**
     * Compile the unencrypted bootstrap stub for this target. It carries only self-contained crypto
     * and one JNI export, so it skips the LLVM protection passes and the anti-tamper seal the payload
     * gets - a plain stripped shared library, cross-compiled by the same toolchain as the payload.
     * Returns the linked bytes to be packaged in clear beside the encrypted payload.
     */
    byte[] compileBootstrap(Path workspace, Protector.Config config, String loaderInternalName, int remainingRetries)
            throws IOException, InterruptedException {
        Path directory = workspace.resolve(key);
        Files.createDirectories(directory);
        Path source = directory.resolve("bootstrap.c");
        Files.writeString(source, BootstrapStub.source(loaderInternalName));
        Path headers = Path.of(System.getProperty("java.home"), "include");
        if (!Files.isRegularFile(headers.resolve("jni.h")))
            throw new IOException("Run the tool with a JDK containing include/jni.h");
        Path platformHeaders = directory.resolve("jni_md.h");
        if (!Files.isRegularFile(platformHeaders))
            Files.writeString(platformHeaders, """
                #ifndef NATIVE_OBFUSCATOR_JNI_MD_H
                #define NATIVE_OBFUSCATOR_JNI_MD_H
                #if defined(_WIN32)
                #define JNIEXPORT __declspec(dllexport)
                #define JNIIMPORT __declspec(dllimport)
                #define JNICALL
                #else
                #define JNIEXPORT __attribute__((visibility("default")))
                #define JNIIMPORT
                #define JNICALL
                #endif
                typedef int jint;
                typedef long long jlong;
                typedef signed char jbyte;
                #endif
                """);
        int timeout = config.nativeLimits().timeoutSeconds();
        boolean linux = key.endsWith("-linux");
        var flags = new ArrayList<>(List.of("-std=c11", "-Os", "-ffp-contract=off", "-fno-fast-math",
            "-fvisibility=hidden", "-I", headers.toString(), "-I", directory.toString()));
        if (linux) {
            flags.add("-fPIC");
            flags.add("-ldl");   // the in-memory loader uses dlopen/dlsym (libdl; a no-op stub on glibc 2.34+)
        }
        return compileCompanion(directory, remainingRetries, output -> {
            MacToolchain mac = macos() ? macToolchain(config, output.getParent(), timeout) : null;
            compileAndLink(config, source, output, flags, linux, mac, null, timeout);
            return readLibrary(output, config.nativeLimits().maxLibraryBytes());
        });
    }

    @FunctionalInterface
    interface CompanionAttempt {
        byte[] build(Path output) throws IOException, InterruptedException;
    }

    byte[] compileCompanion(Path directory, int remainingRetries, CompanionAttempt attempt)
            throws IOException, InterruptedException {
        int budget = Math.max(0, remainingRetries);
        for (int retry = 0;; retry++) {
            // Keep every intermediate, including SDK discovery and object files,
            // separate from the successful primary build and all previous attempts.
            Path scratch = Files.createDirectory(directory.resolve(".companion-" + retry));
            try {
                return attempt.build(scratch.resolve(BootstrapStub.binary(this)));
            } catch (CompilationTimeout expired) {
                try {
                    discardAttempt(scratch);
                } catch (IOException | UncheckedIOException cleanup) {
                    expired.addSuppressed(cleanup);
                    throw new IOException(expired.getMessage() + "; could not discard the partial companion build", expired);
                }
                if (retry == budget)
                    throw new IOException("Companion build for " + key + ": " + expired.getMessage(), expired);
                System.err.printf(Locale.ROOT, "%s; retrying companion for target %s (%d/%d)%n",
                    expired.getMessage(), key, retry + 1, budget);
            }
        }
    }

    private MacToolchain macToolchain(Protector.Config config, Path directory, int timeout)
            throws IOException, InterruptedException {
        if (config.zig() == null) {
            if (this != host()) throw new IOException("Use --zig PATH for target " + key);
            String configured = System.getenv("SDKROOT");
            Path sdk = configured == null || configured.isBlank() ? null : Path.of(configured);
            if (sdk == null || !Files.isDirectory(sdk)) {
                String resolved = capture(List.of("/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"),
                    directory.resolve("macos-sdk.txt"), "macOS SDK discovery", timeout).strip();
                if (resolved.isEmpty() || !Files.isDirectory(Path.of(resolved)))
                    throw new IOException("No macOS SDK found. Install the Xcode command line tools or set SDKROOT.");
                sdk = Path.of(resolved);
            }
            return new MacToolchain(sdk.toAbsolutePath(), null);
        }
        Path stub = config.analysis().enabled() ? zigMacosSystemStub(config.zig(), directory, timeout) : null;
        return new MacToolchain(null, stub);
    }

    static Path zigMacosSystemStub(String zig, Path directory, int timeout) throws IOException, InterruptedException {
        String environment = capture(List.of(zig, "env"), directory.resolve("zig-env.txt"),
            "Zig macOS library discovery", timeout);
        var libraryDirectory = ZIG_LIB_DIR.matcher(environment);
        if (!libraryDirectory.find()) throw new IOException("Zig env did not report its macOS library directory");
        Path stub = Path.of(decodeZigPath(libraryDirectory.group(1))).toAbsolutePath()
            .resolve("libc/darwin/libSystem.tbd");
        if (!Files.isRegularFile(stub)) throw new IOException("Missing Zig macOS system library stub: " + stub);
        return stub;
    }

    private static String decodeZigPath(String path) {
        var decoded = new ByteArrayOutputStream();
        var escapes = ZIG_PATH_ESCAPE.matcher(path);
        int start = 0;
        while (escapes.find()) {
            decoded.writeBytes(path.substring(start, escapes.start()).getBytes(StandardCharsets.UTF_8));
            if (escapes.group(1) != null) {
                decoded.write(Integer.parseInt(escapes.group(1), 16));
            } else {
                char character = escapes.group(2).charAt(0);
                decoded.write(switch (character) {
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case 't' -> '\t';
                    default -> character;
                });
            }
            start = escapes.end();
        }
        decoded.writeBytes(path.substring(start).getBytes(StandardCharsets.UTF_8));
        return decoded.toString(StandardCharsets.UTF_8);
    }

    private ArrayList<String> compiler(Protector.Config config, MacToolchain mac) throws IOException {
        if (config.zig() != null) return new ArrayList<>(List.of(config.zig(), "cc", "-target", triple));
        if (this != host() || (mac == null && !key.endsWith("-linux")))
            throw new IOException("Use --zig PATH for target " + key);
        String executable = config.clang() == null ? System.getenv().getOrDefault("CC", "cc") : config.clang();
        if (mac != null)
            return new ArrayList<>(List.of(executable, "-arch", macosArchitecture(), "-mmacosx-version-min=" + MACOS_MINIMUM,
                "-isysroot", mac.sdk().toString()));
        return new ArrayList<>(List.of(executable));
    }

    private void lower(Protector.Config config, Path bitcode, Path output, String clangTriple, boolean linux,
                       MacToolchain mac, Consumer<Map<String, ElfFunctionSizes.Body>> sizes)
            throws IOException, InterruptedException {
        Path object = output.resolveSibling(output.getFileName() + ".o");
        // The frontend already ran the IR optimizer. Optimize machine code
        // without re-running the IR pipeline on the verified transformed module.
        String optimization = config.targetOptimization().getOrDefault(this, config.nativeOptimization());
        var backend = new ArrayList<>(List.of(config.clang(), optimization, "-Xclang", "-disable-llvm-passes"));
        if (config.zig() != null || mac != null) backend.addAll(List.of("-target", clangTriple));
        if (linux) backend.add("-fPIC");
        backend.addAll(List.of("-c", bitcode.toString(), "-o", object.toString()));
        execute(backend, "LLVM code generation for " + key, config.nativeLimits().timeoutSeconds());

        link(config, object, output, List.of(), linux, mac, sizes);
    }

    // The standalone Mach-O linker (ld64.lld, used for Zig macOS cross-builds with the analysis profile)
    // accepts only object files, and Linux size reporting reuses a compiled object. In those cases a single
    // C source is compiled to an object before linking; otherwise the compiler driver links the source
    // directly. Both the payload and the companion build share this decision so neither hands C source to a
    // bare linker (#23).
    static boolean requiresCompiledObject(boolean linux, boolean sizesRequested, boolean separateMachoLinker) {
        return (linux && sizesRequested) || separateMachoLinker;
    }

    // Build a shared library from one C source: compile to an object first when the linker needs one,
    // otherwise let the compiler driver link the source directly. Shared by the payload and the companion
    // build so both reach the standalone Mach-O linker with an object, never C source (#23).
    private void compileAndLink(Protector.Config config, Path source, Path output, List<String> compileFlags,
                                boolean linux, MacToolchain mac, Consumer<Map<String, ElfFunctionSizes.Body>> sizes,
                                int timeout) throws IOException, InterruptedException {
        boolean separateMachoLinker = mac != null && mac.systemStub() != null;
        if (requiresCompiledObject(linux, sizes != null, separateMachoLinker)) {
            // Reuse the object for Linux diagnostics, or hand it to the separate Mach-O linker.
            Path object = output.resolveSibling(output.getFileName() + ".o");
            var compile = compiler(config, mac);
            compile.addAll(compileFlags);
            compile.addAll(List.of("-c", source.toString(), "-o", object.toString()));
            execute(compile, "Native object compilation for " + key, timeout);
            link(config, object, output, List.of(), linux, mac, sizes);
        } else {
            link(config, source, output, compileFlags, linux, mac, sizes);
        }
    }

    private void link(Protector.Config config, Path input, Path output, List<String> flags, boolean linux,
                      MacToolchain mac, Consumer<Map<String, ElfFunctionSizes.Body>> sizes) throws IOException, InterruptedException {
        int timeout = config.nativeLimits().timeoutSeconds();
        if (mac != null && mac.systemStub() != null) {
            if (!flags.isEmpty())
                // The separate Mach-O linker performs no C compilation; a caller with source and compiler
                // flags must go through compileAndLink. Fail before building rather than feed it source.
                throw new IOException("Internal error: standalone Mach-O linker for " + key
                    + " requires a compiled object, not C source");
            linkMacosSections(config.clang(), mac.systemStub(), input, output, timeout);
            return;
        }
        var command = compiler(config, mac);
        command.addAll(flags);
        command.addAll(List.of(mac == null ? "-shared" : "-dynamiclib", input.toString()));
        if (linux) command.add("-lm");
        // The anti-debug JNI anti-hook check calls dladdr. On glibc < 2.34 that lives in libdl, so
        // it must be linked explicitly; on 2.34+ libdl is a stub folded into libc and -ldl is a
        // harmless no-op, so this is safe across glibc versions. Only added when anti-debug is on,
        // the one feature that emits a dladdr call.
        if (linux && config.nativeAntiDebugSeed() != null) command.add("-ldl");
        if (linux && config.analysis().enabled() && config.zig() == null) {
            // Ensure the host linker separates binding data from executable code. Zig does so by default.
            command.add("-Wl,-z,separate-code");
        }

        if (linux && sizes != null) {
            // Measure an unstripped link of the same input. Only the release link is packaged.
            Path unstripped = output.resolveSibling("with-symbols-" + output.getFileName());
            var measuredLink = new ArrayList<>(command);
            measuredLink.addAll(List.of("-o", unstripped.toString()));
            execute(measuredLink, "Native link for size reporting on " + key, timeout);
            sizes.accept(ElfFunctionSizes.read(readLibrary(unstripped, 0)));
        }

        // The compiler driver selects the target linker, including for cross-compilation.
        if (mac != null) {
            command.add("-Wl,-x,-install_name,@rpath/" + output.getFileName());
            // Strip debug-map entries carrying temporary source and object paths as well as local symbols.
            command.add(mac.sdk() == null ? "-s" : "-Wl,-S,-adhoc_codesign");
            if (config.analysis().enabled()) command.add("-Wl,-segprot,__NOBIND,r--,r--");
        } else {
            if (!linux) command.add("-Wl,/Brepro");
            command.add("-s");
        }
        command.addAll(List.of("-o", output.toString()));
        execute(command, "Native release link for " + key, timeout);
    }

    void requireMacosObject(Path object) throws IOException {
        if (!object.getFileName().toString().endsWith(".o"))
            throw new IOException("A Mach-O link requires a compiled object for " + key);
    }

    void linkMacosSections(String clang, Path systemStub, Path object, Path output, int timeout)
            throws IOException, InterruptedException {
        requireMacosObject(object);
        // Zig's Mach-O linker folds named code sections into __text. Use ld64.lld to retain them.
        execute(List.of(ld64Lld(clang), "-dylib", "-arch", macosArchitecture(), "-platform_version",
            "macos", MACOS_MINIMUM, MACOS_MINIMUM, "-x", "-S", "-adhoc_codesign", "-install_name", "@rpath/" + output.getFileName(),
            "-segprot", "__NOBIND", "r--", "r--", "-o", output.toString(), object.toString(), systemStub.toString()),
            "Mach-O release link for " + key + " (requires ld64.lld or LD64_LLD)", timeout);
    }

    private static String ld64Lld(String clang) {
        String configured = System.getenv("LD64_LLD");
        if (configured != null && !configured.isBlank()) return configured;
        boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
        String name = windows ? "ld64.lld.exe" : "ld64.lld";
        if (clang != null) {
            Path sibling = Path.of(clang).toAbsolutePath().resolveSibling(name);
            if (Files.isExecutable(sibling)) return sibling.toString();
        }
        return name;
    }

    private static String capture(List<String> command, Path output, String stage, int timeout)
            throws IOException, InterruptedException {
        var builder = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT)
            .redirectOutput(output.toFile());
        execute(builder, stage, timeout);
        if (Files.size(output) > 64 * 1024) throw new IOException(stage + " output exceeds 64 KiB");
        return Files.readString(output);
    }

    private static void execute(List<String> command, String stage, int timeout) throws IOException, InterruptedException {
        execute(command, stage, timeout, null, null, null);
    }

    private static void execute(List<String> command, String stage, int timeout, Path directory,
                                Path errorLog, Consumer<String> diagnostic)
            throws IOException, InterruptedException {
        ProcessBuilder builder = new ProcessBuilder(command).inheritIO();
        if (directory != null) builder.directory(directory.toFile());
        if (errorLog != null) builder.redirectError(errorLog.toFile());
        Throwable failure = null;
        try {
            execute(builder, stage, timeout);
        } catch (IOException | InterruptedException problem) {
            failure = problem;
            throw problem;
        } finally {
            if (errorLog != null && Files.exists(errorLog)) {
                try (var lines = Files.lines(errorLog)) {
                    lines.forEach(diagnostic);
                } catch (IOException | UncheckedIOException diagnosticFailure) {
                    if (failure == null) throw diagnosticFailure;
                    failure.addSuppressed(diagnosticFailure);
                }
            }
        }
    }

    private static void execute(ProcessBuilder builder, String stage, int timeout)
            throws IOException, InterruptedException {
        // Toolchain helpers must not inherit the application's key (P9); this is the single start point.
        Subprocesses.withoutApplicationCredentials(builder);
        Process compiler;
        try {
            compiler = builder.start();
        } catch (IOException failure) {
            throw new IOException(stage + " could not start " + builder.command().getFirst(), failure);
        }
        try {
            if (!compiler.waitFor(timeout, TimeUnit.SECONDS)) {
                var timedOut = new CompilationTimeout(stage, timeout);
                terminate(compiler);
                if (!compiler.waitFor(5, TimeUnit.SECONDS))
                    throw new IOException(timedOut.getMessage() + "; compiler could not be stopped", timedOut);
                throw timedOut;
            }
            if (compiler.exitValue() != 0)
                throw new IOException(stage + " failed (exit " + compiler.exitValue() + ")");
        } finally {
            if (compiler.isAlive()) terminate(compiler);
        }
    }

    private static void terminate(Process compiler) {
        var descendants = compiler.descendants().toList();
        compiler.destroyForcibly();
        for (ProcessHandle child : descendants.reversed()) child.destroyForcibly();
    }
}
