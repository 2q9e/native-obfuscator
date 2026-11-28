package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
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
    WINDOWS_ARM64("aarch64-windows", "aarch64-windows-gnu", "protected.dll");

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
        throw new IllegalArgumentException("Unsupported host OS, specify --target");
    }

    Path linkedLibrary(Path workspace) {
        return workspace.resolve(key).resolve(file);
    }

    record LinkedComparison(long baselineExecutableBytes, int baselineLibraryBytes,
                            String baselineExecutableSha256, String executableSha256,
                            boolean executableChanged) {}

    record Limits(int maxLibraryBytes, int timeoutSeconds) {
        static final Limits DEFAULT = new Limits(0, 180);
    }

    record LlvmPassReport(String pass, long candidates, long eligible, long transformed,
                          Map<String, Long> rejections) {}

    private record LinkedBaseline(long executableBytes, int libraryBytes, String executableSha256) {}

    record Build(byte[] binary, long executableBytes, LinkedComparison llvmComparison, List<LlvmPassReport> llvmPasses) {
        Build {
            llvmPasses = List.copyOf(llvmPasses);
        }
    }

    Build compile(Path workspace, Path source, Protector.Config config,
                   Map<String, String> selectedSymbols, Consumer<Map<String, Long>> sizes)
            throws IOException, InterruptedException {
        Path output = linkedLibrary(workspace);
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
        var flags = List.of("-std=c11", "-O2", "-ffp-contract=off", "-fno-fast-math",
            "-fvisibility=hidden");
        var includeFlags = List.of("-I", headers.toString(), "-I", output.getParent().toString());
        String machine = key.substring(0, key.indexOf('-'));
        boolean linux = key.endsWith("-linux");
        String clangTriple = machine + (linux ? "-unknown-linux-gnu" : "-w64-windows-gnu");
        LinkedBaseline baseline = null;
        int timeout = config.nativeLimits().timeoutSeconds();
        var llvmPasses = new ArrayList<LlvmPassReport>();
        if (config.llvmPlugin() != null) {
            var frontend = new ArrayList<String>();
            frontend.add(config.clang());
            frontend.addAll(flags);
            Path input = source;
            if (config.zig() != null) {
                input = output.resolveSibling("translated.i");
                var preprocessor = compiler(config);
                preprocessor.addAll(flags);
                preprocessor.addAll(includeFlags);
                preprocessor.addAll(List.of("-E", source.toString(), "-o", input.toString()));
                execute(preprocessor, "Zig preprocessing for " + key, timeout);
                frontend.addAll(List.of("-target", clangTriple));
            } else {
                if (this != host() || !linux)
                    throw new IOException("Use --zig PATH for LLVM target " + key);
                frontend.addAll(includeFlags);
            }
            Path optimized = output.resolveSibling("optimized.bc");
            Path transformed = output.resolveSibling("transformed.bc");
            if (linux) frontend.add("-fPIC");
            frontend.addAll(List.of("-emit-llvm", "-c", input.toString(), "-o", optimized.toString()));
            execute(frontend, "LLVM frontend for " + key, timeout);
            Path optDirectory = config.llvmScope().enabled() ? workspace : null;
            String opt = config.llvmOpt();
            if (optDirectory != null && (opt.contains("/") || opt.contains("\\")))
                opt = Path.of(opt).toAbsolutePath().toString();
            execute(List.of(opt, "-load-pass-plugin=" + config.llvmPlugin(), "-verify-each",
                "-passes=" + config.llvmPasses() + ",verify", optimized.toString(), "-o", transformed.toString()),
                "LLVM protection for " + key, timeout, optDirectory, output.resolveSibling("llvm-protection.log"), line -> {
                    var match = TRANSFORM_FUNCTION.matcher(line);
                    String method = match.find() ? selectedSymbols.get(match.group(1)) : null;
                    var summary = TRANSFORM_SUMMARY.matcher(line);
                    if (summary.find()) {
                        var rejections = new LinkedHashMap<String, Long>();
                        var rejection = PASS_REJECTION.matcher(line).region(summary.end(), line.length());
                        while (rejection.find())
                            rejections.put(rejection.group(1), Long.parseLong(rejection.group(2)));
                        llvmPasses.add(new LlvmPassReport(summary.group(1), Long.parseLong(summary.group(2)),
                            Long.parseLong(summary.group(3)), Long.parseLong(summary.group(4)),
                            Collections.unmodifiableMap(rejections)));
                    }
                    System.err.println("target=" + key + " " + line + (method == null ? "" : " method=" + method));
                });
            // The DLL basename affects link layout. Keep both link inputs and outputs identically named.
            lower(config, optimized, output, clangTriple, linux, null);
            byte[] unprotected = readLibrary(output, 0);
            var unprotectedCode = NativeImage.measureExecutable(unprotected, this);
            baseline = new LinkedBaseline(unprotectedCode.bytes(), unprotected.length, unprotectedCode.sha256());
            lower(config, transformed, output, clangTriple, linux, sizes);
        } else {
            var compileFlags = new ArrayList<>(flags);
            compileFlags.addAll(includeFlags);
            if (linux) compileFlags.add("-fPIC");
            if (linux && sizes != null) {
                // Reuse the compiled object for the diagnostic and release links.
                Path object = output.resolveSibling("translated.o");
                var compile = compiler(config);
                compile.addAll(compileFlags);
                compile.addAll(List.of("-c", source.toString(), "-o", object.toString()));
                execute(compile, "Native object compilation for " + key, timeout);
                link(config, object, output, List.of(), true, sizes);
            } else {
                link(config, source, output, compileFlags, linux, sizes);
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
            comparison = new LinkedComparison(baselineCode, baseline.libraryBytes(), before, after, !before.equals(after));
            if (!comparison.executableChanged())
                System.err.println(key + " LLVM pipeline left final executable sections unchanged");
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

    private ArrayList<String> compiler(Protector.Config config) throws IOException {
        if (config.zig() != null) return new ArrayList<>(List.of(config.zig(), "cc", "-target", triple));
        if (this != host() || !key.endsWith("-linux")) throw new IOException("Use --zig PATH for target " + key);
        String executable = config.clang() == null ? System.getenv().getOrDefault("CC", "cc") : config.clang();
        return new ArrayList<>(List.of(executable));
    }

    private void lower(Protector.Config config, Path bitcode, Path output, String clangTriple, boolean linux,
                       Consumer<Map<String, Long>> sizes)
            throws IOException, InterruptedException {
        Path object = output.resolveSibling(output.getFileName() + ".o");
        // The frontend already ran the IR optimizer. Optimize machine code
        // without re-running the IR pipeline on the verified transformed module.
        var backend = new ArrayList<>(List.of(config.clang(), "-O2", "-Xclang", "-disable-llvm-passes"));
        if (config.zig() != null) backend.addAll(List.of("-target", clangTriple));
        if (linux) backend.add("-fPIC");
        backend.addAll(List.of("-c", bitcode.toString(), "-o", object.toString()));
        execute(backend, "LLVM code generation for " + key, config.nativeLimits().timeoutSeconds());

        link(config, object, output, List.of(), linux, sizes);
    }

    private void link(Protector.Config config, Path input, Path output, List<String> flags, boolean linux,
                      Consumer<Map<String, Long>> sizes) throws IOException, InterruptedException {
        var command = compiler(config);
        command.addAll(flags);
        command.addAll(List.of("-shared", input.toString()));
        if (linux) command.add("-lm");
        if (linux && config.analysis().enabled() && config.zig() == null) {
            // Ensure the host linker separates binding data from executable code. Zig does so by default.
            command.add("-Wl,-z,separate-code");
        }

        int timeout = config.nativeLimits().timeoutSeconds();
        if (linux && sizes != null) {
            // Measure an unstripped link of the same input. Only the release link is packaged.
            Path unstripped = output.resolveSibling("with-symbols-" + output.getFileName());
            var measuredLink = new ArrayList<>(command);
            measuredLink.addAll(List.of("-o", unstripped.toString()));
            execute(measuredLink, "Native link for size reporting on " + key, timeout);
            sizes.accept(ElfFunctionSizes.read(readLibrary(unstripped, 0)));
        }

        // The compiler driver selects the target linker, including for cross-compilation.
        if (!linux) command.add("-Wl,/Brepro");
        command.addAll(List.of("-s", "-o", output.toString()));
        execute(command, "Native release link for " + key, timeout);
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
        Process compiler = builder.start();
        try {
            if (!compiler.waitFor(timeout, TimeUnit.SECONDS))
                throw new IOException(stage + " timed out after " + timeout + (timeout == 1 ? " second" : " seconds"));
            if (compiler.exitValue() != 0)
                throw new IOException(stage + " failed (exit " + compiler.exitValue() + ")");
        } finally {
            if (compiler.isAlive()) {
                compiler.descendants().forEach(ProcessHandle::destroyForcibly);
                compiler.destroyForcibly();
            }
            if (errorLog != null && Files.exists(errorLog)) {
                try (var lines = Files.lines(errorLog)) {
                    lines.forEach(diagnostic);
                }
            }
        }
    }
}
