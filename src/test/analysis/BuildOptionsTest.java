package dev.nativeobfuscator;

import com.google.gson.Gson;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;

/** Exercises option handling without a toolchain, a child process or a native library. */
public final class BuildOptionsTest {
    private static final String MARKER = "fixture-only-\u03c0 ";
    private static final String LITERAL = "--native-key-password";
    private static final String STDIN = "--native-key-password-stdin";

    public static void main(String[] args) throws Exception {
        input();
        envelopes();
        childEnvironments();
        options();
        diagnostics();
        runtimePolicy();
        archiveModes();
        layers();
        commandHelp();
    }

    @SuppressWarnings("try")
    private static void childEnvironments() {
        var parent = Map.of("PATH", "tool-dir", "NATIVE_OBFUSCATOR_KEY", MARKER,
            "JDK_JAVA_OPTIONS", "unused", "DYLD_TEST", "unused");
        var application = new HashMap<>(parent);
        VerifiedLaunch.applicationEnvironment(application);
        check(application.equals(Map.of("PATH", "tool-dir", "NATIVE_OBFUSCATOR_KEY", MARKER)));
        var helper = new HashMap<>(parent);
        helper.put("Native_Obfuscator_Key", MARKER);
        helper.put("FIXTURE_INPUT", MARKER);
        try (var scope = new Subprocesses.BuildScope("FIXTURE_INPUT")) {
            Subprocesses.forTool(helper);
            check(!helper.containsValue(MARKER) && helper.get("PATH").equals("tool-dir"));
        }
        helper.put("FIXTURE_INPUT", "ordinary");
        Subprocesses.forTool(helper);
        check(!helper.containsValue(MARKER) && parent.containsValue(MARKER));
        check(helper.containsKey("FIXTURE_INPUT"));
    }

    private static void envelopes() throws IOException {
        // Four fixture bytes exercise the PEM envelope only, never a signing provider.
        class Fixture extends ByteArrayInputStream {
            private byte[] destination;
            Fixture(String body) {
                super(("-----BEGIN TEST-----\r\n" + body + "\r\n-----END TEST-----\n")
                    .getBytes(StandardCharsets.US_ASCII));
            }
            @Override public int readNBytes(byte[] b, int off, int len) {
                destination = b;
                return super.readNBytes(b, off, len);
            }
            boolean cleared() {
                return destination != null && Arrays.equals(destination, new byte[destination.length]);
            }
        }
        var good = new Fixture("AQID\nBA==");
        check(Arrays.equals(ArtifactAttestation.readPem(good, "TEST"), new byte[] {1, 2, 3, 4}));
        check(good.cleared());
        for (String body : List.of("", "AQID BA==", "AQIDBA", "AQIDBB==", "A".repeat(8193))) {
            var bad = new Fixture(body);
            try {
                ArtifactAttestation.readPem(bad, "TEST");
                throw new AssertionError();
            } catch (IOException expected) {
                check(bad.cleared());
            }
        }
    }

    private static void input() throws Exception {
        byte[] borrowed;
        try (var pipe = BuildPassphrase.read(null, stream(MARKER + "\r\n"));
             var literal = BuildPassphrase.read(MARKER, null)) {
            borrowed = pipe.material();
            check(Arrays.equals(borrowed, literal.material()));
            check(!pipe.toString().contains(MARKER) && new Gson().toJson(pipe).equals("{}"));
        }
        check(Arrays.equals(borrowed, new byte[borrowed.length]));
        for (String bad : List.of("", "\n", "\r\n", "x\0", "x\ny", "x\n\n", "x".repeat(4097)))
            rejects(() -> BuildPassphrase.read(null, stream(bad)), STDIN);
        rejects(() -> BuildPassphrase.read(null, new ByteArrayInputStream(new byte[] {(byte) 0xff})), STDIN);
        try (var max = BuildPassphrase.read(null, stream("x".repeat(4096) + "\r\n"))) {
            check(max != null);
        }
        rejects(() -> BuildPassphrase.read(MARKER, stream(MARKER)), "one");
        rejects(() -> BuildPassphrase.read("", null), LITERAL);
        check(BuildPassphrase.read(null, null) == null);
        class BrokenPipe extends InputStream {
            private byte[] buffer;
            @Override public int read() { throw new AssertionError(); }
            @Override public int read(byte[] bytes, int off, int len) throws IOException {
                buffer = bytes;
                Arrays.fill(bytes, (byte) 1);
                throw new IOException(MARKER);
            }
        }
        var broken = new BrokenPipe();
        try {
            BuildPassphrase.read(null, broken);
            throw new AssertionError();
        } catch (IOException expected) {
            check(!expected.toString().contains(MARKER) && expected.getCause() == null);
            check(Arrays.equals(broken.buffer, new byte[broken.buffer.length]));
        }
    }

    private static void options() throws Exception {
        var parsed = parse(LITERAL, MARKER);
        for (Object object : List.of(parsed, parsed.values(), parsed.values().getLast(), parsed.scalars())) {
            check(!object.toString().contains(MARKER));
            check(!new Gson().toJson(object).contains(MARKER));
        }
        check(parsed.toString().contains(LITERAL));
        try (var config = ProtectionOptions.resolve(parsed)) {
            check(config.passphrase() != null && !config.toString().contains(MARKER));
        }
        for (String command : List.of("harden", "verify", "apply", "restore", "analyze")) {
            rejects(() -> ConfigOptions.parse(new String[] {command, STDIN}), STDIN);
            rejects(() -> ConfigOptions.parse(new String[] {command, LITERAL, MARKER}), LITERAL);
        }
        rejects(() -> parse(LITERAL, MARKER, STDIN), "one");
        rejects(() -> ProtectionOptions.resolve(parse(LITERAL, MARKER, "--emit-c")), "JAR");
        rejects(() -> ProtectionOptions.resolve(parse(LITERAL, MARKER, "--insecure-no-passphrase")), "conflicts");
        for (String profile : List.of("balanced", "maximum")) {
            rejects(() -> ProtectionOptions.resolve(parse(LITERAL, MARKER, "--analysis-resistance", profile)),
                "--native-payload-seed");
            try (var config = ProtectionOptions.resolve(parse(LITERAL, MARKER, "--analysis-resistance", profile,
                    "--native-payload-seed", "1"))) {
                check(config.passphrase() != null && config.nativePayloadSeed() != null);
            }
        }
        var file = Files.createTempFile("options-", ".json");
        try {
            Files.writeString(file, "{\"native\":{\"keyPasswordStdin\":true}}");
            var fromFile = parse("--config", file.toString());
            check(fromFile.scalars().containsKey(STDIN) && fromFile.literalPassphrase() == null);
            rejects(() -> parse("--config", file.toString(), LITERAL, MARKER), "one");
            check(!Files.readString(file).contains(MARKER));
            rejects(() -> parse("--native-key-password-env", "EXAMPLE_INPUT", "--native-key-password-file", file.toString()),
                "single build key source");
            rejects(() -> ProtectionOptions.resolve(parse("--native-key-password-env", "invalid name")), "environment");
            Files.writeString(file, "fixture line\n");
            try (var config = ProtectionOptions.resolve(parse("--native-key-password-file", file.toString()));
                 var expected = BuildPassphrase.fromLiteral("fixture line")) {
                check(Arrays.equals(config.passphrase().material(), expected.material()));
            }
            Files.writeString(file, "");
            rejects(() -> ProtectionOptions.resolve(parse("--native-key-password-file", file.toString())),
                "--native-key-password-file");
        } finally {
            Files.deleteIfExists(file);
        }
    }

    private static void diagnostics() throws Exception {
        String attached = LITERAL + "=" + MARKER;
        rejects(() -> parse(attached), LITERAL);
        rejects(() -> parse("--config", attached), LITERAL);
        rejects(() -> parse("--include", attached), LITERAL);
        rejects(() -> parse("--unknown=" + MARKER), "argument");
        rejects(() -> parse("--input", MARKER), "Repeated option --input");
        rejects(() -> parse(LITERAL), "Missing value for " + LITERAL);
        var out = System.out;
        var err = System.err;
        var buffer = new ByteArrayOutputStream();
        try (var capture = new PrintStream(buffer, true, StandardCharsets.UTF_8)) {
            System.setOut(capture);
            System.setErr(capture);
            for (String command : List.of("protect", "read-watermark", "generate-class-map", "manifest-release",
                    "repack-native", "launch-verified", "verify-release-manifest")) {
                check(Main.run(new String[] {command, attached}) == 2);
                check(Main.run(new String[] {command, "--unknown=" + MARKER}) == 2);
            }
            check(Main.run(new String[] {"protect", "--input", attached}) == 2);
            check(Main.run(new String[] {MARKER}) == 2);
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
        String message = buffer.toString(StandardCharsets.UTF_8);
        check(message.contains(LITERAL) && !message.contains(MARKER));
    }

    private static void commandHelp() throws Exception {
        String all = ConfigOptions.help(null);
        String analyze = ConfigOptions.help(ConfigOptions.Command.ANALYZE);
        String harden = ConfigOptions.help(ConfigOptions.Command.HARDEN);
        String protect = ConfigOptions.help(ConfigOptions.Command.PROTECT);
        for (String field : List.of("files.output", "native.reportNativeSizes", "native.retries",
                "native.timeoutSeconds", "native.maxNativeBytes", "native.emitC", "workflow.confirmOverwrite"))
            check(all.contains(field) && !analyze.contains(field));
        check(analyze.contains("selection.include") && analyze.contains("workflow.compareNativeVm"));
        check(!harden.contains("native.emitC") && !harden.contains("workflow.confirmOverwrite"));
        check(harden.contains("native.retries") && harden.contains("workflow.dryRun"));
        check(protect.contains("native.emitC") && protect.contains("native.reportNativeSizes"));
        check(ConfigOptions.help(ConfigOptions.Command.APPLY).contains("workflow.confirmOverwrite"));
        check(!ConfigOptions.help(ConfigOptions.Command.RESTORE).contains("selection.include"));
        check(!ConfigOptions.help(ConfigOptions.Command.VERIFY).contains("native.retries"));
        for (String command : List.of("apply", "restore"))
            rejects(() -> ConfigOptions.parse(new String[] {command, "--dry-run"}), "--dry-run");
    }

    private static void layers() throws Exception {
        String on = "--native-vm-rotate-dispatch";
        String off = "--native-vm-no-rotate-dispatch";
        var base = Files.createTempFile("base-", ".json");
        var layer = Files.createTempFile("layer-", ".json");
        try {
            Files.writeString(base, "{\"native\":{\"vmRotateDispatch\":true}}");
            Files.writeString(layer, "{\"nativeVmRotateDispatch\":false}");
            String first = base.toString();
            String second = layer.toString();
            check(rotation());
            check(rotation("--config", first));
            check(!rotation("--config", second));
            check(!rotation("--config", first, "--config", second));
            check(rotation("--config", second, "--config", first));
            check(!rotation("--config", first, off));
            check(rotation(on, "--config", second));
            rejects(() -> rotation(on, off), "cannot be combined");
            Files.writeString(base, "{\"native\":{\"vmNoRotateDispatch\":true}}");
            Files.writeString(layer, "{\"native\":{\"vmRotateDispatch\":false}}");
            check(!rotation("--config", first));
            check(!rotation("--config", second));
            check(rotation("--config", first, on));
            Files.writeString(layer, "{\"native-vm-no-rotate-dispatch\":false}");
            check(rotation("--config", first, "--config", second));
            Files.writeString(layer, "{\"native\":{\"vmRotateDispatch\":true,\"vmNoRotateDispatch\":true}}");
            rejects(() -> rotation("--config", second), "Repeated option");
        } finally {
            Files.deleteIfExists(layer);
            Files.deleteIfExists(base);
        }
    }

    private static boolean rotation(String... args) throws IOException {
        var options = new ArrayList<>(List.of("--native-vm-seed", "42"));
        options.addAll(List.of(args));
        try (var config = ProtectionOptions.resolve(parse(options.toArray(String[]::new)))) {
            return config.nativeVmRotateDispatch();
        }
    }

    private static void archiveModes() throws Exception {
        String seed = "--native-payload-seed";
        for (String command : List.of("harden", "verify", "apply", "restore", "analyze"))
            rejects(() -> ConfigOptions.parse(new String[] {command, seed, "1"}), seed);
        rejects(() -> ProtectionOptions.resolve(parse("--emit-c", seed, "1")), seed);
        String id = "Runtime" + "0".repeat(32);
        String root = "META-INF/" + id + "/";
        String base = root + "x86_64-linux/libprotected.so";
        for (String layout : List.of("separate", "bundle")) {
            for (String targets : List.of("host", "all")) {
                var options = new String[] {"protect", "--input", "in.jar", "--include", "Example#method*",
                    "--native-layout", layout, "--target", targets, "--padding", "off", "--zig", "unused",
                    "--output-directory", "unused-dir", seed, "1", "--insecure-no-passphrase"};
                rejects(() -> ProtectionOptions.resolve(ConfigOptions.parse(options)), "--output-directory");
                options[Arrays.asList(options).indexOf("--output-directory")] = "--output";
                try (var config = ProtectionOptions.resolve(ConfigOptions.parse(options))) {
                    check(NativePayloadFormat.forBuild(config.nativePayloadSeed()) == NativePayloadFormat.ENCRYPTED_V1);
                }
            }
            String library = layout.equals("bundle") ? root + NativeBundle.NAME : base;
            NativePayloadFormat.requireImages(Set.of(library, base + ".sha256", "application/test.mac"));
            for (String marker : List.of(base + ".mac", root + PayloadCipher.seedResourceName(id),
                    root + "x86_64-linux/libbootstrap.so")) {
                try {
                    NativePayloadFormat.requireImages(Set.of(library, base + ".sha256", marker));
                    throw new AssertionError();
                } catch (IOException expected) {
                    check(expected.getMessage().contains("Encrypted native payloads"));
                }
            }
        }
    }

    private static void runtimePolicy() throws Exception {
        String name = "example/Runtime00000000000000000000000000000000";
        try (var input = BuildPassphrase.read(null, stream(MARKER))) {
            for (boolean required : List.of(false, true)) {
                for (byte[] bytes : List.of(Protector.runtime(name, required ? input.material() : null),
                        AnalysisRuntime.loader(name, required))) {
                    check(!new String(bytes, StandardCharsets.UTF_8).contains(MARKER));
                    var node = new ClassNode();
                    new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG);
                    var policy = node.methods.stream().filter(m -> m.name.equals("passphraseMaterial"))
                        .findFirst().orElseThrow();
                    boolean consultsEnvironment = false;
                    for (var instruction : policy.instructions)
                        if (instruction instanceof org.objectweb.asm.tree.MethodInsnNode call
                                && call.owner.equals("java/lang/System") && call.name.equals("getenv"))
                            consultsEnvironment = true;
                    check(consultsEnvironment == required);
                    if (!required) check(policy.instructions.getFirst().getOpcode() == Opcodes.ACONST_NULL);
                }
            }
        }
    }

    private static ConfigOptions.Parsed parse(String... extra) throws IOException {
        var arguments = new ArrayList<>(List.of("protect", "--input", "in.jar", "--output", "out.jar",
            "--include", "Example#method*", "--target", "x86_64-linux", "--padding", "off", "--zig", "unused"));
        arguments.addAll(List.of(extra));
        return ConfigOptions.parse(arguments.toArray(String[]::new));
    }

    private static InputStream stream(String value) {
        return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
    }

    private interface Action { void run() throws Exception; }

    private static void rejects(Action action, String text) throws Exception {
        try {
            action.run();
            throw new AssertionError("Expected usage error");
        } catch (IllegalArgumentException expected) {
            check(expected.getMessage().contains(text));
            for (Throwable cause = expected; cause != null; cause = cause.getCause())
                check(!cause.toString().contains(MARKER));
        }
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
}
