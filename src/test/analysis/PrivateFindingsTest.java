package dev.nativeobfuscator;

import java.util.Map;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.ClassReader;

import static org.objectweb.asm.Opcodes.ACONST_NULL;
import static org.objectweb.asm.Opcodes.ARETURN;

/**
 * Pins the handling contracts fixed for the private review findings. Every secret used here is an inert
 * synthetic marker; no real key material, process launch or filesystem fixture is required.
 */
public final class PrivateFindingsTest {
    private static final String MARKER = "SECRET-MARKER-9e3779b9";

    public static void main(String[] args) throws Exception {
        p2RecordRedaction();
        p3LoaderIgnoresEnvironmentWithoutPassphrase();
        p8OptionErrorsNeverEchoValues();
        p9HelpersDropApplicationCredential();
        p1SingleKeySource();
        p4RejectUnconsumedKey();
        p5RejectUnverifiablePayloadFormats();
        System.out.println("PrivateFindingsTest OK");
    }

    // P2: confidential option values must not appear in default record rendering.
    private static void p2RecordRedaction() {
        var confidential = new ConfigOptions.Value("--native-key-password", MARKER);
        check(!confidential.toString().contains(MARKER), "Value.toString leaked the passphrase");
        check(confidential.toString().contains("--native-key-password"), "Value.toString dropped the option name");
        var ordinary = new ConfigOptions.Value("--native-optimization", "speed");
        check(ordinary.toString().contains("speed"), "Value.toString redacted a non-confidential value");

        try (var config = configWithKey(MARKER)) {
            check(!config.toString().contains(MARKER), "Config.toString leaked the passphrase");
            check(config.toString().contains("<redacted>"), "Config.toString did not mark the passphrase redacted");
        }
        check(configWithKey(null).toString().contains("nativeKeyPassword=unset"),
            "Config.toString should report an unset key");
    }

    // P3: a build with no out-of-artifact key produces a loader that does not consult the process-wide
    // environment variable; a build with one keeps the lookup. Both must stay valid classes.
    private static void p3LoaderIgnoresEnvironmentWithoutPassphrase() throws Exception {
        String loader = "dev/nativeobfuscator/Runtime0123456789abcdef0123456789abcdef";
        MethodNode keyless = passphraseMaterial(Protector.runtime(loader, null));
        int keylessReal = realInstructions(keyless);
        check(keylessReal == 2, "neutered passphraseMaterial should have exactly two instructions, saw " + keylessReal);
        AbstractInsnNode first = firstReal(keyless);
        check(first.getOpcode() == ACONST_NULL && first.getNext().getOpcode() == ARETURN,
            "neutered passphraseMaterial should return null");

        MethodNode keyed;
        try (var input = BuildPassphrase.fromLiteral(MARKER)) {
            keyed = passphraseMaterial(Protector.runtime(loader, input.material()));
        }
        check(realInstructions(keyed) > 2, "a passphrase-bound loader must keep its environment lookup");
    }

    // P8: a rejected argument must never carry its value or an untrusted token into the error message.
    private static void p8OptionErrorsNeverEchoValues() {
        String attached = usageError(new String[] {"protect", "--native-key-password=" + MARKER,
            "--input", "in.jar", "--output", "out.jar", "--include", "x"});
        check(!attached.contains(MARKER), "attached-value error leaked the passphrase: " + attached);
        check(attached.contains("--native-key-password"), "attached-value error should still name the option");

        String unknown = usageError(new String[] {"protect", "--totally-unknown=" + MARKER,
            "--input", "in.jar", "--output", "out.jar", "--include", "x"});
        check(!unknown.contains(MARKER), "unknown-token error leaked the value: " + unknown);
        check(unknown.toLowerCase().contains("position"), "unknown-token error should report the position");
    }

    // P9: measurement/toolchain/runtime helpers must not inherit the application-only credential.
    private static void p9HelpersDropApplicationCredential() {
        var builder = new ProcessBuilder("true");
        builder.environment().put("NATIVE_OBFUSCATOR_KEY", MARKER);
        builder.environment().put("PATH_MARKER_KEEP", "keep-me");
        Subprocesses.withoutApplicationCredentials(builder);
        check(!builder.environment().containsKey("NATIVE_OBFUSCATOR_KEY"),
            "helper environment still carried the application key");
        check("keep-me".equals(builder.environment().get("PATH_MARKER_KEEP")),
            "helper environment dropped an unrelated required variable");
    }

    // P1: exactly one build-key source is allowed; mixing them is refused without reading the secret.
    private static void p1SingleKeySource() {
        String message = resolveError(new String[] {"protect", "--input", "in.jar", "--output", "out.jar",
            "--include", "x", "--native-key-password", MARKER, "--native-key-password-stdin"});
        check(message.toLowerCase().contains("single build key source"),
            "mixed key sources should be rejected: " + message);
        check(!message.contains(MARKER), "ambiguity error leaked the passphrase");
    }

    // P4: a supplied key with no consuming component is rejected during option resolution.
    private static void p4RejectUnconsumedKey() {
        String message = resolveError(new String[] {"analyze", "--input", "in.jar", "--include", "x",
            "--native-key-password", MARKER});
        check(message.toLowerCase().contains("nothing in this build consumes it"),
            "an unconsumed key should be rejected: " + message);
        check(!message.contains(MARKER), "no-consumer error leaked the passphrase");
    }

    // P5: build modes whose readers validate the plaintext image reject an encrypted payload early.
    private static void p5RejectUnverifiablePayloadFormats() {
        String harden = resolveError(new String[] {"harden", "--input", "in.jar", "--output", "out.jar",
            "--include", "x", "--native-payload-seed", "1"});
        check(harden.toLowerCase().contains("harden"), "harden + payload seed should be rejected early: " + harden);

        String directory = resolveError(new String[] {"protect", "--input", "in.jar", "--output-directory", "d",
            "--include", "x", "--native-payload-seed", "1"});
        check(directory.contains("--output-directory"),
            "output-directory + payload seed should be rejected early: " + directory);
    }

    // --- helpers ---

    private static MethodNode passphraseMaterial(byte[] classBytes) {
        var node = new ClassNode();
        new ClassReader(classBytes).accept(node, 0);
        for (MethodNode method : node.methods)
            if (method.name.equals("passphraseMaterial")) return method;
        throw new AssertionError("loader has no passphraseMaterial method");
    }

    private static int realInstructions(MethodNode method) {
        int count = 0;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext())
            if (insn.getOpcode() >= 0) count++;
        return count;
    }

    private static AbstractInsnNode firstReal(MethodNode method) {
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext())
            if (insn.getOpcode() >= 0) return insn;
        throw new AssertionError("no real instruction");
    }

    private static String usageError(String[] arguments) {
        try {
            ConfigOptions.parse(arguments);
            throw new AssertionError("expected a usage error");
        } catch (IllegalArgumentException expected) {
            return String.valueOf(expected.getMessage());
        } catch (Exception other) {
            throw new AssertionError("expected IllegalArgumentException, got " + other);
        }
    }

    private static String resolveError(String[] arguments) {
        try {
            ProtectionOptions.resolve(ConfigOptions.parse(arguments));
            throw new AssertionError("expected a rejection");
        } catch (IllegalArgumentException expected) {
            return String.valueOf(expected.getMessage());
        } catch (Exception other) {
            throw new AssertionError("expected IllegalArgumentException, got " + other);
        }
    }

    private static Protector.Config configWithKey(String key) {
        return new Protector.Config(java.nio.file.Path.of("in.jar"), java.nio.file.Path.of("out.jar"),
            java.util.List.of(), java.util.List.of(), java.util.List.of(NativeTarget.host()), null, false, false,
            false, null, null, null, null, 0, 0, 0L, 0, 0L, 0, false, AnalysisConfig.OFF, java.util.List.of(),
            Map.of(), NativeTarget.Limits.DEFAULT, LlvmScope.ALL, JvmTransforms.OFF, MethodSelection.NONE, null, 1,
            "-O2", Map.of(), false, null, null, null, null, false, dev.nativeobfuscator.translate.IntegerVm.Mode.STACK,
            false, 100, null, false, false, false, VmRouting.ALL, false, false,
            dev.nativeobfuscator.translate.CustomIntrinsics.EMPTY, false, ApplicationProfile.JAVA, null, null, null,
            777L, BuildPassphrase.fromLiteral(key));
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
