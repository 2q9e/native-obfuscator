package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The documented JSON value vmRotateDispatch=false must resolve to the same disabled state as the CLI
 * opt-out, be preserved through a layer merge, and be reversible by a later layer (#10).
 */
public final class VmRotateTriStateTest {
    public static void main(String[] args) throws Exception {
        // Field omitted -> rotation on (no opt-out flag).
        check(resolved(parseConfigs("{\"native\":{\"vmSeed\":42}}")), "omitted should resolve true");
        // Explicit true -> on.
        check(resolved(parseConfigs("{\"native\":{\"vmSeed\":42,\"vmRotateDispatch\":true}}")),
            "explicit true should resolve true");
        // Explicit false -> off (the bug: used to resolve true).
        check(!resolved(parseConfigs("{\"native\":{\"vmSeed\":42,\"vmRotateDispatch\":false}}")),
            "explicit false should resolve false");
        // Base true, overlay false -> off.
        check(!resolved(parseConfigs("{\"native\":{\"vmSeed\":42,\"vmRotateDispatch\":true}}",
            "{\"native\":{\"vmRotateDispatch\":false}}")), "base true overlay false should resolve false");
        // Reverse: base false, overlay true -> on.
        check(resolved(parseConfigs("{\"native\":{\"vmSeed\":42,\"vmRotateDispatch\":false}}",
            "{\"native\":{\"vmRotateDispatch\":true}}")), "base false overlay true should resolve true");
        // CLI opt-out -> off.
        check(!resolved(ConfigOptions.parse(new String[] {"harden", "--native-vm-seed", "42",
            "--native-vm-no-rotate-dispatch"})), "CLI opt-out should resolve false");

        // The two spellings together in one layer are rejected as contradictory.
        try {
            parseConfigs("{\"native\":{\"vmSeed\":42,\"vmRotateDispatch\":true,\"vmNoRotateDispatch\":true}}");
            throw new AssertionError("contradictory spellings in one layer should be rejected");
        } catch (Exception expected) {
            // ok
        }

        System.out.println("VmRotateTriStateTest OK");
    }

    // Mirror ProtectionOptions: with a VM seed, rotation is on unless the opt-out spelling is present.
    private static boolean resolved(ConfigOptions.Parsed parsed) {
        return !parsed.scalars().containsKey("--native-vm-no-rotate-dispatch");
    }

    private static ConfigOptions.Parsed parseConfigs(String... layers) throws Exception {
        var arguments = new java.util.ArrayList<String>();
        arguments.add("harden");
        for (String json : layers) {
            Path file = Files.createTempFile("no-config-", ".json");
            Files.write(file, json.getBytes(StandardCharsets.UTF_8));
            file.toFile().deleteOnExit();
            arguments.add("--config");
            arguments.add(file.toString());
        }
        return ConfigOptions.parse(arguments.toArray(new String[0]));
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
