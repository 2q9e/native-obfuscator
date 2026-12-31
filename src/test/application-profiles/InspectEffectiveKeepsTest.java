package dev.nativeobfuscator;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * inspect-jar must distinguish detected registrations from effective whole-class JNI exclusions. Under the
 * default a single Fabric/Quilt entrypoint is a preserved class name but not an effective exclusion; Forge
 * roles are both. --minecraft-keep-entrypoints restores the whole-class keep for all (#8).
 */
public final class InspectEffectiveKeepsTest {
    public static void main(String[] args) {
        var detected = new LinkedHashMap<String, String>();
        detected.put("demo/FabricMod", "Fabric entrypoint");
        detected.put("demo/QuiltMod", "Quilt entrypoint");
        detected.put("demo/ForgeMod", "Forge annotated entrypoint");
        detected.put("demo/Widener", "Fabric access widener");

        // Default policy: optional entrypoints are converted (not effective exclusions); everything else stays.
        Map<String, String> def = FabricExclusions.effectiveNativeKeeps(detected, false);
        check(!def.containsKey("demo/FabricMod"), "Fabric entrypoint should not be an effective exclusion by default");
        check(!def.containsKey("demo/QuiltMod"), "Quilt entrypoint should not be an effective exclusion by default");
        check(def.containsKey("demo/ForgeMod"), "Forge role must remain an effective exclusion");
        check(def.containsKey("demo/Widener"), "access widener must remain an effective exclusion");

        // Keep policy: every detected registration is an effective exclusion.
        Map<String, String> keep = FabricExclusions.effectiveNativeKeeps(detected, true);
        check(keep.keySet().equals(detected.keySet()), "keep policy should retain every detected registration");

        // The raw map is never mutated by either call.
        check(detected.size() == 4, "detected map must not be mutated");

        System.out.println("InspectEffectiveKeepsTest OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
