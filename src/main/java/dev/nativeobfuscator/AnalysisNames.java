package dev.nativeobfuscator;

import dev.nativeobfuscator.runtime.AnalysisManifest;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.SplittableRandom;

/** Reconstructs names from the trusted input. The name-to-role mapping stays outside the JAR. */
final class AnalysisNames {
    private static final int HELPER_SLOTS = AnalysisNative.MAX_METHODS * (AnalysisNative.MAX_HELPERS_PER_ROOT + 1);
    private static final int UTILITY_SLOTS = AnalysisConfig.Profile.MAXIMUM.maxDecoys;
    private final String[] sections = new String[HELPER_SLOTS + UTILITY_SLOTS];
    private final String[] resources = new String[AnalysisManifest.MAXIMUM_ENTRIES];
    private final String[] utilityOwners = new String[UTILITY_SLOTS];
    private final String[] utilityMethods = new String[UTILITY_SLOTS];

    static AnalysisNames from(Map<String, byte[]> input, long seed) {
        var digest = Archive.sha256();
        digest.update("analysis artifact names v1\0".getBytes(StandardCharsets.US_ASCII));
        var sizes = ByteBuffer.allocate(Long.BYTES);
        digest.update(sizes.putLong(0, seed).array());
        for (String name : input.keySet().stream().filter(path -> path.endsWith(".class")).sorted().toList()) {
            byte[] path = name.getBytes(StandardCharsets.UTF_8);
            byte[] code = input.get(name);
            digest.update(sizes.putInt(0, path.length).putInt(4, code.length).array());
            digest.update(path);
            digest.update(code);
        }
        return new AnalysisNames(ByteBuffer.wrap(digest.digest()));
    }

    private AnalysisNames(ByteBuffer seeds) {
        // COFF image section names have at most eight bytes. All code roles draw from one pool.
        fill(sections, seeds.getLong(), ".", 7, "");
        fill(resources, seeds.getLong(), AnalysisManifest.PREFIX, 9, ".dat");
        fill(utilityOwners, seeds.getLong(), "C", 10, "");
        fill(utilityMethods, seeds.getLong(), "m", 10, "");
    }

    private static void fill(String[] names, long seed, String prefix, int digits, String suffix) {
        var random = new SplittableRandom(seed);
        var used = new HashSet<String>();
        var hex = HexFormat.of();
        for (int i = 0; i < names.length; i++) {
            String name;
            do {
                name = prefix + hex.toHexDigits(random.nextLong()).substring(16 - digits) + suffix;
            } while (!used.add(name));
            names[i] = name;
        }
    }

    String helperSection(int index) { return sections[index]; }
    String utilitySection(int index) { return sections[HELPER_SLOTS + index]; }
    String resource(int index) { return resources[index]; }
    String utilityOwner(int index) { return utilityOwners[index]; }
    String utilityMethod(int index) { return utilityMethods[index]; }
}
