package dev.nativeobfuscator;

import java.io.IOException;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

record JvmTransforms(Long layoutSeed, Long integerSeed) {
    static final JvmTransforms OFF = new JvmTransforms(null, null);

    record Applied(byte[] bytes, boolean layout, boolean integers) {}

    boolean enabled() {
        return layoutSeed != null || integerSeed != null;
    }

    Set<String> candidates(Map<String, byte[]> files) throws IOException {
        if (!enabled()) return Set.of();
        var kept = FabricExclusions.forClassMapping(files).keySet();
        var versioned = Protector.versionedClasses(files.keySet());
        var candidates = new HashSet<String>();
        for (String entry : files.keySet()) {
            if (!entry.endsWith(".class") || entry.equals("module-info.class")
                    || entry.startsWith("META-INF/") || entry.startsWith("BOOT-INF/") || entry.startsWith("WEB-INF/"))
                continue;
            String name = entry.substring(0, entry.length() - ".class".length());
            if (!kept.contains(name) && !versioned.contains(name)) candidates.add(entry);
        }
        return Set.copyOf(candidates);
    }

    Applied apply(String entry, byte[] bytes) throws IOException {
        byte[] masked = integerSeed == null ? bytes : JvmConstantMask.apply(entry, bytes, integerSeed);
        byte[] presented = layoutSeed == null ? masked : MetadataPresentation.presentClass(entry, masked, layoutSeed);
        return new Applied(presented, presented != masked, masked != bytes);
    }
}
