package dev.nativeobfuscator;

import java.io.IOException;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

record JvmTransforms(Long layoutSeed) {
    static final JvmTransforms OFF = new JvmTransforms(null);

    Set<String> candidates(Map<String, byte[]> files) throws IOException {
        if (layoutSeed == null) return Set.of();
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

    byte[] apply(String entry, byte[] bytes) throws IOException {
        return layoutSeed == null ? bytes : MetadataPresentation.presentClass(entry, bytes, layoutSeed);
    }
}
