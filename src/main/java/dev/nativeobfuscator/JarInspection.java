package dev.nativeobfuscator;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.regex.Pattern;

final class JarInspection {
    private static final Pattern SIGNATURE = Pattern.compile("META-INF/([^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)",
        Pattern.CASE_INSENSITIVE);
    private static final List<String> MOD_DESCRIPTORS = List.of("fabric.mod.json", "quilt.mod.json",
        "mcmod.info", "META-INF/mods.toml", "META-INF/neoforge.mods.toml");

    record Report(int entries, long expandedBytes, Map<Integer, Integer> classFileVersions,
                  int versionedClasses, int nestedJars, boolean bootLayout, boolean warLayout,
                  boolean multiRelease, boolean moduleDescriptor, boolean signatureEntries,
                  List<String> manifestEntryPoints, List<String> modDescriptors,
                  Map<String, String> minecraftNativeKeeps, Map<String, String> minecraftClassKeeps) {}

    private JarInspection() {}

    static Report inspect(Path path) throws IOException {
        var files = Archive.readLibrary(path);
        var classVersions = new TreeMap<Integer, Integer>();
        int nested = 0;
        int versioned = 0;
        long expandedBytes = 0;
        boolean boot = false;
        boolean war = false;
        boolean modular = false;
        boolean signed = false;
        for (var file : files.entrySet()) {
            String name = file.getKey();
            byte[] data = file.getValue();
            expandedBytes += data.length;
            boot |= ApplicationArchives.bootEntry(name);
            war |= ApplicationArchives.webEntry(name);
            signed |= SIGNATURE.matcher(name).matches()
                && !ApplicationArchives.emptyBootSignatureMarker(name, data.length, files::containsKey);
            if (name.toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) nested++;
            if (!name.endsWith(".class")) continue;
            if (name.startsWith("META-INF/versions/")) versioned++;
            modular |= name.equals("module-info.class")
                || name.startsWith("META-INF/versions/") && name.endsWith("/module-info.class");
            classVersions.merge(classVersion(name, data), 1, Integer::sum);
        }
        byte[] manifest = files.get("META-INF/MANIFEST.MF");
        var attributes = manifest == null ? new Attributes()
            : new Manifest(new ByteArrayInputStream(manifest)).getMainAttributes();
        var entryPoints = List.of("Main-Class", "Start-Class", "Premain-Class", "Agent-Class",
            "Launcher-Agent-Class", "Bundle-Activator").stream().filter(name -> attributes.getValue(name) != null).toList();
        var nativeKeeps = new TreeMap<>(FabricExclusions.from(files));
        var classKeeps = new TreeMap<>(FabricExclusions.forClassMapping(files));
        return new Report(files.size(), expandedBytes, classVersions, versioned, nested, boot, war,
            "true".equalsIgnoreCase(attributes.getValue(Attributes.Name.MULTI_RELEASE)), modular, signed,
            entryPoints, MOD_DESCRIPTORS.stream().filter(files::containsKey).toList(), nativeKeeps, classKeeps);
    }

    private static int classVersion(String name, byte[] data) throws IOException {
        if (data.length < 10 || (data[0] & 0xff) != 0xca || (data[1] & 0xff) != 0xfe
            || (data[2] & 0xff) != 0xba || (data[3] & 0xff) != 0xbe)
            throw new IOException("Invalid class file header: " + name);
        int major = (data[6] & 0xff) << 8 | data[7] & 0xff;
        if (major < 45) throw new IOException("Invalid class file version: " + name);
        return major;
    }
}
