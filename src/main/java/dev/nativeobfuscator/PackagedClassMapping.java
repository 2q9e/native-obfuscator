package dev.nativeobfuscator;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;

final class PackagedClassMapping {
    private static final Pattern LAYER_ENTRY = Pattern.compile("(?m)^(  - \")([^\"\\r\\n]+)(\")(?=\\r?$)");
    private static final Pattern TOKEN = Pattern.compile("[\\p{javaJavaIdentifierPart}./]+");
    private static final Set<String> PROPERTIES = Set.of("properties", "factories", "components", "handlers", "schemas");
    private static final Set<String> CONFIGURATION = Set.of("xml", "json", "yaml", "yml", "imports", "jsp", "jspx", "tld");
    private static final int CONSTANT_CLASS = 7;
    private static final int CONSTANT_STRING = 8;
    private static final int CONSTANT_NAME_AND_TYPE = 12;

    private PackagedClassMapping() {}

    static Map<String, byte[]> resources(Map<String, byte[]> files, Set<String> internalNames, Set<String> binaryNames,
                                         Map<String, String> renamedEntries) throws IOException {
        var layerPaths = new HashSet<>(Set.of("BOOT-INF/layers.idx", "WEB-INF/layers.idx"));
        var manifest = MultiReleaseArchive.manifest(files);
        if (manifest != null) {
            String layers = manifest.getMainAttributes().getValue("Spring-Boot-Layers-Index");
            if (layers != null) layerPaths.add(layers);
        }
        var names = new HashSet<>(internalNames);
        names.addAll(binaryNames);
        var updated = new LinkedHashMap<String, byte[]>();
        for (var entry : files.entrySet()) {
            String path = entry.getKey();
            if (layerPaths.contains(path)) {
                String source = new String(entry.getValue(), StandardCharsets.UTF_8);
                String rewritten = LAYER_ENTRY.matcher(source).replaceAll(match -> {
                    String value = match.group(2);
                    return Matcher.quoteReplacement(match.group(1) + renamedEntries.getOrDefault(value, value) + match.group(3));
                });
                if (!source.equals(rewritten)) updated.put(path, rewritten.getBytes(StandardCharsets.UTF_8));
            } else if (path.endsWith(".class") && ApplicationArchives.nestedClassPath(path) == null) {
                checkOuterClass(path, entry.getValue(), names);
            } else {
                String extension = path.substring(path.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
                boolean properties = PROPERTIES.contains(extension);
                if (properties || CONFIGURATION.contains(extension)) {
                    String source = new String(entry.getValue(), StandardCharsets.UTF_8);
                    checkText(path, source, names);
                    if (properties) checkProperties(path, source, names);
                }
            }
        }
        return updated;
    }

    private static void checkProperties(String entry, String source, Set<String> names) throws IOException {
        var properties = new Properties();
        try {
            properties.load(new StringReader(source));
        } catch (IllegalArgumentException invalid) {
            throw new IOException("Cannot inspect packaged application configuration " + entry, invalid);
        }
        for (var property : properties.entrySet()) {
            checkText(entry, (String) property.getKey(), names);
            checkText(entry, (String) property.getValue(), names);
        }
    }

    private static void checkOuterClass(String entry, byte[] bytes, Set<String> names) throws IOException {
        try {
            var reader = new ClassReader(bytes);
            var chars = new char[reader.getMaxStringLength()];
            for (int index = 1; index < reader.getItemCount(); index++) {
                int offset = reader.getItem(index);
                if (offset == 0) continue;
                switch (reader.readByte(offset - 1)) {
                    case CONSTANT_CLASS, CONSTANT_STRING -> checkText(entry, reader.readUTF8(offset, chars), names);
                    case CONSTANT_NAME_AND_TYPE -> checkText(entry, reader.readUTF8(offset + 2, chars), names);
                    default -> { }
                }
            }
        } catch (RuntimeException invalid) {
            throw new IOException("Cannot inspect packaged launcher class " + entry, invalid);
        }
    }

    private static void checkText(String entry, String source, Set<String> names) throws IOException {
        var tokens = TOKEN.matcher(source);
        while (tokens.find()) {
            String name = tokens.group();
            if (name.startsWith("/")) name = name.substring(1);
            if (name.endsWith(".class")) name = name.substring(0, name.length() - ".class".length());
            if (names.contains(name) || name.startsWith("L") && names.contains(name.substring(1)))
                throw new IOException("Class map changes a name referenced by packaged entry " + entry + ": " + name);
        }
    }
}
