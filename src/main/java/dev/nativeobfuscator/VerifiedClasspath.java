package dev.nativeobfuscator;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.StringTokenizer;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import java.util.regex.Pattern;
import java.util.zip.ZipFile;

/** Checks the launcher class path of already verified, private JAR snapshots. */
final class VerifiedClasspath {
    private static final int MAX_NAME_LENGTH = 255;
    private static final int MAX_MANIFEST_BYTES = 65536;
    private static final Pattern JAR_NAME = Pattern.compile("[A-Za-z0-9_-][A-Za-z0-9._-]*\\.[Jj][Aa][Rr]");
    private static final Pattern WINDOWS_DEVICE = Pattern.compile("CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]");
    private static final String JAR_INDEX = "META-INF/INDEX.LIST";
    private static final String LAUNCHER_AGENT = "Launcher-Agent-Class";
    private static final String BOOT_CLASS_PATH = "Boot-Class-Path";
    private static final Set<String> UNIQUE_MAIN_ATTRIBUTES = Set.of(
        "class-path", "main-class", "launcher-agent-class", "boot-class-path", "multi-release",
        "premain-class", "agent-class", "add-exports", "add-opens", "enable-native-access", "sealed",
        "javafx-application-class", "splashscreen-image");

    private VerifiedClasspath() {}

    static void requireName(String name) throws IOException {
        if (name == null || name.length() > MAX_NAME_LENGTH || !JAR_NAME.matcher(name).matches())
            throw new IOException("Verified launch requires simple ASCII JAR basenames");
        // Windows reserves device names even when followed by multiple extensions.
        String stem = name.substring(0, name.indexOf('.')).toUpperCase(Locale.ROOT);
        if (WINDOWS_DEVICE.matcher(stem).matches())
            throw new IOException("Verified launch rejects Windows device name " + name);
    }

    static void verify(Path workspace, String mainName, Set<String> signedNames, boolean allowDependencies)
            throws IOException {
        requireName(mainName);
        var exactNames = new HashSet<String>();
        var portableNames = new HashSet<String>();
        for (String name : signedNames) {
            requireName(name);
            if (!portableNames.add(name.toLowerCase(Locale.ROOT)))
                throw new IOException("Verified launch rejects case-insensitive JAR name collision: " + name);
            exactNames.add(name);
        }
        if (!exactNames.contains(mainName))
            throw new IOException("Main JAR is absent from the signed release inventory: " + mainName);

        var reached = new HashSet<String>();
        var pending = new ArrayDeque<String>();
        reached.add(mainName);
        pending.add(mainName);
        while (!pending.isEmpty()) {
            String name = pending.remove();
            String classPath = inspect(workspace.resolve(name), name.equals(mainName), allowDependencies);
            if (classPath == null) continue;

            // URLClassPath uses the default StringTokenizer delimiters for this attribute.
            var tokens = new StringTokenizer(classPath);
            while (tokens.hasMoreTokens()) {
                String dependency = tokens.nextToken();
                requireName(dependency);
                if (!exactNames.contains(dependency))
                    throw new IOException("Verified launch Class-Path in " + name + " references unsigned JAR " + dependency);
                if (reached.add(dependency)) pending.add(dependency);
            }
        }

        if (reached.size() != exactNames.size()) {
            var unreachable = exactNames.stream().filter(name -> !reached.contains(name)).sorted().toList();
            throw new IOException("Verified launch found unreachable signed JARs: " + unreachable);
        }
    }

    private static String inspect(Path snapshot, boolean main, boolean allowDependencies) throws IOException {
        if (!Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Verified launch requires a regular JAR snapshot: " + snapshot.getFileName());
        try (var jar = new JarFile(snapshot.toFile(), false, ZipFile.OPEN_READ, JarFile.runtimeVersion())) {
            // Enumerate actual ZIP entries before JarFile can inspect the manifest for multi-release lookup.
            JarEntry manifestEntry = null;
            boolean hasIndex = false;
            for (var entries = jar.entries(); entries.hasMoreElements();) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                String entryName = entry.isDirectory() ? name.substring(0, name.length() - 1) : name;
                if (JarFile.MANIFEST_NAME.equalsIgnoreCase(entryName)) {
                    if (manifestEntry != null)
                        throw new IOException("Verified launch rejects duplicate JAR manifests");
                    manifestEntry = entry;
                }
                if (JAR_INDEX.equalsIgnoreCase(entryName)) hasIndex = true;
            }

            if (main && manifestEntry == null)
                throw new IOException("Verified launch requires a bounded JAR manifest");
            Attributes attributes = manifestEntry == null ? new Attributes() : readMainAttributes(jar, manifestEntry);
            String classPath = attributes.getValue(Attributes.Name.CLASS_PATH);
            if (!allowDependencies && classPath != null)
                throw new IOException("Verified launch rejects manifest attribute Class-Path");
            if (attributes.getValue(LAUNCHER_AGENT) != null)
                throw new IOException("Verified launch rejects manifest attribute " + LAUNCHER_AGENT);
            if (attributes.getValue(BOOT_CLASS_PATH) != null)
                throw new IOException("Verified launch rejects manifest attribute " + BOOT_CLASS_PATH);
            if (hasIndex)
                throw new IOException("Verified launch rejects JAR indexes with external resolution");
            if (main) requireMainClass(jar, attributes);
            return classPath;
        }
    }

    private static Attributes readMainAttributes(JarFile jar, JarEntry entry) throws IOException {
        if (!JarFile.MANIFEST_NAME.equals(entry.getName()))
            throw new IOException("Verified launch rejects a noncanonical JAR manifest entry");
        long size = entry.getSize();
        if (size < 0 || size > MAX_MANIFEST_BYTES)
            throw new IOException("Verified launch requires a bounded JAR manifest");
        byte[] bytes;
        try (var input = jar.getInputStream(entry)) {
            bytes = input.readNBytes(MAX_MANIFEST_BYTES + 1);
        }
        if (bytes.length != size)
            throw new IOException("Verified launch found an invalid JAR manifest size");

        rejectDuplicateMainAttributes(bytes);
        return new Manifest(new ByteArrayInputStream(bytes)).getMainAttributes();
    }

    private static void rejectDuplicateMainAttributes(byte[] bytes) throws IOException {
        // Inspect physical headers before Manifest merges them. The JDK parses and unfolds the values.
        var seen = new HashSet<String>();
        try (var reader = new BufferedReader(new InputStreamReader(new ByteArrayInputStream(bytes),
                StandardCharsets.ISO_8859_1))) {
            String line;
            while ((line = reader.readLine()) != null && !line.isEmpty()) {
                int colon = line.indexOf(':');
                if (line.charAt(0) == ' ' || colon < 1) continue;
                String name = line.substring(0, colon);
                String key = name.toLowerCase(Locale.ROOT);
                if (UNIQUE_MAIN_ATTRIBUTES.contains(key) && !seen.add(key))
                    throw new IOException("Verified launch rejects duplicate manifest attribute " + name);
            }
        }
    }

    private static void requireMainClass(JarFile jar, Attributes attributes) throws IOException {
        String value = attributes.getValue(Attributes.Name.MAIN_CLASS);
        String name = value == null ? "" : value.trim();
        if (!name.isBlank() && !name.startsWith(".") && !name.endsWith(".") && !name.contains("..")
                && name.indexOf('/') < 0 && name.indexOf('\\') < 0 && name.indexOf(';') < 0 && name.indexOf('[') < 0
                && name.chars().noneMatch(Character::isISOControl)) {
            JarEntry entry = jar.getJarEntry(name.replace('.', '/') + ".class");
            if (entry != null && !entry.isDirectory()) return;
        }
        throw new IOException("Verified launch requires a Main-Class packaged in the signed JAR");
    }
}
