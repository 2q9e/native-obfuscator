package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

final class ClassAliasPlan {
    private static final byte[] DOMAIN = "dev.nativeobfuscator.alias.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ABSURD_DOMAIN = "dev.nativeobfuscator.alias.absurd.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final String LETTERS = "BDFGHJKLMNPQRSTVWXYZ";
    private static final String DIGITS = "23456789";
    private static final List<String> ABSURD_DESCRIPTORS = List.of(
        "Baffled", "Crooked", "Drowsy", "Fizzy", "Grumpy", "Invisible",
        "Lopsided", "Noisy", "Pickled", "Sleepy", "Velvet", "Wobbly");
    private static final List<String> ABSURD_OBJECTS = List.of(
        "Accordion", "Apricot", "Biscuit", "Cactus", "Compass", "Kettle",
        "Lantern", "Octopus", "Pancake", "Teapot", "Trombone", "Turnip");
    private static final int MAX_NAME_LENGTH = 1024;
    private static final int MAX_MAP_BYTES = 1024 * 1024;
    private static final int MAX_COLLISION_ATTEMPTS = 32;
    private static final String CLASS_SUFFIX = ".class";
    private static final Pattern IDENTIFIER = Pattern.compile("\\p{javaJavaIdentifierStart}\\p{javaJavaIdentifierPart}*");

    private ClassAliasPlan() {}

    static Map<String, String> plan(Map<String, byte[]> entries, List<Pattern> includes, long seed,
                                    boolean absurd) throws IOException {
        if (includes.isEmpty()) throw new IOException("Select at least one class owner for alias planning");
        var matched = new boolean[includes.size()];
        var taken = occupiedPaths(entries.keySet());
        var aliases = new LinkedHashMap<String, String>();
        int mapBytes = 0;
        for (String entry : entries.keySet().stream().filter(name -> name.endsWith(CLASS_SUFFIX)).sorted().toList()) {
            String owner = entry.substring(0, entry.length() - CLASS_SUFFIX.length());
            boolean selected = false;
            for (int i = 0; i < includes.size(); i++) {
                if (includes.get(i).matcher(owner).matches()) {
                    matched[i] = true;
                    selected = true;
                }
            }
            if (!selected) continue;
            requireTopLevel(entry, owner, entries.get(entry));
            String alias = chooseAlias(owner, seed, taken, absurd);
            mapBytes += (owner + "=" + alias + "\n").getBytes(StandardCharsets.UTF_8).length;
            if (mapBytes > MAX_MAP_BYTES) throw new IOException("Generated class map exceeds size limit");
            aliases.put(owner, alias);
        }
        for (int i = 0; i < matched.length; i++) {
            if (!matched[i]) throw new IOException("Class alias selector matched no classes: " + includes.get(i));
        }

        // Validate against the same bytecode and loader rules used during protection.
        ClassPaths.remap(entries, aliases);
        return Collections.unmodifiableMap(aliases);
    }

    private static Set<String> occupiedPaths(Set<String> paths) {
        var taken = new HashSet<String>();
        for (String path : paths) {
            String lower = path.toLowerCase(Locale.ROOT);
            if (lower.endsWith(CLASS_SUFFIX)) taken.add(lower);
            // An alias must not become a file at an existing directory path.
            for (int start = 0, end; (end = lower.indexOf(".class/", start)) >= 0; start = end + 7) {
                taken.add(lower.substring(0, end + CLASS_SUFFIX.length()));
            }
        }
        return taken;
    }

    private static void requireTopLevel(String entry, String owner, byte[] bytes) throws IOException {
        if (owner.length() > MAX_NAME_LENGTH || owner.startsWith("java/")
            || owner.startsWith("dev/nativeobfuscator/runtime/") || !validOwner(owner)
            || owner.codePoints().anyMatch(Character::isIdentifierIgnorable))
            throw new IOException("Class alias planning requires a regular Java class name: " + entry);
        var node = new ClassNode();
        try {
            new ClassReader(bytes).accept(node, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (RuntimeException invalid) {
            throw new IOException("Invalid class file for alias planning: " + entry, invalid);
        }
        if (!owner.equals(node.name)) throw new IOException("Class name disagrees with JAR path: " + entry);
        if (node.outerClass != null || node.nestHostClass != null || node.nestMembers != null && !node.nestMembers.isEmpty()
            || node.innerClasses.stream().anyMatch(inner -> owner.equals(inner.name) || owner.equals(inner.outerName)))
            throw new IOException("Class alias planning requires a top-level class outside a class nest: " + entry);
    }

    private static boolean validOwner(String owner) {
        for (String part : owner.split("/", -1))
            if (!IDENTIFIER.matcher(part).matches()) return false;
        return true;
    }

    private static String chooseAlias(String owner, long seed, Set<String> taken, boolean absurd) throws IOException {
        var digest = Archive.sha256();
        digest.update(absurd ? ABSURD_DOMAIN : DOMAIN);
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
        byte[] classKey = digest.digest(owner.getBytes(StandardCharsets.UTF_8));
        var random = new SplittableRandom(ByteBuffer.wrap(classKey).getLong());
        String prefix = owner.substring(0, owner.lastIndexOf('/') + 1);
        for (int attempt = 0; attempt < MAX_COLLISION_ATTEMPTS; attempt++) {
            var name = new StringBuilder(prefix);
            if (absurd) {
                name.append(ABSURD_DESCRIPTORS.get(random.nextInt(ABSURD_DESCRIPTORS.size())))
                    .append(ABSURD_OBJECTS.get(random.nextInt(ABSURD_OBJECTS.size())))
                    .append(HexFormat.of().toHexDigits(random.nextInt()));
            } else {
                for (int i = 0; i < 7; i++) {
                    name.append(LETTERS.charAt(random.nextInt(LETTERS.length())));
                    name.append(DIGITS.charAt(random.nextInt(DIGITS.length())));
                }
            }
            String alias = name.toString();
            if (alias.length() > MAX_NAME_LENGTH)
                throw new IOException("Generated class alias exceeds name limit for " + owner);
            if (taken.add((alias + CLASS_SUFFIX).toLowerCase(Locale.ROOT))) return alias;
        }
        throw new IOException("Cannot allocate a collision-free class alias for " + owner);
    }
}
