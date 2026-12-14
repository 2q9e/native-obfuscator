package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.TreeMap;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

final class ClassAliasPlan {
    private static final byte[] DOMAIN = "dev.nativeobfuscator.alias.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ABSURD_DOMAIN = "dev.nativeobfuscator.alias.absurd.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PACKAGE_DOMAIN = "dev.nativeobfuscator.alias.package.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final String LETTERS = "BDFGHJKLMNPQRSTVWXYZ";
    private static final String DIGITS = "23456789";
    private static final List<String> ABSURD_DESCRIPTORS = List.of(
        "Baffled", "Crooked", "Drowsy", "Fizzy", "Grumpy", "Invisible",
        "Lopsided", "Noisy", "Pickled", "Sleepy", "Velvet", "Wobbly");
    private static final List<String> ABSURD_OBJECTS = List.of(
        "Accordion", "Apricot", "Biscuit", "Cactus", "Compass", "Kettle",
        "Lantern", "Octopus", "Pancake", "Teapot", "Trombone", "Turnip");
    private static final int MAX_NAME_LENGTH = 1024;
    private static final int MAX_RELOCATED_FILENAME_LENGTH = 240;
    private static final int MAX_MAP_BYTES = 1024 * 1024;
    private static final int MAX_COLLISION_ATTEMPTS = 32;
    private static final String CLASS_SUFFIX = ".class";
    private static final Pattern IDENTIFIER = Pattern.compile("\\p{javaJavaIdentifierStart}\\p{javaJavaIdentifierPart}*");

    private ClassAliasPlan() {}

    static Map<String, String> plan(Map<String, byte[]> entries, List<Pattern> includes, long seed,
                                    boolean absurd, ApplicationProfile profile) throws IOException {
        if (includes.isEmpty()) throw new IOException("Select at least one class owner for alias planning");
        var matched = new boolean[includes.size()];
        var paths = ClassPaths.layout(entries).classes();
        var owners = new TreeMap<String, List<String>>();
        paths.forEach((entry, path) -> {
            String owner = ClassPaths.className(path);
            owners.computeIfAbsent(owner, ignored -> new ArrayList<>()).add(entry);
        });
        var taken = occupiedPaths(entries.keySet());
        taken.addAll(occupiedPaths(paths.values()));
        var aliases = new LinkedHashMap<String, String>();
        int mapBytes = 0;
        for (var group : owners.entrySet()) {
            String owner = group.getKey();
            if (!matches(owner, includes, matched)) continue;
            for (String entry : group.getValue()) requireTopLevel(entry, owner, entries.get(entry));
            String alias = chooseAlias(owner, seed, taken, absurd, packagePrefix(owner), null);
            mapBytes += (owner + "=" + alias + "\n").getBytes(StandardCharsets.UTF_8).length;
            if (mapBytes > MAX_MAP_BYTES) throw new IOException("Generated class map exceeds size limit");
            aliases.put(owner, alias);
        }
        requireMatches(includes, matched);

        // Validate against the same bytecode and loader rules used during protection.
        ClassPaths.remap(entries, aliases, profile);
        return Collections.unmodifiableMap(aliases);
    }

    static Map<String, String> planRelocation(Map<String, byte[]> entries, List<Pattern> includes, long seed,
                                              boolean absurd, ApplicationProfile profile) throws IOException {
        if (includes.isEmpty()) throw new IOException("Select at least one class owner for alias planning");
        var layout = ClassPaths.layout(entries);
        layout.requirePackageRelocation();
        var owners = layout.classes().values().stream().map(ClassPaths::className).sorted().toList();
        var matched = new boolean[includes.size()];
        var packages = new LinkedHashMap<String, String>();
        for (String owner : owners) {
            if (matches(owner, includes, matched)) packages.putIfAbsent(packagePrefix(owner), "");
        }
        requireMatches(includes, matched);

        // Reserve the entire destination directory, including case variants, resources and explicit directories.
        var roots = new HashSet<String>();
        for (String path : entries.keySet()) {
            int slash = path.indexOf('/');
            String root = slash < 0 ? path : path.substring(0, slash);
            roots.add(root.toLowerCase(Locale.ROOT).replaceFirst("[ .]+$", ""));
        }
        for (var source : packages.entrySet())
            source.setValue(choosePackage(source.getKey(), seed, roots));

        var aliases = new LinkedHashMap<String, String>();
        var taken = new HashSet<String>();
        var ordinals = new HashMap<String, Integer>();
        int mapBytes = 0;
        for (String owner : owners) {
            String prefix = packages.get(packagePrefix(owner));
            if (prefix == null) continue;
            String simpleName = owner.substring(owner.lastIndexOf('/') + 1);
            String entry = owner + CLASS_SUFFIX;
            boolean packageInfo = simpleName.equals("package-info");
            ClassNode node = readHeader(entry, owner, entries.get(entry), packageInfo);
            Enclosure enclosure = enclosure(node);
            String alias;
            if (packageInfo && enclosure == null) {
                alias = prefix + simpleName;
            } else if (enclosure == null) {
                alias = chooseAlias(owner, seed, taken, absurd, prefix, simpleName);
            } else {
                String outer = enclosure.outer();
                String outerAlias = aliases.get(outer);
                // Conventional binary names sort after their enclosing class.
                if (packageInfo || !owner.startsWith(outer + "$") || outerAlias == null)
                    throw new IOException("Package relocation requires a nested class under its enclosing class: " + owner);
                prefix = outerAlias + "$";
                if (enclosure.local()) prefix += ordinals.merge(outer, 1, Integer::sum);
                alias = enclosure.name() == null ? prefix
                    : chooseAlias(owner, seed, taken, absurd, prefix, enclosure.name());
            }
            // Generated owners are ASCII, so the filename's character count is also its byte count.
            if (alias.length() - alias.lastIndexOf('/') - 1 + CLASS_SUFFIX.length() > MAX_RELOCATED_FILENAME_LENGTH)
                throw new IOException("Generated relocated class filename exceeds "
                    + MAX_RELOCATED_FILENAME_LENGTH + " bytes for " + owner);
            mapBytes += (owner + "=" + alias + "\n").getBytes(StandardCharsets.UTF_8).length;
            if (mapBytes > MAX_MAP_BYTES) throw new IOException("Generated class map exceeds size limit");
            aliases.put(owner, alias);
        }
        ClassPaths.remap(entries, aliases, profile);
        return Collections.unmodifiableMap(aliases);
    }

    private record Enclosure(String outer, boolean local, String name) {}

    private static Enclosure enclosure(ClassNode node) throws IOException {
        Enclosure result = null;
        for (var inner : node.innerClasses) {
            if (!node.name.equals(inner.name)) continue;
            boolean local = inner.outerName == null;
            String outer = local ? node.outerClass : inner.outerName;
            if (result != null || outer == null || (!local && (node.outerClass != null || inner.innerName == null)))
                throw new IOException("Invalid nesting metadata for package relocation: " + node.name);
            result = new Enclosure(outer, local, inner.innerName);
        }
        if (result == null && node.outerClass != null)
            throw new IOException("Missing InnerClasses entry for package relocation: " + node.name);
        return result;
    }

    private static boolean matches(String owner, List<Pattern> includes, boolean[] matched) {
        boolean selected = false;
        for (int i = 0; i < includes.size(); i++) {
            if (includes.get(i).matcher(owner).matches()) {
                matched[i] = true;
                selected = true;
            }
        }
        return selected;
    }

    private static void requireMatches(List<Pattern> includes, boolean[] matched) throws IOException {
        for (int i = 0; i < matched.length; i++)
            if (!matched[i]) throw new IOException("Class alias selector matched no classes: " + includes.get(i));
    }

    private static String packagePrefix(String owner) {
        return owner.substring(0, owner.lastIndexOf('/') + 1);
    }

    private static String choosePackage(String source, long seed, Set<String> roots) throws IOException {
        var random = seededRandom(source, seed, PACKAGE_DOMAIN);
        for (int attempt = 0; attempt < MAX_COLLISION_ATTEMPTS; attempt++) {
            String alias = "p" + HexFormat.of().toHexDigits(random.nextLong());
            if (roots.add(alias)) return alias + "/";
        }
        throw new IOException("Cannot allocate a collision-free package alias for " + source);
    }

    private static Set<String> occupiedPaths(Iterable<String> paths) {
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
        ClassNode node = readHeader(entry, owner, bytes, false);
        if (node.outerClass != null || node.nestHostClass != null || node.nestMembers != null && !node.nestMembers.isEmpty()
            || node.innerClasses.stream().anyMatch(inner -> owner.equals(inner.name) || owner.equals(inner.outerName)))
            throw new IOException("Class alias planning requires a top-level class outside a class nest: " + entry);
    }

    private static ClassNode readHeader(String entry, String owner, byte[] bytes, boolean packageInfo) throws IOException {
        String checkedName = packageInfo ? packagePrefix(owner) + "P" : owner;
        if (owner.length() > MAX_NAME_LENGTH || owner.startsWith("java/")
            || owner.startsWith("dev/nativeobfuscator/runtime/") || !validOwner(checkedName)
            || owner.codePoints().anyMatch(Character::isIdentifierIgnorable))
            throw new IOException("Class alias planning requires a regular Java class name: " + entry);
        var node = new ClassNode();
        try {
            new ClassReader(bytes).accept(node, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (RuntimeException invalid) {
            throw new IOException("Invalid class file for alias planning: " + entry, invalid);
        }
        if (!owner.equals(node.name)) throw new IOException("Class name disagrees with JAR path: " + entry);
        return node;
    }

    private static boolean validOwner(String owner) {
        for (String part : owner.split("/", -1))
            if (!IDENTIFIER.matcher(part).matches()) return false;
        return true;
    }

    private static SplittableRandom seededRandom(String key, long seed, byte[] domain) {
        var digest = Archive.sha256();
        digest.update(domain);
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
        byte[] hash = digest.digest(key.getBytes(StandardCharsets.UTF_8));
        return new SplittableRandom(ByteBuffer.wrap(hash).getLong());
    }

    private static String chooseAlias(String owner, long seed, Set<String> taken, boolean absurd,
                                      String prefix, String originalSimpleName) throws IOException {
        var random = seededRandom(owner, seed, absurd ? ABSURD_DOMAIN : DOMAIN);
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
            if (originalSimpleName != null && alias.substring(prefix.length()).equals(originalSimpleName)) continue;
            if (taken.add((alias + CLASS_SUFFIX).toLowerCase(Locale.ROOT))) return alias;
        }
        throw new IOException("Cannot allocate a collision-free class alias for " + owner);
    }
}
