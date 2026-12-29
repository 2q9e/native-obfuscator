package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SplittableRandom;

/**
 * Generates inert resources that blend in with the ordinary metadata a real JAR carries, so an
 * analyst cannot separate the decoys from genuine resources with one grep.
 *
 * <p>Earlier revisions emitted a single, recognisable family: every name matched
 * {@code META-INF/<word>-<word>.<10 hex>.<ext>} and every body was lines of {@code word.word=<hex>}.
 * That is trivially greppable — one regex over the names, or one over the all-random-hex bodies,
 * isolates the whole set regardless of how the individual tokens are seeded. A realistic JAR instead
 * holds a <em>heterogeneous</em> mix of resource shapes, each with its own path convention, folder
 * nesting, content grammar and size profile: {@code ServiceLoader} provider files, Maven
 * {@code pom.properties}/{@code pom.xml}, GraalVM {@code native-image} JSON configs, Spring
 * {@code .imports} lists, reverse-domain {@code .properties}/{@code .json} bundles, index/listing
 * files and build descriptors. This generator reproduces that spread so each decoy individually
 * reads like a plausible real resource and the population as a whole shows the same variety a script
 * would see in any framework-heavy archive. Names, folders and bodies are drawn from a generic
 * vocabulary (no tool-identifying token, no fixed prefix), and everything is a deterministic function
 * of the seed so the protected archive's integrity seal can regenerate and verify the exact set.
 */
final class DecoyResources {
    static final int MAX_COUNT = 1_000;
    static final int MAX_RESOURCE_BYTES = 512;

    private static final int MAX_FILENAME_BYTES = 192;
    private static final int MIN_FILENAME_BYTES = 15;
    private static final long SEED_DOMAIN = 0x6d6574612d646563L;
    private static final String META_INF_FILE = "meta-inf";
    private static final String META_INF = "META-INF/";

    // Generic, framework-neutral vocabulary. None of these is a signature of this tool, and the
    // combinations are wide enough that two decoys rarely share a stem, so there is no constant an
    // analyst can filter on and no single shape that covers the family.
    private static final String[] TLDS = {"com", "org", "io", "net", "dev", "app"};
    private static final String[] ORGS = {
        "acmecorp", "hyperion", "apollo", "nimbus", "vertex", "quasar", "falcon", "orion",
        "cobalt", "zephyr", "aurora", "meridian", "sentinel", "lumen", "cascade", "tessera",
        "ironclad", "northwind", "blueprint", "keystone", "redwood", "skyline", "beacon", "pinnacle"
    };
    private static final String[] PKGS = {
        "core", "common", "internal", "client", "server", "model", "codec", "store", "cache",
        "registry", "transport", "protocol", "format", "parser", "security", "metrics", "logging",
        "spi", "api", "impl", "support", "config", "engine", "session", "channel", "buffer"
    };
    private static final String[] TYPES = {
        "Buffer", "Channel", "Session", "Registry", "Provider", "Factory", "Handler", "Adapter",
        "Codec", "Resolver", "Context", "Manager", "Builder", "Loader", "Parser", "Serializer",
        "Descriptor", "Strategy", "Processor", "Validator", "Mapper", "Dispatcher", "Listener",
        "Filter", "Interceptor", "Converter", "Scheduler", "Allocator", "Connector", "Transport"
    };
    private static final String[] TYPE_SUFFIX = {
        "Service", "Factory", "Provider", "Module", "Plugin", "Extension", "Support", "Registry",
        "Handler", "Strategy"
    };
    private static final String[] CFG_KEYS = {
        "enabled", "timeout", "retries", "maxSize", "bufferSize", "poolSize", "level", "mode",
        "strategy", "threshold", "interval", "capacity", "backoff", "charset", "priority", "weight",
        "ttl", "batchSize", "concurrency", "compression", "verbose", "fallback"
    };
    private static final String[] CHARSETS = {"UTF-8", "US-ASCII", "ISO-8859-1", "UTF-16"};
    private static final String[] MODES = {"strict", "lenient", "auto", "legacy", "native"};
    private static final String[] LEVELS = {"OFF", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"};
    private static final String[] STRATEGIES = {"lru", "fifo", "lifo", "adaptive", "weighted", "random"};
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static final int ARCHETYPES = 9;

    private DecoyResources() {}

    static Map<String, byte[]> generate(Set<String> occupied, long seed, int count) throws IOException {
        Objects.requireNonNull(occupied, "occupied");
        if (count < 0 || count > MAX_COUNT)
            throw new IllegalArgumentException("Resource decoy count must be between 0 and " + MAX_COUNT);
        if (count == 0) return Map.of();

        // Reserve every occupied node (lower-cased, trailing slash dropped) and every ancestor
        // directory of one. A generated file path then collides when a node already sits exactly
        // there, when the path is (or sits above) an existing directory, or when an existing file
        // sits on its parent chain — the three ways a flat ZIP entry can conflict with the tree.
        var nodes = new HashSet<String>();
        var dirs = new HashSet<String>();
        for (String path : occupied) {
            String raw = Objects.requireNonNull(path, "occupied path").toLowerCase(Locale.ROOT);
            boolean explicitDir = raw.endsWith("/");
            String node = explicitDir ? raw.substring(0, raw.length() - 1) : raw;
            if (node.isEmpty()) continue;
            nodes.add(node);
            if (explicitDir) dirs.add(node);
            for (int slash = node.indexOf('/'); slash >= 0; slash = node.indexOf('/', slash + 1))
                dirs.add(node.substring(0, slash));
        }
        if (nodes.contains(META_INF_FILE) && !dirs.contains(META_INF_FILE))
            throw new IOException("Existing file conflicts with META-INF resource directory");

        var random = new SplittableRandom(seed ^ SEED_DOMAIN);
        // A real archive's resources belong to a handful of coherent libraries, not a hundred
        // unrelated vendors. Derive that small set once per build so every decoy is a resource of
        // one of them, with a group/artifact/version that stays consistent across the library's
        // files — the population then looks like an ordinary dependency tree instead of noise an
        // analyst could flag for its implausible diversity.
        Library[] libraries = libraries(random);
        var resources = new LinkedHashMap<String, byte[]>(count);
        for (int index = 0; index < count; index++) {
            // 1. Draw the archetype and its name from the RNG.
            Decoy decoy = build(random, libraries[random.nextInt(libraries.length)]);
            // 2. Resolve any collision with a deterministic counter suffix — NO RNG is consumed
            //    here, so the body drawn in step 3 is independent of how crowded the archive is.
            String path = place(decoy.stem(), decoy.extension(), nodes, dirs);
            if (path.length() - META_INF.length() > MAX_FILENAME_BYTES)
                throw new IOException("Generated resource decoy filename exceeds the size limit");
            // 3. Draw the body.
            byte[] payload = clamp(decoy.body());
            resources.put(path, payload);
        }
        return Collections.unmodifiableMap(resources);
    }

    /** A chosen archetype: the path up to the extension, the extension (may be empty), and the body. */
    private record Decoy(String stem, String extension, List<String> body) {}

    /** A synthetic dependency the decoys belong to: stable group/artifact/version across a build. */
    private record Library(String domain, String group, String artifact, String version) {}

    private static Library[] libraries(SplittableRandom r) {
        int count = 4 + r.nextInt(9);   // 4..12 coherent libraries per build
        var libs = new ArrayList<Library>(count);
        var domains = new HashSet<String>();
        for (int i = 0; i < count; i++) {
            String domain = domain(r);
            // Keep each vendor distinct so the build reads like several real dependencies.
            for (int guard = 0; !domains.add(domain) && guard < 8; guard++) domain = domain(r);
            String group = r.nextBoolean() ? domain : domain + '.' + pick(r, PKGS);
            libs.add(new Library(domain, group, artifact(r, domain), version(r)));
        }
        return libs.toArray(Library[]::new);
    }

    private static Decoy build(SplittableRandom r, Library lib) {
        switch (r.nextInt(ARCHETYPES)) {
            case 0: {   // java.util.ServiceLoader provider file: interface path, implementation lines.
                String iface = fqcn(r, lib);
                var body = new ArrayList<String>();
                int impls = 1 + r.nextInt(4);
                for (int i = 0; i < impls; i++) body.add(fqcn(r, lib));
                return new Decoy(META_INF + "services/" + iface, "", body);
            }
            case 1: {   // Maven pom.properties under META-INF/maven/<group>/<artifact>/.
                var body = List.of(
                    "#" + lib.artifact() + " build descriptor",
                    "groupId=" + lib.group(),
                    "artifactId=" + lib.artifact(),
                    "version=" + lib.version());
                return new Decoy(META_INF + "maven/" + lib.group() + "/" + lib.artifact() + "/pom", ".properties", body);
            }
            case 2: {   // Maven pom.xml beside the properties (same coordinates as the library).
                var body = List.of(
                    "<project>",
                    "  <groupId>" + lib.group() + "</groupId>",
                    "  <artifactId>" + lib.artifact() + "</artifactId>",
                    "  <version>" + lib.version() + "</version>",
                    "</project>");
                return new Decoy(META_INF + "maven/" + lib.group() + "/" + lib.artifact() + "/pom", ".xml", body);
            }
            case 3: {   // GraalVM native-image config JSON.
                String kind = pick(r, new String[]{"reflect-config", "resource-config", "proxy-config"});
                List<String> body;
                if (kind.equals("reflect-config")) {
                    var rows = new ArrayList<String>();
                    rows.add("[");
                    int n = 1 + r.nextInt(3);
                    for (int i = 0; i < n; i++)
                        rows.add("  {\"name\":\"" + fqcn(r, lib) + "\",\"allDeclaredConstructors\":true,"
                            + "\"allPublicMethods\":true}" + (i + 1 < n ? "," : ""));
                    rows.add("]");
                    body = rows;
                } else if (kind.equals("resource-config")) {
                    body = List.of(
                        "{\"resources\":{\"includes\":[",
                        "  {\"pattern\":\"\\\\Q" + resourcePattern(r, lib) + "\\\\E\"}",
                        "]}}");
                } else {
                    body = List.of("[[\"" + fqcn(r, lib) + "\",\"" + fqcn(r, lib) + "\"]]");
                }
                return new Decoy(META_INF + "native-image/" + lib.group() + "/" + lib.artifact() + "/" + kind, ".json", body);
            }
            case 4: {   // Spring-style auto-configuration imports: one file per fully-qualified name.
                String key = fqcn(r, lib);
                var body = new ArrayList<String>();
                int impls = 1 + r.nextInt(5);
                for (int i = 0; i < impls; i++) body.add(fqcn(r, lib));
                return new Decoy(META_INF + "spring/" + key, ".imports", body);
            }
            case 5: {   // Reverse-domain .properties bundle with mixed, realistic value types.
                var body = new ArrayList<String>();
                int lines = 3 + r.nextInt(6);
                for (int i = 0; i < lines; i++)
                    body.add(pick(r, PKGS) + '.' + pick(r, CFG_KEYS) + '=' + propertyValue(r, lib));
                return new Decoy(META_INF + lib.domain() + '.' + pick(r, PKGS), ".properties", body);
            }
            case 6: {   // Reverse-domain .json config.
                var body = new ArrayList<String>();
                body.add("{");
                body.add("  \"version\":\"" + lib.version() + "\",");
                int lines = 2 + r.nextInt(4);
                for (int i = 0; i < lines; i++)
                    body.add("  \"" + pick(r, CFG_KEYS) + "\":" + jsonValue(r) + (i + 1 < lines ? "," : ""));
                body.add("}");
                return new Decoy(META_INF + lib.domain() + '.' + pick(r, PKGS), ".json", body);
            }
            case 7: {   // Index / listing file (one package or path per line).
                var body = new ArrayList<String>();
                body.add("# " + lib.artifact() + " index");
                int lines = 2 + r.nextInt(6);
                for (int i = 0; i < lines; i++)
                    body.add(lib.domain().replace('.', '/') + '/' + pick(r, PKGS));
                String ext = pick(r, new String[]{".idx", ".list", ".index"});
                return new Decoy(META_INF + lib.domain() + '.' + pick(r, PKGS), ext, body);
            }
            default: {  // Build/version descriptor: named fields, a short git-style revision among them.
                var body = List.of(
                    "version=" + lib.version(),
                    "revision=" + hex(r, 8),
                    "buildNumber=" + (1 + r.nextInt(5000)));
                return new Decoy(META_INF + lib.domain() + '.' + pick(r, PKGS), ".version", body);
            }
        }
    }

    /** Places {@code stem + extension}, appending {@code _<n>} counters until the path is free. */
    private static String place(String stem, String extension, Set<String> nodes, Set<String> dirs)
            throws IOException {
        for (long attempt = 0; attempt < Integer.MAX_VALUE; attempt++) {
            String candidate = attempt == 0 ? stem + extension : stem + '_' + attempt + extension;
            int tail = candidate.length() - META_INF.length();
            if (tail < MIN_FILENAME_BYTES || tail > MAX_FILENAME_BYTES) continue;
            String lower = candidate.toLowerCase(Locale.ROOT);
            if (!free(lower, nodes, dirs)) continue;
            nodes.add(lower);
            for (int slash = lower.indexOf('/'); slash >= 0; slash = lower.indexOf('/', slash + 1))
                dirs.add(lower.substring(0, slash));
            return candidate;
        }
        throw new IOException("Unable to find an unused META-INF resource name");
    }

    private static boolean free(String lower, Set<String> nodes, Set<String> dirs) {
        if (nodes.contains(lower)) return false;   // a node already sits exactly here
        if (dirs.contains(lower)) return false;    // this path is, or sits above, a directory
        for (int slash = lower.indexOf('/'); slash >= 0; slash = lower.indexOf('/', slash + 1)) {
            String ancestor = lower.substring(0, slash);
            if (nodes.contains(ancestor) && !dirs.contains(ancestor)) return false; // a file is a parent
        }
        return true;
    }

    /** Joins body lines, trailing newline included, trimming whole lines from the end to fit 512 bytes. */
    private static byte[] clamp(List<String> lines) {
        var kept = new ArrayList<>(lines);
        while (true) {
            var text = new StringBuilder();
            for (String line : kept) text.append(line).append('\n');
            byte[] bytes = text.toString().getBytes(StandardCharsets.UTF_8);
            if (bytes.length <= MAX_RESOURCE_BYTES || kept.size() <= 1) {
                // A lone overlong line is truncated outright (keeps the invariant; never happens with
                // the bounded vocabulary above, but the generator must not emit an out-of-bounds body).
                if (bytes.length > MAX_RESOURCE_BYTES) {
                    byte[] cut = new byte[MAX_RESOURCE_BYTES];
                    System.arraycopy(bytes, 0, cut, 0, MAX_RESOURCE_BYTES - 1);
                    cut[MAX_RESOURCE_BYTES - 1] = '\n';
                    return cut;
                }
                return bytes;
            }
            kept.remove(kept.size() - 1);
        }
    }

    private static String pick(SplittableRandom r, String[] pool) {
        return pool[r.nextInt(pool.length)];
    }

    private static String domain(SplittableRandom r) {
        return pick(r, TLDS) + '.' + pick(r, ORGS);
    }

    private static String fqcn(SplittableRandom r, Library lib) {
        var name = new StringBuilder(lib.domain());
        int segments = 1 + r.nextInt(2);
        for (int i = 0; i < segments; i++) name.append('.').append(pick(r, PKGS));
        name.append('.').append(pick(r, TYPES));
        if (r.nextBoolean()) name.append(pick(r, TYPE_SUFFIX));
        return name.toString();
    }

    private static String artifact(SplittableRandom r, String domain) {
        String org = domain.substring(domain.indexOf('.') + 1);   // the vendor part of the domain
        return r.nextBoolean() ? org + '-' + pick(r, PKGS) : org;
    }

    private static String version(SplittableRandom r) {
        String v = (1 + r.nextInt(9)) + "." + r.nextInt(30) + "." + r.nextInt(40);
        return switch (r.nextInt(4)) {
            case 0 -> v + "-SNAPSHOT";
            case 1 -> v + ".Final";
            default -> v;
        };
    }

    private static String resourcePattern(SplittableRandom r, Library lib) {
        return lib.domain().replace('.', '/') + '/' + pick(r, PKGS) + '/' + pick(r, PKGS) + ".dat";
    }

    private static String hex(SplittableRandom r, int digits) {
        var out = new StringBuilder(digits);
        for (int i = 0; i < digits; i++) out.append(HEX[r.nextInt(16)]);
        return out.toString();
    }

    private static String propertyValue(SplittableRandom r, Library lib) {
        return switch (r.nextInt(8)) {
            case 0 -> Boolean.toString(r.nextBoolean());
            case 1 -> Integer.toString(1 + r.nextInt(65536));
            case 2 -> lib.version();
            case 3 -> pick(r, CHARSETS);
            case 4 -> pick(r, MODES);
            case 5 -> pick(r, LEVELS);
            case 6 -> pick(r, STRATEGIES);
            default -> fqcn(r, lib);
        };
    }

    private static String jsonValue(SplittableRandom r) {
        return switch (r.nextInt(4)) {
            case 0 -> Boolean.toString(r.nextBoolean());
            case 1 -> Integer.toString(1 + r.nextInt(65536));
            default -> '"' + pick(r, MODES) + '"';
        };
    }
}
