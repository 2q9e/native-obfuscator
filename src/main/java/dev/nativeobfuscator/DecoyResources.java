package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SplittableRandom;

/** Generates inert text resources that do not collide with existing ZIP paths. */
final class DecoyResources {
    static final int MAX_COUNT = 1_000;
    static final int MAX_RESOURCE_BYTES = 512;

    private static final int MAX_FILENAME_BYTES = 192;
    private static final long SEED_DOMAIN = 0x6d6574612d646563L;
    private static final String META_INF_FILE = "meta-inf";
    private static final String META_INF_PREFIX = META_INF_FILE + "/";
    // Plausible resource-name tokens and extensions so decoys read like ordinary build or framework
    // metadata rather than a fixed, greppable family. Names and contents are seed-derived, so two
    // builds share no constant token (the old "synthetic-decoy--" prefix) an analyst can filter on.
    private static final String[] TOKENS = {
        "service", "registry", "provider", "module", "bundle", "catalog", "index", "mapping",
        "codec", "schema", "policy", "factory", "handler", "adapter", "session", "channel",
        "locale", "region", "segment", "resolver", "binding", "context", "profile", "runtime",
        "dataset", "descriptor", "cache", "store", "pool", "router"
    };
    private static final String[] EXTENSIONS = {
        "properties", "cfg", "json", "index", "bin", "dat", "list", "meta"
    };

    private DecoyResources() {}

    static Map<String, byte[]> generate(Set<String> occupied, long seed, int count) throws IOException {
        Objects.requireNonNull(occupied, "occupied");
        if (count < 0 || count > MAX_COUNT)
            throw new IllegalArgumentException("Resource decoy count must be between 0 and " + MAX_COUNT);
        if (count == 0) return Map.of();

        var reserved = new HashSet<String>();
        for (String path : occupied) {
            String folded = Objects.requireNonNull(path, "occupied path").toLowerCase(Locale.ROOT);
            if (folded.equals(META_INF_FILE))
                throw new IOException("Existing file conflicts with META-INF resource directory");
            if (!folded.startsWith(META_INF_PREFIX)) continue;
            // The generator writes flat entries. A directory or any descendant
            // reserves its immediate name under META-INF too.
            int slash = folded.indexOf('/', META_INF_PREFIX.length());
            reserved.add(slash < 0 ? folded : folded.substring(0, slash));
        }

        var random = new SplittableRandom(seed ^ SEED_DOMAIN);
        var resources = new LinkedHashMap<String, byte[]>(count);
        for (int index = 0; index < count; index++) {
            String stem = "META-INF/" + TOKENS[random.nextInt(TOKENS.length)]
                + '-' + TOKENS[random.nextInt(TOKENS.length)]
                + '.' + String.format("%010x", random.nextLong() >>> 24);
            String ext = EXTENSIONS[random.nextInt(EXTENSIONS.length)];
            String path = stem + '.' + ext;
            for (int collision = 1; !reserved.add(path.toLowerCase(Locale.ROOT)); collision++) {
                if (collision == Integer.MAX_VALUE)
                    throw new IOException("Unable to find an unused META-INF resource name");
                path = stem + '-' + Integer.toString(collision, 36) + '.' + ext;
            }
            // The ASCII filename includes the extension and any collision suffix.
            if (path.length() - META_INF_PREFIX.length() > MAX_FILENAME_BYTES)
                throw new IOException("Generated resource decoy filename exceeds the size limit");

            byte[] payload = payload(random);
            resources.put(path, payload);
        }
        return Collections.unmodifiableMap(resources);
    }

    private static byte[] payload(SplittableRandom random) throws IOException {
        // Plausible key=value configuration lines rather than recognizable word-salad.
        var text = new StringBuilder();
        int lines = 2 + random.nextInt(6);
        for (int line = 0; line < lines; line++) {
            text.append(TOKENS[random.nextInt(TOKENS.length)]).append('.')
                .append(TOKENS[random.nextInt(TOKENS.length)]).append('=')
                .append(Long.toHexString(random.nextLong() >>> 24)).append('\n');
        }
        byte[] bytes = text.toString().getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_RESOURCE_BYTES)
            throw new IOException("Generated resource decoy exceeds the size limit");
        return bytes;
    }
}
