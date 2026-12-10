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
    private static final String[] ADJECTIVES = {
        "askew", "blorpy", "crooked", "drowsy", "flimsy", "gurgling", "hollow", "jittery",
        "lopsided", "mossy", "noisy", "puckered", "quizzical", "rumpled", "squeaky", "tangled",
        "uneven", "wobbly", "zany", "wonky"
    };
    private static final String[] NOUNS = {
        "badger", "beetle", "biscuit", "button", "cobweb", "dumpling", "gasket", "kettle",
        "lantern", "marble", "parsnip", "pocket", "raccoon", "teapot", "turnip", "waffle",
        "widget", "yoyo", "trumpet", "spoon"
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
            var name = new StringBuilder("META-INF/synthetic-decoy--");
            for (int phrase = 0; phrase < 7; phrase++) {
                name.append(ADJECTIVES[random.nextInt(ADJECTIVES.length)])
                    .append('-').append(NOUNS[random.nextInt(NOUNS.length)])
                    .append("--");
            }
            String stem = name.append(Long.toUnsignedString(random.nextLong(), 36))
                .append('-').append(Integer.toString(index, 36)).toString();
            String path = stem + ".txt";
            for (int collision = 1; !reserved.add(path.toLowerCase(Locale.ROOT)); collision++) {
                if (collision == Integer.MAX_VALUE)
                    throw new IOException("Unable to find an unused META-INF resource name");
                path = stem + "-" + Integer.toString(collision, 36) + ".txt";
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
        var text = new StringBuilder();
        int phrases = 3 + random.nextInt(10);
        for (int index = 0; index < phrases; index++) {
            if (index > 0) text.append(index % 2 == 0 ? " ; " : " / ");
            text.append(ADJECTIVES[random.nextInt(ADJECTIVES.length)])
                .append(' ')
                .append(NOUNS[random.nextInt(NOUNS.length)]);
        }
        text.append('\n');
        byte[] bytes = text.toString().getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_RESOURCE_BYTES)
            throw new IOException("Generated resource decoy exceeds the size limit");
        return bytes;
    }
}
