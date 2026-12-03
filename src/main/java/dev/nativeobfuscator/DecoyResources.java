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

    private static final long SEED_DOMAIN = 0x6d6574612d646563L;
    private static final String META_INF_FILE = "meta-inf";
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
        for (String path : occupied) reserved.add(Objects.requireNonNull(path, "occupied path").toLowerCase(Locale.ROOT));
        if (reserved.contains(META_INF_FILE))
            throw new IOException("Existing file conflicts with META-INF resource directory");

        var random = new SplittableRandom(seed ^ SEED_DOMAIN);
        var resources = new LinkedHashMap<String, byte[]>(count);
        for (int index = 0; index < count; index++) {
            String adjective = ADJECTIVES[random.nextInt(ADJECTIVES.length)];
            String noun = NOUNS[random.nextInt(NOUNS.length)];
            String suffix = Long.toUnsignedString(random.nextLong(), 36);
            String stem = "META-INF/" + adjective + "-" + noun + "-" + suffix + "-"
                + Integer.toString(index, 36);
            String path = stem + ".txt";
            for (int collision = 1; conflicts(path, reserved); collision++) {
                if (collision == Integer.MAX_VALUE)
                    throw new IOException("Unable to find an unused META-INF resource name");
                path = stem + "-" + Integer.toString(collision, 36) + ".txt";
            }

            byte[] payload = payload(random);
            resources.put(path, payload);
            reserved.add(path.toLowerCase(Locale.ROOT));
        }
        return Collections.unmodifiableMap(resources);
    }

    private static boolean conflicts(String path, Set<String> occupied) {
        String candidate = path.toLowerCase(Locale.ROOT);
        if (occupied.contains(candidate) || occupied.contains(candidate + "/")) return true;
        String childPrefix = candidate + "/";
        for (String existing : occupied) {
            if (existing.startsWith(childPrefix)) return true;
        }
        for (int slash = candidate.indexOf('/'); slash >= 0; slash = candidate.indexOf('/', slash + 1)) {
            if (occupied.contains(candidate.substring(0, slash))) return true;
        }
        return false;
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
