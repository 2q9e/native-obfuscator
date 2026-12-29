package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

public final class DecoyResourcesTest {
    private static final long SEED = 0x12345678abcdefL;
    // The decoys must NOT be one greppable family any more: this is the old fixed shape, and no
    // generated path may match it.
    private static final Pattern LEGACY_SHAPE = Pattern.compile(
        "META-INF/[a-z]+-[a-z]+\\.[0-9a-f]{10}(?:-[0-9a-z]+)?\\.(?:properties|cfg|json|index|bin|dat|list|meta)");
    private static final Pattern ASCII_PATH = Pattern.compile("[0-9A-Za-z./_-]+");

    public static void main(String[] args) throws Exception {
        checkEmptyAndBounds();
        checkDeterministicBoundedResources();
        checkHeterogeneity();
        checkFileAndDirectoryCollisions();
        System.out.println("Resource decoy checks passed");
    }

    private static void checkEmptyAndBounds() throws Exception {
        check(DecoyResources.generate(Set.of(), SEED, 0).isEmpty(), "Zero count generated resources");
        expectIllegalArgument(() -> DecoyResources.generate(Set.of(), SEED, -1));
        expectIllegalArgument(() -> DecoyResources.generate(Set.of(), SEED, DecoyResources.MAX_COUNT + 1));
    }

    private static void checkDeterministicBoundedResources() throws Exception {
        var firstOccupied = new LinkedHashSet<>(List.of("META-INF/", "unrelated/file.bin"));
        var secondOccupied = new LinkedHashSet<>(List.of("unrelated/file.bin", "meta-inf/"));
        Set<String> original = Set.copyOf(firstOccupied);

        Map<String, byte[]> first = DecoyResources.generate(firstOccupied, SEED, DecoyResources.MAX_COUNT);
        Map<String, byte[]> second = DecoyResources.generate(secondOccupied, SEED, DecoyResources.MAX_COUNT);
        Map<String, byte[]> otherSeed = DecoyResources.generate(firstOccupied, SEED + 1, DecoyResources.MAX_COUNT);
        check(first.size() == DecoyResources.MAX_COUNT, "Did not generate the requested count");
        check(new ArrayList<>(first.keySet()).equals(new ArrayList<>(second.keySet())), "Resource order changed for the same seed");
        check(!new ArrayList<>(first.keySet()).equals(new ArrayList<>(otherSeed.keySet())),
            "Changing the seed did not change resource names");
        check(firstOccupied.equals(original), "Generation modified the occupied path set");

        boolean changedForSeed = false;
        var otherPayloads = otherSeed.values().iterator();
        var foldedNames = new HashSet<String>();
        for (var entry : first.entrySet()) {
            String path = entry.getKey();
            byte[] bytes = entry.getValue();
            checkPath(path);
            check(foldedNames.add(path.toLowerCase(Locale.ROOT)), "Generated a case-insensitive duplicate path");
            check(bytes.length > 0 && bytes.length <= DecoyResources.MAX_RESOURCE_BYTES, "Payload size is out of bounds");
            String text = new String(bytes, StandardCharsets.US_ASCII);
            check(Arrays.equals(bytes, text.getBytes(StandardCharsets.US_ASCII)), "Payload is not ASCII text");
            check(text.endsWith("\n"), "Payload is not line-terminated text");
            check(Arrays.equals(bytes, second.get(path)), "Payload changed for the same seed");
            if (!Arrays.equals(bytes, otherPayloads.next())) changedForSeed = true;
        }
        check(changedForSeed, "Changing the seed did not change any payload");
    }

    /** The population must span many resource shapes, come from few coherent vendors, and never
     *  collapse back to the old single greppable family. */
    private static void checkHeterogeneity() throws Exception {
        Map<String, byte[]> decoys = DecoyResources.generate(Set.of(), SEED, DecoyResources.MAX_COUNT);
        var families = new HashSet<String>();
        var vendors = new TreeSet<String>();
        for (String path : decoys.keySet()) {
            check(!LEGACY_SHAPE.matcher(path).matches(), "Decoy still matches the old greppable shape: " + path);
            families.add(family(path));
            vendors.add(vendor(path));
        }
        check(families.size() >= 5, "Decoys are not diverse enough: only families " + families);
        // Coherent dependency set, not a hundred unrelated fake vendors: the reverse-domain roots
        // seen across every path stay bounded by the per-build library count.
        check(vendors.size() <= 24, "Decoys reference too many distinct vendors to look coherent: " + vendors.size());
        check(vendors.size() >= 2, "Decoys all share one vendor: " + vendors);
    }

    private static String family(String path) {
        String tail = path.substring("META-INF/".length());
        if (tail.startsWith("services/")) return "services";
        if (tail.startsWith("maven/")) return "maven";
        if (tail.startsWith("native-image/")) return "native-image";
        if (tail.startsWith("spring/")) return "spring";
        int dot = tail.lastIndexOf('.');
        return dot < 0 ? "none" : tail.substring(dot + 1).replaceAll("[0-9_]+$", "");
    }

    /** The reverse-domain "tld.org" root a path is built around, for the coherence check. */
    private static String vendor(String path) {
        String tail = path.substring("META-INF/".length());
        for (String prefix : new String[]{"services/", "spring/"})
            if (tail.startsWith(prefix)) tail = tail.substring(prefix.length());
        if (tail.startsWith("maven/")) tail = tail.substring("maven/".length());
        if (tail.startsWith("native-image/")) tail = tail.substring("native-image/".length());
        String[] parts = tail.split("[./]");
        return parts.length >= 2 ? parts[0] + '.' + parts[1] : tail;
    }

    private static void checkFileAndDirectoryCollisions() throws Exception {
        var original = DecoyResources.generate(Set.of(), SEED, 1).entrySet().iterator().next();
        String candidate = original.getKey();
        String child = candidate + "/nested.txt";

        var caseCollision = DecoyResources.generate(Set.of(candidate.toUpperCase(Locale.ROOT)), SEED, 1);
        check(caseCollision.keySet().stream().noneMatch(path -> path.equalsIgnoreCase(candidate)),
            "Case-insensitive file collision was not detected");
        check(!DecoyResources.generate(Set.of(candidate + "/"), SEED, 1).containsKey(candidate),
            "Directory entry collision was not detected");
        check(!DecoyResources.generate(Set.of(child), SEED, 1).containsKey(candidate),
            "File-versus-directory prefix conflict was not detected");
        String firstRetry = caseCollision.keySet().iterator().next();
        var secondRetry = DecoyResources.generate(Set.of(candidate.toUpperCase(Locale.ROOT), firstRetry + "/nested.txt"),
            SEED, 1).entrySet().iterator().next();
        checkPath(firstRetry);
        checkPath(secondRetry.getKey());
        check(!secondRetry.getKey().equals(firstRetry) && !secondRetry.getKey().equals(candidate),
            "Collision retry reused a reserved path");
        check(Arrays.equals(original.getValue(), secondRetry.getValue()), "Collision retry changed the payload");
        check(DecoyResources.generate(Set.of("META-INF/"), SEED, 1).size() == 1,
            "An existing META-INF directory prevented adding a child resource");
        expectIOException(() -> DecoyResources.generate(Set.of("meta-inf"), SEED, 1));
    }

    private static void checkPath(String path) {
        check(path.startsWith("META-INF/"), "Resource path is not under META-INF: " + path);
        check(!path.startsWith("META-INF/Runtime"), "Resource path collides with the runtime namespace: " + path);
        check(ASCII_PATH.matcher(path).matches(), "Resource path has unexpected characters: " + path);
        check(!path.contains("..") && !path.endsWith("/"), "Resource path is not a plain file path: " + path);
        check(!path.contains("synthetic") && !path.contains("decoy"),
            "Resource path still carries a fixed signature token");
        int filenameLength = path.length() - "META-INF/".length();
        check(filenameLength >= 15 && filenameLength <= 192, "Resource filename length is out of bounds: " + path);
    }

    private static void expectIllegalArgument(Operation operation) throws Exception {
        try {
            operation.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected an invalid count to be rejected");
    }

    private static void expectIOException(Operation operation) throws Exception {
        try {
            operation.run();
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Expected a conflicting META-INF path to be rejected");
    }

    private static void check(boolean result, String message) {
        if (!result) throw new AssertionError(message);
    }

    @FunctionalInterface
    private interface Operation {
        void run() throws Exception;
    }
}
