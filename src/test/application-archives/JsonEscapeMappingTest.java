package dev.nativeobfuscator;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Packaged class mapping must treat a class name spelled with valid JSON escapes the same as its literal
 * spelling, so an escaped name still blocks a rename (#16).
 */
public final class JsonEscapeMappingTest {
    private static final Set<String> INTERNAL = Set.of("example/NamedByConfig");
    private static final Set<String> BINARY = Set.of("example.NamedByConfig");

    public static void main(String[] args) throws Exception {
        // Literal spelling in a value is rejected (the control that already worked).
        rejects("{\"handler\":\"example.NamedByConfig\"}", "literal value");
        // Escaped period in a value decodes to the same string and must also be rejected.
        rejects("{\"handler\":\"example\\u002eNamedByConfig\"}", "escaped value");
        // Escaped name used as a JSON key is rejected too.
        rejects("{\"example\\u002eNamedByConfig\":\"x\"}", "escaped key");
        // Escaped spelling inside a nested array is rejected.
        rejects("{\"handlers\":[\"example\\u002eNamedByConfig\"]}", "escaped array element");

        // A different owner is left alone (positive control: build may proceed).
        PackagedClassMapping.resources(json("{\"handler\":\"other\\u002eUnrelated\"}"), INTERNAL, BINARY, Map.of());

        System.out.println("JsonEscapeMappingTest OK");
    }

    private static void rejects(String jsonBody, String label) throws Exception {
        try {
            PackagedClassMapping.resources(json(jsonBody), INTERNAL, BINARY, Map.of());
            throw new AssertionError("should reject " + label);
        } catch (java.io.IOException expected) {
            check(expected.getMessage().contains("Class map changes"), label + ": " + expected.getMessage());
        }
    }

    private static Map<String, byte[]> json(String body) {
        var files = new LinkedHashMap<String, byte[]>();
        files.put("config.json", body.getBytes(StandardCharsets.UTF_8));
        return files;
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
