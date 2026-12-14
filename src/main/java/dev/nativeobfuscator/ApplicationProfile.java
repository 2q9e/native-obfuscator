package dev.nativeobfuscator;

import java.io.IOException;
import java.util.Map;

enum ApplicationProfile {
    JAVA, MINECRAFT;

    static ApplicationProfile parse(String value) {
        if (value == null) return JAVA;
        return switch (value) {
            case "java" -> JAVA;
            case "minecraft" -> MINECRAFT;
            default -> throw new IllegalArgumentException("Expected --application-profile java or minecraft");
        };
    }

    Map<String, String> nativeKeeps(Map<String, byte[]> entries) throws IOException {
        return this == MINECRAFT ? FabricExclusions.from(entries) : Map.of();
    }

    Map<String, String> classKeeps(Map<String, byte[]> entries) throws IOException {
        return this == MINECRAFT ? FabricExclusions.forClassMapping(entries) : Map.of();
    }
}
