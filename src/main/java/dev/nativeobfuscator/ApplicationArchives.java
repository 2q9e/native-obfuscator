package dev.nativeobfuscator;

import java.util.Set;
import java.util.function.Predicate;

final class ApplicationArchives {
    private static final String BOOT_CLASSES = "BOOT-INF/classes/";
    private static final String WEB_CLASSES = "WEB-INF/classes/";
    private static final String BOOT_LIB = "BOOT-INF/lib/";
    private static final String WEB_LIB = "WEB-INF/lib/";
    private static final String WEB_PROVIDED = "WEB-INF/lib-provided/";
    private static final String BOOT_LOADER = "org/springframework/boot/loader/";

    private ApplicationArchives() {}

    static boolean bootEntry(String entry) {
        return entry.startsWith(BOOT_CLASSES) || entry.startsWith(BOOT_LIB);
    }

    static boolean webEntry(String entry) {
        return entry.startsWith(WEB_CLASSES) || entry.startsWith(WEB_LIB) || entry.startsWith(WEB_PROVIDED);
    }

    static boolean hasNestedLayout(Set<String> paths) {
        return paths.stream().anyMatch(path -> bootEntry(path) || webEntry(path));
    }

    static String nestedClassPath(String entry) {
        if (entry.startsWith(BOOT_CLASSES)) return entry.substring(BOOT_CLASSES.length());
        if (entry.startsWith(WEB_CLASSES)) return entry.substring(WEB_CLASSES.length());
        return null;
    }

    static boolean nestedLibrary(String entry) {
        return entry.regionMatches(true, entry.length() - 4, ".jar", 0, 4)
            && (entry.startsWith(BOOT_LIB) || entry.startsWith(WEB_LIB) || entry.startsWith(WEB_PROVIDED));
    }

    static boolean emptyBootSignatureMarker(String entry, long size, Predicate<String> contains) {
        // Spring Boot emits this empty marker when a nested library is signed.
        return size == 0 && entry.equals("META-INF/BOOT.SF")
            && (contains.test(BOOT_LOADER + "launch/Launcher.class") || contains.test(BOOT_LOADER + "Launcher.class"));
    }
}
