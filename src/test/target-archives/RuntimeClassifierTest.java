package dev.nativeobfuscator;

import java.util.Set;

/**
 * Only the class at the generated per-build loader path is the runtime. An ordinary application class
 * that merely shares the Runtime<hash> simple name in another package is not, so neither the staging
 * verifier nor the per-target reader may treat it as a (second/misplaced) runtime (#15).
 */
public final class RuntimeClassifierTest {
    public static void main(String[] args) {
        String id = "Runtime00000000000000000000000000000000";

        for (boolean named : new boolean[] {false, true}) {
            var layout = new ModuleArchives.Layout(Set.of(), named, false);
            String loaderEntry = layout.loader(id) + ".class";

            // The real generated loader is recognized.
            check(layout.isGeneratedLoader(loaderEntry, id), "named=" + named + ": real loader must be recognized");
            // The loader always lives below at least two generated package segments.
            check(loaderEntry.chars().filter(c -> c == '/').count() >= 2,
                "named=" + named + ": loader should have a generated package, got " + loaderEntry);

            // An application class with the same simple name in a single package is NOT the loader.
            check(!layout.isGeneratedLoader("demo/" + id + ".class", id),
                "named=" + named + ": a same-named app class must not be the loader");
            // Nor is a top-level class of that name.
            check(!layout.isGeneratedLoader(id + ".class", id),
                "named=" + named + ": a top-level same-named class must not be the loader");
            // The RUNTIME_CLASS heuristic still matches the app class by simple name (so classification
            // cannot rely on the regex alone).
            check(ModuleArchives.RUNTIME_CLASS.matcher("demo/" + id + ".class").matches(),
                "regex should still match the simple name");
        }

        System.out.println("RuntimeClassifierTest OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
