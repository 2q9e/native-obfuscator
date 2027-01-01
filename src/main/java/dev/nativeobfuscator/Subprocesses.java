package dev.nativeobfuscator;

import java.util.Map;

/** One place that decides which environment variables a helper subprocess of the builder may inherit. */
final class Subprocesses {
    // Worker threads are created inside one CLI build. Only the variable
    // name is inherited, never its value. Restore the caller's scope on exit.
    private static final InheritableThreadLocal<String> BUILD_INPUT = new InheritableThreadLocal<>();

    static final class BuildScope implements AutoCloseable {
        private final String previous = BUILD_INPUT.get();

        BuildScope(String name) {
            if (name == null) BUILD_INPUT.remove();
            else BUILD_INPUT.set(name);
        }

        @Override public void close() {
            if (previous == null) BUILD_INPUT.remove();
            else BUILD_INPUT.set(previous);
        }
    }

    static void forTool(Map<String, String> environment) {
        String input = BUILD_INPUT.get();
        environment.keySet().removeIf(name -> name.equalsIgnoreCase("NATIVE_OBFUSCATOR_KEY")
            || input != null && name.equalsIgnoreCase(input));
    }

    private Subprocesses() {}

    /** Removes application-only credentials from {@code builder}'s environment and returns it for chaining. */
    static ProcessBuilder withoutApplicationCredentials(ProcessBuilder builder) {
        forTool(builder.environment());
        return builder;
    }
}
