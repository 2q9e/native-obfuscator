package dev.nativeobfuscator;

/** One place that decides which environment variables a helper subprocess of the builder may inherit. */
final class Subprocesses {
    // Variables that carry an application-only secret and must never be forwarded to a measurement,
    // toolchain or runtime-helper subprocess (P9). The protected application receives its key through its
    // own designated launch, not through tools the builder or loader happens to spawn alongside it. A new
    // ProcessBuilder starts with a copy of the current process environment, and redirecting its streams does
    // not restrict that copy, so the removal is explicit here.
    private static final String[] APPLICATION_CREDENTIALS = { "NATIVE_OBFUSCATOR_KEY" };

    private Subprocesses() {}

    /** Removes application-only credentials from {@code builder}'s environment and returns it for chaining. */
    static ProcessBuilder withoutApplicationCredentials(ProcessBuilder builder) {
        var environment = builder.environment();
        for (String name : APPLICATION_CREDENTIALS) environment.remove(name);
        return builder;
    }
}
