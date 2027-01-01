package dev.nativeobfuscator;

/**
 * Command-planning checks for which native build inputs must be compiled to an object before linking,
 * without invoking Zig or LLVM. The standalone Mach-O linker (ld64.lld, Zig macOS cross-build with the
 * analysis profile) accepts only objects, so a C source must be compiled first on that path; the same is
 * true when Linux size reporting reuses an object. The ordinary compiler-driver path links source
 * directly. Both the payload and the companion build share this decision (#23).
 */
public final class CompanionLinkInputTest {
    public static void main(String[] args) throws Exception {
        // Separate Mach-O linker (both macOS architectures reach it through this flag): always an object.
        check(NativeTarget.requiresCompiledObject(false, false, true), "macOS separate linker needs an object");
        check(NativeTarget.requiresCompiledObject(false, true, true), "macOS separate linker needs an object (sizes)");

        // Ordinary compiler-driver link: source is fine.
        check(!NativeTarget.requiresCompiledObject(false, false, false), "driver path links source directly");
        check(!NativeTarget.requiresCompiledObject(false, true, false), "non-linux driver path links source directly");

        // Linux reuses an object only when per-function sizes are requested.
        check(NativeTarget.requiresCompiledObject(true, true, false), "linux size reporting reuses an object");
        check(!NativeTarget.requiresCompiledObject(true, false, false), "linux without sizes links source directly");

        // The companion build requests no sizes: its decision rests solely on the separate linker.
        check(NativeTarget.requiresCompiledObject(false, false, true), "companion macOS needs an object");
        check(!NativeTarget.requiresCompiledObject(false, false, false), "companion driver path links source directly");

        for (var target : java.util.List.of(NativeTarget.MACOS_X64, NativeTarget.MACOS_ARM64)) {
            target.requireMacosObject(java.nio.file.Path.of("unit.o"));
            try {
                target.requireMacosObject(java.nio.file.Path.of("unit.c"));
                throw new AssertionError("source reached the standalone link");
            } catch (java.io.IOException expected) {
                check(expected.getMessage().contains("compiled object"), "unexpected link diagnostic");
            }
        }
        System.out.println("CompanionLinkInputTest OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
