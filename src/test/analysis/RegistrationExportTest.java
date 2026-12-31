package dev.nativeobfuscator;

/**
 * Locks the JNI export naming contract that the Python fixtures mirror: the export embeds the full,
 * per-build loader internal name mangled with Java's JNI rules (/ -> _, _ -> _1), not a fixed package (#12).
 */
public final class RegistrationExportTest {
    public static void main(String[] args) {
        // Generated loader names use a per-build package (ModuleArchives.runtimePackage), not
        // dev/nativeobfuscator/runtime, so the export must reflect the actual package.
        String loader = "faba/dufo/Runtime0123456789abcdef0123456789abcdef";
        check(Protector.registrationExport(loader, false)
            .equals("Java_faba_dufo_Runtime0123456789abcdef0123456789abcdef_register0"), "unbound export");
        check(Protector.registrationExport(loader, true)
            .equals("Java_faba_dufo_Runtime0123456789abcdef0123456789abcdef_" + AnalysisRuntime.REGISTER),
            "bound export");
        check(Protector.stringShareExport(loader)
            .equals("Java_faba_dufo_Runtime0123456789abcdef0123456789abcdef_installStringShare0"), "share export");

        // A named-module loader carries an extra package segment, still mangled by '/'.
        check(Protector.registrationExport("faba/dufo/mdead/RuntimeX", false)
            .equals("Java_faba_dufo_mdead_RuntimeX_register0"), "named-module export");

        // Underscores in a name are escaped to _1 (JNI mangling), slashes to _, in that order.
        check(Protector.registrationExport("a_b/C", false).equals("Java_a_1b_C_register0"), "underscore mangling");

        System.out.println("RegistrationExportTest OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
