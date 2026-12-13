package dev.nativeobfuscator;

import java.io.IOException;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;

/** Compares both native backends under the same input and method selection. */
final class NativeCoverageComparison {
    private NativeCoverageComparison() {}

    record Eligibility(String result, String reason, BridgeFootprint bridges) {
        boolean eligible() { return result.equals("eligible"); }
        boolean excluded() { return result.equals("excluded"); }
    }

    record Method(String method, Eligibility jni, Eligibility vm, String requestedVmMode) {}

    record Summary(String status, int methods, int bothEligible, int jniOnly, int vmOnly, int neither,
                   int excluded, Map<String, Integer> jniRejections, Map<String, Integer> vmRejections) {}

    static Summary analyze(ConfigOptions.Parsed parsed, Consumer<Method> report)
            throws IOException, InterruptedException {
        if (!parsed.scalars().containsKey("--native-vm-seed"))
            throw new IllegalArgumentException("--compare-native-vm requires --native-vm-seed");
        for (var option : parsed.values()) {
            switch (option.flag()) {
                case "--native-vm-include", "--native-vm-exclude", "--native-vm-ratio", "--native-vm-fallback",
                     "--native-vm-include-annotation", "--native-vm-exclude-annotation" ->
                    throw new IllegalArgumentException("--compare-native-vm cannot use " + option.flag());
                default -> {}
            }
        }
        var vmConfig = ProtectionOptions.resolve(parsed, true);
        var jniConfig = ProtectionOptions.resolve(parsed.withoutVm(), true);
        var input = Archive.readWithLayout(jniConfig.input());
        var jni = collect(jniConfig, input);
        var vm = collect(vmConfig, input);
        if (!jni.keySet().equals(vm.keySet()))
            throw new IOException("Method selection changed while comparing JNI and VM coverage");

        int both = 0;
        int jniOnly = 0;
        int vmOnly = 0;
        int neither = 0;
        int excluded = 0;
        var jniRejections = new TreeMap<String, Integer>();
        var vmRejections = new TreeMap<String, Integer>();
        for (var entry : jni.entrySet()) {
            var ordinary = entry.getValue();
            var virtual = vm.get(entry.getKey());
            if (ordinary.eligible() && virtual.eligible()) both++;
            else if (ordinary.eligible()) jniOnly++;
            else if (virtual.eligible()) vmOnly++;
            else if (ordinary.excluded() && virtual.excluded()) excluded++;
            else neither++;
            countRejection(ordinary, jniRejections);
            countRejection(virtual, vmRejections);
            String mode = virtual.excluded() ? null : vmConfig.vmModeFor(entry.getKey()).name().toLowerCase(Locale.ROOT);
            report.accept(new Method(entry.getKey(), ordinary, virtual, mode));
        }
        return new Summary("native-coverage-compared", jni.size(), both, jniOnly, vmOnly, neither, excluded,
            jniRejections, vmRejections);
    }

    private static Map<String, Eligibility> collect(Protector.Config config, Archive.ReadJar input)
            throws IOException, InterruptedException {
        var outcomes = new TreeMap<String, Eligibility>();
        Protector.analyze(config, input, decision -> {
            if ("generated".equals(decision.origin())) return;
            switch (decision.result()) {
                case "eligible", "excluded", "retained", "rejected" ->
                    outcomes.put(decision.method(), new Eligibility(decision.result(), decision.reason(), decision.jvmBridges()));
                default -> {}
            }
        });
        return outcomes;
    }

    private static void countRejection(Eligibility outcome, Map<String, Integer> reasons) {
        if (!outcome.eligible() && !outcome.excluded())
            reasons.merge(outcome.reason(), 1, Integer::sum);
    }
}
