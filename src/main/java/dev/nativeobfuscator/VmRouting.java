package dev.nativeobfuscator;

import dev.nativeobfuscator.translate.IntegerVm;
import java.util.List;
import java.util.regex.Pattern;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/** Applies an independent VM gate and optional explicit backend assignments. */
record VmRouting(LlvmScope scope, MethodSelection annotations, List<BackendRule> rules, int dualRatio) {
    static final VmRouting ALL = new VmRouting(LlvmScope.ALL, MethodSelection.NONE, List.of(), 0);

    VmRouting {
        rules = List.copyOf(rules);
    }

    boolean filtered() {
        return scope.enabled() || !annotations.equals(MethodSelection.NONE);
    }

    boolean includes(ClassNode owner, MethodNode method, String signature) {
        return scope.includesMethod(signature) && !annotations.excludes(owner, method)
            && (annotations.includeAnnotation() == null || annotations.includes(owner, method));
    }

    boolean hasBackendRouting() {
        return !rules.isEmpty() || dualRatio != 0;
    }

    IntegerVm.Mode override(String signature) {
        for (int i = rules.size() - 1; i >= 0; i--) {
            BackendRule rule = rules.get(i);
            if (rule.pattern().matcher(signature).matches()) return rule.mode();
        }
        return null;
    }

    record BackendRule(IntegerVm.Mode mode, Pattern pattern) {
        static BackendRule parse(String value) {
            int separator = value.indexOf('=');
            if (separator <= 0 || separator == value.length() - 1)
                throw new IllegalArgumentException("Expected --native-vm-backend MODE=GLOB");
            return new BackendRule(parseMode(value.substring(0, separator), "--native-vm-backend"),
                ConfigOptions.glob(value.substring(separator + 1)));
        }
    }

    static IntegerVm.Mode parseMode(String value, String option) {
        return switch (value) {
            case "stack" -> IntegerVm.Mode.STACK;
            case "register" -> IntegerVm.Mode.REGISTER;
            case "dual" -> IntegerVm.Mode.DUAL;
            default -> throw new IllegalArgumentException("Expected stack, register, or dual for " + option);
        };
    }
}
