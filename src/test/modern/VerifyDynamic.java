package modern;

import java.lang.invoke.CallSite;
import java.lang.invoke.ConstantCallSite;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.invoke.MutableCallSite;
import java.lang.reflect.Modifier;

public final class VerifyDynamic {
    private static int links;
    private static int constants;
    private static MutableCallSite changeable;

    private VerifyDynamic() {}

    public static CallSite bootstrap(MethodHandles.Lookup caller, String name, MethodType type, int marker)
            throws Throwable {
        if (caller.lookupClass() != DynamicSites.class || marker != 7) throw new AssertionError("wrong bootstrap inputs");
        links++;
        return switch (name) {
            case "calcSwitch" -> changeable = new MutableCallSite(caller.findStatic(DynamicSites.class, "target", type));
            case "calcReference" -> new ConstantCallSite(MethodHandles.identity(String.class));
            case "calcFailure" -> throw new IllegalStateException("expected failure");
            default -> throw new AssertionError(name);
        };
    }

    public static void main(String[] args) throws ReflectiveOperationException {
        boolean expectNative = args[0].equals("native");
        for (var method : DynamicSites.class.getDeclaredMethods()) {
            if (method.getName().startsWith("calc") && Modifier.isNative(method.getModifiers()) != expectNative)
                throw new AssertionError(method);
        }
        if (links != 0 || DynamicSites.calcSwitch(40) != 41 || links != 1) throw new AssertionError("lazy first link");
        if (DynamicSites.numericKernel(7) != 8) throw new AssertionError("integer kernel");
        var replacement = MethodHandles.dropArguments(MethodHandles.constant(int.class, 83), 0, int.class);
        changeable.setTarget(replacement);
        MutableCallSite.syncAll(new MutableCallSite[] {changeable});
        if (DynamicSites.calcSwitch(-10) != 83 || links != 1) throw new AssertionError("mutable relink");
        String value = new String(new char[] {'o', 'k'});
        if (DynamicSites.calcReference(value) != value || links != 2) throw new AssertionError("reference identity");
        for (int i = 0; i < 2; i++) {
            try {
                DynamicSites.calcFailure();
                throw new AssertionError("failed bootstrap succeeded");
            } catch (BootstrapMethodError expected) {
                if (links != 3) throw new AssertionError("relinked failed site", expected);
            }
        }
        verifyConstants();
        System.out.println("lazy linkage, mutable dispatch, shared constants, reference identity and failure replay verified");
    }

    public static Object constant(MethodHandles.Lookup caller, String name, Class<?> type, int marker) {
        if (caller.lookupClass() != DynamicSites.class) throw new AssertionError("wrong constant caller");
        constants++;
        if (name.equals("wide") && type == long.class && marker == 41) return (1L << 37) + marker;
        if (marker != 7) throw new AssertionError("wrong constant argument");
        if (name.equals("leaf") && type == int.class) return 41;
        if (name.equals("reference") && type == String.class) return new String(new char[] {'o', 'k'});
        if (name.equals("failure") && type == int.class) throw new IllegalStateException("expected constant failure");
        throw new AssertionError(name);
    }

    private static void verifyConstants() {
        if (constants != 0 || DynamicSites.calcConstantLong() != (1L << 37) + 41 || constants != 2)
            throw new AssertionError("lazy nested constant linkage");
        if (DynamicSites.calcConstantInt() != 41 || constants != 2)
            throw new AssertionError("shared nested constant linkage");
        String constant = DynamicSites.calcConstantReference();
        if (!constant.equals("ok") || DynamicSites.calcSharedReference() != constant || constants != 3)
            throw new AssertionError("reference constant identity");
        for (int i = 0; i < 2; i++) {
            try {
                DynamicSites.calcConstantFailure();
                throw new AssertionError("failed constant bootstrap succeeded");
            } catch (BootstrapMethodError expected) {
                if (constants != 4) throw new AssertionError("relinked failed constant", expected);
            }
        }
    }
}
