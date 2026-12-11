import java.lang.reflect.Modifier;

public class VmMemberFixture {
    static class Peer {
        volatile int count;
        int bump(byte delta) { return count + delta; }
    }

    interface Callback { Object map(Object value); }

    static class Derived extends VmMemberFixture {
        @Override int compute(int n) { return n * 4; }
    }

    private Object value;

    private int local(int n) { return n * 3; }
    int compute(int n) { return n + 2; }

    Object vmInstanceFields(Object next) {
        Object previous = value;
        value = next;
        return previous;
    }

    int vmDispatch(VmMemberFixture other, int n) {
        return other.compute(n) + other.local(n);
    }

    static int vmSymbolic(Peer x, int n) {
        x.count = Math.abs(n);
        return x.bump((byte) n) + x.count;
    }

    static Object vmCallback(Callback callback, Object initial, int count) {
        Object value = initial;
        for (int i = 0; i < count; i++) value = callback.map(value);
        return value;
    }

    static String vmTypeCheck(Object value) {
        if (value instanceof String) return (String) value;
        return null;
    }

    static String vmCast(Object value) { return (String) value; }

    static String vmConcat(String label, int count) { return label + " has " + count; }

    static String vmLiteral() { return "vm-encrypted-member-literal-\000-\uD801\uDC00"; }

    static Object[] vmAllocations(int left, int right) {
        return new Object[] {new String[left], new int[left][right]};
    }

    static Object vmThrow(Throwable chosen, int trigger) throws Throwable {
        if (trigger != 0) throw chosen;
        return chosen;
    }

    public static void main(String[] args) throws Throwable {
        boolean nativeExpected = args.length != 0;
        for (var method : VmMemberFixture.class.getDeclaredMethods()) {
            if (method.getName().startsWith("vm"))
                require(Modifier.isNative(method.getModifiers()) == nativeExpected, method.getName());
        }
        var subject = new VmMemberFixture();
        Object token = new Object();
        require(subject.vmInstanceFields(token) == null && subject.vmInstanceFields(null) == token, "field identity");
        require(subject.vmDispatch(subject, 9) == 38 && subject.vmDispatch(new Derived(), 9) == 63,
            "virtual and private dispatch");
        try {
            subject.vmDispatch(null, 4);
            throw new AssertionError("missing receiver check");
        } catch (NullPointerException expected) { }

        var peer = new Peer();
        require(vmSymbolic(peer, -129) == 385 && peer.count == 129, "static call, narrow call and volatile field");
        Object[] toggles = {new Object(), new Object()};
        Callback callback = value -> value == toggles[0] ? toggles[1] : toggles[0];
        require(vmCallback(callback, toggles[0], 40_001) == toggles[1], "reference callback and loop identity");
        var failure = new IllegalStateException("exact callback failure");
        try {
            vmCallback(value -> { throw failure; }, token, 2);
            throw new AssertionError("callback succeeded");
        } catch (IllegalStateException expected) { require(expected == failure, "callback throwable identity"); }

        String text = new String(new char[]{'a', 'b'});
        require(vmTypeCheck(text) == text && vmCast(text) == text && vmTypeCheck(token) == null && vmCast(null) == null,
            "reference checks preserve identity");
        try {
            vmCast(token);
            throw new AssertionError("missing cast check");
        } catch (ClassCastException expected) { }
        require(vmConcat(text, 73).equals("ab has 73"), "dynamic concatenation");
        require(vmLiteral() == vmLiteral().intern(), "interned encrypted literal");
        Object[] allocations = vmAllocations(4, 5);
        require(((String[]) allocations[0]).length == 4 && ((int[][]) allocations[1])[3].length == 5, "array allocations");
        try {
            vmAllocations(0, -1);
            throw new AssertionError("negative trailing dimension accepted");
        } catch (NegativeArraySizeException expected) { }
        require(vmThrow(failure, 0) == failure, "borrowed throwable return");
        try {
            vmThrow(failure, 1);
            throw new AssertionError("explicit throw succeeded");
        } catch (IllegalStateException expected) { require(expected == failure, "explicit throwable identity"); }
        System.out.println("reference fields, dispatch, callbacks, casts, constants, arrays, and throws matched");
    }

    private static void require(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }
}
