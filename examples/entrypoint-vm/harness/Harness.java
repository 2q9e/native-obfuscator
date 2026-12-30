import net.fabricmc.api.ModInitializer;

/**
 * Invokes a mod's Fabric entrypoint the way the loader does: resolve the class named in fabric.mod.json,
 * instantiate it with its no-arg constructor, cast to ModInitializer, and call onInitialize(). Then read
 * the static RESULT the entrypoint computed and print it. The run script executes this twice - against the
 * plain jar and the protected jar - and asserts the values match, proving the virtualized native
 * onInitialize() runs correctly (native registration happens in the class's injected static initializer,
 * before the loader can construct the class or call the method).
 */
public final class Harness {
    public static void main(String[] args) throws Exception {
        String className = "com.example.evm.ExampleEntrypoint";
        Class<?> entry = Class.forName(className);
        Object instance = entry.getDeclaredConstructor().newInstance();
        if (!(instance instanceof ModInitializer)) {
            System.err.println("FAIL: " + className + " no longer implements net.fabricmc.api.ModInitializer");
            System.exit(2);
        }
        ((ModInitializer) instance).onInitialize();
        int result = entry.getField("RESULT").getInt(null);
        System.out.println("RESULT=" + result);
    }
}
