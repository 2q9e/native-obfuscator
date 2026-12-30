package net.fabricmc.api;

/**
 * Minimal stand-in for Fabric Loader's {@code net.fabricmc.api.ModInitializer}. The real interface is
 * provided by the loader at runtime, so it is on the harness classpath but is NOT packaged into the mod
 * jar (provided scope). The harness invokes the mod's entrypoint through this interface exactly the way
 * Fabric's loader does: load the class, instantiate it, cast to ModInitializer, call onInitialize().
 */
public interface ModInitializer {
    void onInitialize();
}
