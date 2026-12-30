package com.example.evm;

import net.fabricmc.api.ModInitializer;

/**
 * A Fabric entrypoint whose initialization logic lives directly in onInitialize(). With the minecraft
 * profile's default, onInitialize() is lowered into the native numeric VM while this class keeps its name
 * and still implements ModInitializer, so the loader finds and calls it. The result lands in RESULT, which
 * the harness reads back to prove the native body actually ran when invoked through the interface.
 */
public final class ExampleEntrypoint implements ModInitializer {
    /** Written by onInitialize(); read by the harness after the call returns (single-threaded). */
    public static int RESULT = -1;

    @Override
    public void onInitialize() {
        int acc = 0;
        for (int i = 1; i <= 20; i++) {
            acc = acc + SecretLogic.derive(i * 31 + acc);
            acc = acc ^ (acc >>> 5);
        }
        RESULT = acc & 0x7fffffff;
    }
}
