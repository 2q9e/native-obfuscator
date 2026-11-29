package dev.nativeobfuscator;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

final class FabricExclusions {
    private static final Pattern DESCRIPTOR_CLASS = Pattern.compile("L([^;]+);");

    private FabricExclusions() {}

    static Map<String, String> from(Map<String, byte[]> jar) throws IOException {
        return from(jar, false);
    }

    static Map<String, String> forClassMapping(Map<String, byte[]> jar) throws IOException {
        return from(jar, true);
    }

    private static Map<String, String> from(Map<String, byte[]> jar, boolean classMapping) throws IOException {
        var classes = new HashMap<String, String>();
        if (jar.containsKey("fabric.mod.json"))
            readMod(jar, classes, "fabric.mod.json", "Fabric", classMapping);
        if (jar.containsKey("quilt.mod.json"))
            readMod(jar, classes, "quilt.mod.json", "Quilt", classMapping);
        return classes;
    }

    private static void readMod(Map<String, byte[]> jar, Map<String, String> classes, String path, String loader,
                                boolean classMapping) throws IOException {
        try {
            JsonObject mod = object(jar, path);
            if (loader.equals("Quilt") && mod.has("quilt_loader"))
                readJsonMetadata(jar, classes, mod.getAsJsonObject("quilt_loader"), loader, classMapping);
            readJsonMetadata(jar, classes, mod, loader, classMapping);
        } catch (RuntimeException e) {
            throw new IOException("Invalid " + loader + " metadata in " + path + ": " + e.getMessage(), e);
        }
    }

    private static void readJsonMetadata(Map<String, byte[]> jar, Map<String, String> classes, JsonObject mod,
                                         String loader, boolean classMapping) throws IOException {
        if (mod.has("entrypoints")) {
            for (var category : mod.getAsJsonObject("entrypoints").entrySet()) {
                var entries = category.getValue();
                if (entries.isJsonArray()) {
                    for (var entry : entries.getAsJsonArray()) readEntrypoint(entry, classes, loader);
                } else {
                    readEntrypoint(entries, classes, loader);
                }
            }
        }
        for (String key : List.of("languageAdapters", "language_adapters")) {
            if (!mod.has(key)) continue;
            for (var adapter : mod.getAsJsonObject(key).entrySet())
                classes.put(adapter.getValue().getAsString().replace('.', '/'), loader + " language adapter");
        }
        for (String key : List.of("mixins", "mixin")) {
            if (!mod.has(key)) continue;
            var configs = mod.get(key);
            if (configs.isJsonArray()) {
                for (var config : configs.getAsJsonArray()) readMixin(jar, classes, mixinPath(config));
            } else {
                readMixin(jar, classes, mixinPath(configs));
            }
        }
        for (String key : List.of("accessWidener", "access_widener")) {
            if (!mod.has(key)) continue;
            var paths = mod.get(key);
            if (paths.isJsonArray()) {
                for (var path : paths.getAsJsonArray())
                    readWidener(jar, classes, path.getAsString(), loader, classMapping);
            } else {
                readWidener(jar, classes, paths.getAsString(), loader, classMapping);
            }
        }
    }

    private static void readEntrypoint(JsonElement entry, Map<String, String> classes, String loader) {
        var value = entry.isJsonObject() ? entry.getAsJsonObject().get("value") : entry;
        String owner = value.getAsString().split("::", 2)[0];
        classes.put(owner.replace('.', '/'), loader + " entrypoint");
    }

    private static String mixinPath(JsonElement config) {
        return config.isJsonObject() ? config.getAsJsonObject().get("config").getAsString() : config.getAsString();
    }

    private static void readMixin(Map<String, byte[]> jar, Map<String, String> classes, String path) throws IOException {
        JsonObject mixin = object(jar, path);
        if (mixin.has("plugin"))
            classes.put(mixin.get("plugin").getAsString().replace('.', '/'), "Mixin plugin");
        String prefix = mixin.has("package") ? mixin.get("package").getAsString() + "." : "";
        for (String group : List.of("mixins", "client", "server")) {
            if (!mixin.has(group)) continue;
            for (JsonElement name : mixin.getAsJsonArray(group))
                classes.put((prefix + name.getAsString()).replace('.', '/'), "Mixin class");
        }
    }

    private static void readWidener(Map<String, byte[]> jar, Map<String, String> classes, String path,
                                    String loader, boolean classMapping) throws IOException {
        byte[] data = jar.get(path);
        if (data == null) throw new IOException("Missing " + loader + " access widener " + path);
        if (data.length > 1024 * 1024) throw new IOException("Oversized " + loader + " access widener " + path);
        String text = new String(data, StandardCharsets.UTF_8);
        for (String line : text.split("\\R")) {
            String[] words = line.split("#", 2)[0].strip().split("\\s+");
            if (words.length < 3 || words[0].equals("accessWidener") || words[0].equals("classTweaker")) continue;
            classes.put(words[2], loader + " access widener target");
            if (classMapping && words.length >= 5)
                keepDescriptorClasses(classes, words[4], loader + " access widener descriptor");
        }
    }

    private static void keepDescriptorClasses(Map<String, String> classes, String descriptor, String reason) {
        var type = DESCRIPTOR_CLASS.matcher(descriptor);
        while (type.find()) classes.putIfAbsent(type.group(1), reason);
    }

    private static JsonObject object(Map<String, byte[]> jar, String name) throws IOException {
        byte[] data = jar.get(name);
        if (data == null || data.length > 1024 * 1024)
            throw new IOException("Missing or oversized Minecraft metadata " + name);
        return JsonParser.parseString(new String(data, StandardCharsets.UTF_8)).getAsJsonObject();
    }
}
