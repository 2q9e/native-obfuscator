package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

record KernelSnapshot(Path tool) {
    static KernelSnapshot open(Path tool) throws IOException {
        if (!System.getProperty("os.name").equalsIgnoreCase("Linux"))
            throw new IOException("Kernel integrity requires Linux");
        Path executable = tool.toRealPath();
        if (!Files.isRegularFile(executable) || !Files.isExecutable(executable))
            throw new IOException("Kernel integrity tool must be an executable file");
        return new KernelSnapshot(executable);
    }

    String protect(Path path, ArtifactAttestation.Result identity) throws IOException, InterruptedException {
        invoke(List.of(tool.toString(), "enable", "--hash-alg=sha256", path.toString()), false);
        String measurement = measure(path);
        ArtifactAttestation.verifyContents(path, identity);
        requireMeasurement(path, measurement);
        return measurement;
    }

    void requireMeasurement(Path path, String expected) throws IOException, InterruptedException {
        if (!measure(path).equals(expected)) throw new IOException("Kernel integrity measurement changed");
    }

    private String measure(Path path) throws IOException, InterruptedException {
        String output = invoke(List.of(tool.toString(), "measure", path.toString()), true);
        String first = output.split("\\s+", 2)[0];
        if (!first.matches("sha256:[0-9a-f]{64}")) throw new IOException("Invalid kernel SHA-256 measurement");
        return first;
    }

    private static String invoke(List<String> command, boolean capture) throws IOException, InterruptedException {
        var builder = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.environment().keySet().removeIf(key -> {
            String upper = key.toUpperCase(Locale.ROOT);
            return upper.startsWith("LD_") || upper.startsWith("DYLD_");
        });
        Subprocesses.withoutApplicationCredentials(builder);
        if (!capture) builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        Process process = builder.start();
        try {
            if (!process.waitFor(120, TimeUnit.SECONDS)) throw new IOException("Kernel integrity tool timed out");
            if (process.exitValue() != 0) throw new IOException("Kernel integrity tool could not " + command.get(1)
                + " protection for " + Path.of(command.getLast()).getFileName() + " (exit " + process.exitValue() + ")");
            if (!capture) return "";
            try (var input = process.getInputStream()) {
                byte[] output = input.readNBytes(4097);
                if (output.length > 4096) throw new IOException("Kernel integrity measurement output exceeds its limit");
                return new String(output, StandardCharsets.US_ASCII).strip();
            }
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }
}
