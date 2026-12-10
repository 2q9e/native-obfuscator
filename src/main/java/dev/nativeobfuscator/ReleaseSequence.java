package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;

final class ReleaseSequence {
    private static final int STATE_LIMIT = 128;
    private static final String FORMAT = "release-sequence-v1";
    private static final byte INITIALIZED = 1;

    private ReleaseSequence() {}

    record Approved(long sequence, String sha256) {}

    static Process start(Path directory, Approved requested, ProcessBuilder child, Runnable verified) throws IOException {
        VerifiedLaunch.requirePrivateDirectory(directory);
        Path lock = directory.resolve("sequence.lock");
        if (!Files.notExists(lock, LinkOption.NOFOLLOW_LINKS)) requireRegular(lock);
        Process started = null;
        try (var channel = FileChannel.open(lock, StandardOpenOption.READ, StandardOpenOption.WRITE,
                 StandardOpenOption.CREATE, LinkOption.NOFOLLOW_LINKS);
             var held = channel.lock()) {
            if (!held.isValid()) throw new IOException("Could not lock release sequence state");
            Path state = directory.resolve("sequence");
            Approved previous = read(state);
            boolean initialized = channel.size() != 0;
            if (initialized) {
                var marker = ByteBuffer.allocate(1);
                if (channel.size() != 1 || channel.read(marker) != 1 || marker.get(0) != INITIALIZED)
                    throw new IOException("Invalid release sequence lock marker");
                if (previous == null) throw new IOException("Previously initialized release sequence state is missing");
            }
            if (previous != null) {
                if (requested.sequence() < previous.sequence())
                    throw new IOException("Signed release sequence is below the last accepted sequence " + previous.sequence());
                if (requested.sequence() == previous.sequence() && !requested.sha256().equals(previous.sha256()))
                    throw new IOException("Signed release sequence already identifies a different inventory");
            }
            if (!requested.equals(previous)) write(state, requested);
            if (!initialized) {
                var marker = ByteBuffer.wrap(new byte[] {INITIALIZED});
                while (marker.hasRemaining()) channel.write(marker);
                channel.force(true);
            }
            verified.run();
            started = child.start();
        } catch (IOException | RuntimeException failure) {
            if (started != null) started.destroyForcibly();
            throw failure;
        }
        return started;
    }

    private static Approved read(Path state) throws IOException {
        if (Files.notExists(state, LinkOption.NOFOLLOW_LINKS)) return null;
        requireRegular(state);
        String raw;
        try (var input = Files.newInputStream(state, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(STATE_LIMIT + 1);
            if (bytes.length > STATE_LIMIT) throw new IOException("Release sequence state exceeds its size limit");
            raw = new String(bytes, StandardCharsets.US_ASCII);
        }
        String[] fields = raw.split("\n", -1);
        if (fields.length != 4 || !fields[0].equals(FORMAT) || !fields[2].matches("[0-9a-f]{64}") || !fields[3].isEmpty())
            throw new IOException("Invalid release sequence state");
        try {
            return new Approved(ReleaseManifest.sequence(fields[1]), fields[2]);
        } catch (IllegalArgumentException failure) {
            throw new IOException("Invalid stored release sequence", failure);
        }
    }

    private static void write(Path state, Approved release) throws IOException {
        Path directory = state.getParent();
        boolean posix = Files.getFileStore(directory).supportsFileAttributeView("posix");
        Path temporary = posix
            ? Files.createTempFile(directory, ".sequence-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            : Files.createTempFile(directory, ".sequence-", ".tmp");
        try {
            byte[] raw = (FORMAT + "\n" + release.sequence() + "\n" + release.sha256() + "\n")
                .getBytes(StandardCharsets.US_ASCII);
            try (var channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                var record = ByteBuffer.wrap(raw);
                while (record.hasRemaining()) channel.write(record);
                channel.force(true);
            }
            Files.move(temporary, state, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            if (posix) {
                try (var parent = FileChannel.open(directory, StandardOpenOption.READ)) {
                    parent.force(true);
                }
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static void requireRegular(Path path) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Release sequence state requires a regular file: " + path.getFileName());
    }
}
