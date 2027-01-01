package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Properties;
import java.util.UUID;

/** The access policy of a release file, independent of its private backup. */
record ReleaseAccess(String mode, String owner, String group) {
    private static final ReleaseAccess NATIVE = new ReleaseAccess("native", "", "");
    private static final ReleaseAccess LEGACY = new ReleaseAccess("legacy", "", "");

    static ReleaseAccess capture(Path release) throws IOException {
        var attrs = attributes(release);
        if (attrs == null) return NATIVE;
        return new ReleaseAccess(PosixFilePermissions.toString(attrs.permissions()),
            attrs.owner().getName(), attrs.group().getName());
    }

    String store(Properties record) {
        String id = UUID.randomUUID().toString();
        record.setProperty("accessId", id);
        record.setProperty("previousPosix", mode);
        record.setProperty("previousOwner", owner);
        record.setProperty("previousGroup", group);
        return backupName(id);
    }

    // Keep the public backup name opaque. A change to just the state fields must
    // not select a different permission set for the same stored backup.
    private String backupName(String id) {
        byte[] description = String.join("\0", id, mode, owner, group).getBytes(StandardCharsets.UTF_8);
        var hash = ByteBuffer.wrap(Archive.sha256().digest(description));
        return "backup-" + new UUID(hash.getLong(), hash.getLong()) + ".jar";
    }

    static ReleaseAccess read(Properties record, Path release) throws IOException {
        String mode = record.getProperty("previousPosix", "");
        if ("1".equals(record.getProperty("version"))) {
            if (mode.isEmpty()) return LEGACY;
            if (!mode.matches("(?:[r-][w-][x-]){3}"))
                throw new IOException("Invalid legacy release permissions");
            // Some v1 records include the mode, but never the original principals.
            // Retain the current owner/group and verify ownership of all state before use.
            var current = capture(release);
            if (current == NATIVE) throw new IOException("Cannot restore POSIX permissions on this filesystem");
            return new ReleaseAccess(mode, current.owner, current.group);
        }
        String id = record.getProperty("accessId", "");
        String owner = record.getProperty("previousOwner", "");
        String group = record.getProperty("previousGroup", "");
        ReleaseAccess access;
        if (mode.equals("native") && owner.isEmpty() && group.isEmpty()) access = NATIVE;
        else if (mode.matches("(?:[r-][w-][x-]){3}") && !owner.isBlank() && !group.isBlank())
            access = new ReleaseAccess(mode, owner, group);
        else throw new IOException("Invalid release access metadata");
        if (!id.matches("[0-9a-f-]{36}") || !record.getProperty("backup", "").equals(access.backupName(id)))
            throw new IOException("Release access metadata does not match the backup");
        return access;
    }

    boolean matches(Path release) throws IOException {
        return this == LEGACY || equals(capture(release));
    }

    void requireCompatible(Path temporary) throws IOException {
        if (this == LEGACY) return;
        var current = capture(temporary);
        if (this == NATIVE && current == NATIVE) return;
        if (!owner.equals(current.owner) || !group.equals(current.group))
            throw new IOException("Cannot preserve the previous release owner and group on this filesystem");
    }

    void checkState(Path stateFile, Path backup) throws IOException {
        if (this == LEGACY || this == NATIVE) return;
        requirePrivate(stateFile.getParent(), "rwx------");
        requirePrivate(stateFile, "rw-------");
        requirePrivate(backup, "rw-------");
    }

    void applyTo(Path temporary, Path stateFile, Path backup) throws IOException {
        if (this == LEGACY) {
            if (attributes(temporary) != null)
                Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString("rw-------"));
            System.err.println("Legacy promotion has no recorded permissions. Restoring with restricted defaults.");
            return;
        }
        requireCompatible(temporary);
        if (this == NATIVE) {
            System.err.println("POSIX permissions are unavailable. Using filesystem-native access rules.");
            return;
        }
        checkState(stateFile, backup);
        Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString(mode));
        if (!matches(temporary)) throw new IOException("Could not restore the previous release permissions");
    }

    private void requirePrivate(Path path, String expected) throws IOException {
        var access = capture(path);
        if (!owner.equals(access.owner) || !expected.equals(access.mode))
            throw new IOException("Promotion state must be private and owned by the release owner");
    }

    private static PosixFileAttributes attributes(Path path) throws IOException {
        var view = Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        return view == null ? null : view.readAttributes();
    }
}
