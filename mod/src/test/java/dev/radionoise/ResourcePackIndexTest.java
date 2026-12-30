package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ResourcePackIndexTest {
    @TempDir Path temp;

    private Path cache() throws IOException {
        Path cache = temp.resolve("cache");
        Files.createDirectories(cache);
        return cache;
    }

    private Path pack() {
        return temp.resolve("resourcepacks/radionoise-test");
    }

    private static String blobOf(String content) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(content.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException error) {
            throw new AssertionError(error);
        }
    }

    private static void writeBlob(Path cache, String content) throws IOException {
        Files.writeString(cache.resolve(blobOf(content)), content);
    }

    private static String entry(String path, String blob) {
        String escaped = path.replace("\\", "\\\\");
        return "{\"path\":\"" + escaped + "\",\"blob\":\"" + blob + "\"}";
    }

    private static String index(String... entries) {
        return "{\"format\":1,\"files\":[" + String.join(",", entries) + "]}";
    }

    private Path writeIndex(Path cache, String json) throws IOException {
        Path index = cache.resolve("index");
        Files.writeString(index, json);
        return index;
    }

    @Test
    void materializesPackAndReusesMatchingFiles() throws IOException {
        Path cache = cache();
        writeBlob(cache, "meta");
        writeBlob(cache, "lang");
        Path index = writeIndex(cache, index(
                entry("pack.mcmeta", blobOf("meta")),
                entry("assets/minecraft/lang/en_us.json", blobOf("lang"))));

        ResourcePackIndex.Result first = ResourcePackIndex.materialize(index, cache, pack());
        assertEquals(2, first.changed());
        assertNull(first.error());
        assertEquals("meta", Files.readString(pack().resolve("pack.mcmeta")));
        assertEquals("lang", Files.readString(pack().resolve("assets/minecraft/lang/en_us.json")));

        ResourcePackIndex.Result second = ResourcePackIndex.materialize(index, cache, pack());
        assertEquals(0, second.changed());
        assertNull(second.error());
    }

    @Test
    void missingBlobWritesNothing() throws IOException {
        Path cache = cache();
        writeBlob(cache, "lang");
        Path index = writeIndex(cache, index(
                entry("pack.mcmeta", blobOf("missing")),
                entry("assets/minecraft/lang/en_us.json", blobOf("lang"))));

        ResourcePackIndex.Result result = ResourcePackIndex.materialize(index, cache, pack());
        assertEquals(-1, result.changed());
        assertTrue(result.error().contains("missing"));
        assertFalse(Files.exists(pack()));
    }

    @Test
    void rejectsUnsafePaths() throws IOException {
        Path cache = cache();
        writeBlob(cache, "x");
        String[] unsafe = {"../escape", "/absolute", "a\\b", "c:d", "..", ""};
        for (String path : unsafe) {
            Path index = writeIndex(cache, index(
                    entry(path, blobOf("x")),
                    entry("pack.mcmeta", blobOf("x"))));
            ResourcePackIndex.Result result = ResourcePackIndex.materialize(index, cache, pack());
            assertEquals(-1, result.changed(), path);
            assertTrue(result.error().startsWith("bad entry"), path + ": " + result.error());
        }
        assertFalse(Files.exists(pack()));
    }

    @Test
    void rejectsMalformedBlobIds() throws IOException {
        Path cache = cache();
        Path index = writeIndex(cache, index(
                entry("pack.mcmeta", "ABC"),
                entry("a.txt", "f".repeat(64))));

        ResourcePackIndex.Result result = ResourcePackIndex.materialize(index, cache, pack());
        assertEquals(-1, result.changed());
        assertTrue(result.error().startsWith("bad entry"));
    }

    @Test
    void requiresPackMetadata() throws IOException {
        Path cache = cache();
        writeBlob(cache, "lang");
        Path index = writeIndex(cache, index(
                entry("assets/minecraft/lang/en_us.json", blobOf("lang"))));

        ResourcePackIndex.Result result = ResourcePackIndex.materialize(index, cache, pack());
        assertEquals(-1, result.changed());
        assertEquals("index has no pack.mcmeta", result.error());
    }

    @Test
    void rejectsUnknownFormat() throws IOException {
        Path cache = cache();
        Path index = writeIndex(cache, "{\"format\":2,\"files\":[]}");

        ResourcePackIndex.Result result = ResourcePackIndex.materialize(index, cache, pack());
        assertEquals(-1, result.changed());
        assertEquals("format is not 1", result.error());
    }

    @Test
    void malformedIndexIsReported() throws IOException {
        Path cache = cache();
        Path index = writeIndex(cache, "not json");

        ResourcePackIndex.Result result = ResourcePackIndex.materialize(index, cache, pack());
        assertEquals(-1, result.changed());
        assertTrue(result.error().startsWith("cannot read index"));
    }

    @Test
    void deleteTreeRemovesDirectoriesAndFiles() throws IOException {
        Path directory = temp.resolve("pack/assets/lang");
        Files.createDirectories(directory);
        Files.writeString(directory.resolve("en_us.json"), "{}");
        ResourcePackIndex.deleteTree(temp.resolve("pack"));
        assertFalse(Files.exists(temp.resolve("pack")));

        Path file = temp.resolve("pack.zip");
        Files.writeString(file, "zip");
        ResourcePackIndex.deleteTree(file);
        assertFalse(Files.exists(file));
        ResourcePackIndex.deleteTree(file);
    }
}
