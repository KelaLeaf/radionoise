package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class ClientDigestCountsTest {
    @Test
    void countsBlockChangesPerRegion() {
        ClientDigest.clear();
        ClientDigest.countBlockChange(0, 0, 1, 2);
        ClientDigest.countBlockChange(7, 7, 3, 4);
        ClientDigest.countBlockChange(8, 0, 5, 5);
        assertEquals(2, ClientDigest.blocksChanged(0, 0));
        assertEquals(0, ClientDigest.blocksChanged(1, 0));

        ClientDigest.countBlockChange(8, 0, 5, 6);
        ClientDigest.countBlockChange(8, 8, 5, 6);
        assertEquals(1, ClientDigest.blocksChanged(1, 0));
        assertEquals(1, ClientDigest.blocksChanged(1, 1));

        ClientDigest.clear();
        assertEquals(0, ClientDigest.blocksChanged(0, 0));
    }
}
