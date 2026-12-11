package io.nekohasekai.sagernet.fmt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ChainOutboundTagTest {

    @Test
    fun chainEntryDoesNotReuseASelectorDisplayName() {
        val used = hashSetOf<String>()

        // Selector groups tag the standalone node with its display name.
        val selected = resolveSharedEntryTag("日本东京 0.8x Cornseed 1", used)
        assertEquals("日本东京 0.8x Cornseed 1", selected.tag)
        assertFalse(selected.alreadyEmitted)

        // The same node is later the entry of a chain. The detour must name
        // g-20, which this hop emits. Reusing the display name makes sing-box
        // report dependency[日本东京 0.8x Cornseed 1] not found for outbound[g-15].
        val chained = resolveSharedEntryTag("g-20", used)
        assertEquals("g-20", chained.tag)
        assertFalse(chained.alreadyEmitted)
        assertEquals(setOf("日本东京 0.8x Cornseed 1", "g-20"), used)
    }

    @Test
    fun activeProxyTagIsNotReusedAsTheChainEntry() {
        val used = hashSetOf<String>()
        assertEquals("proxy", resolveSharedEntryTag("proxy", used).tag)
        assertEquals("g-7", resolveSharedEntryTag("g-7", used).tag)
    }

    @Test
    fun repeatedEntryTagGetsAUniqueSuffix() {
        val used = hashSetOf<String>()
        assertEquals("g-9", resolveSharedEntryTag("g-9", used).tag)
        val again = resolveSharedEntryTag("g-9", used)
        assertEquals("g-9-2", again.tag)
        assertFalse(again.alreadyEmitted)
        assertEquals("g-9-3", resolveSharedEntryTag("g-9", used).tag)
    }

    @Test
    fun exitHopKeepsItsOwnTag() {
        val used = hashSetOf("g-7")
        val exit = resolveSharedEntryTag("c-2-7", used)
        assertEquals("c-2-7", exit.tag)
        assertFalse(exit.alreadyEmitted)
    }
}
