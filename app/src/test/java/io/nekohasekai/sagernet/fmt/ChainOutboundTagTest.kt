package io.nekohasekai.sagernet.fmt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ChainOutboundTagTest {

    @Test
    fun selectedNodeThatIsAlsoAChainEntryKeepsItsRealTag() {
        val globals = hashMapOf<Long, String>()

        // The Trojan node is selected on its own. Selector groups tag that
        // outbound with the profile name; a normal connect tags it "proxy".
        val selected = resolveSharedEntryTag(
            isEntry = true,
            proposedTag = "自己",
            proxyId = 7L,
            globalOutbounds = globals,
        )
        assertEquals("自己", selected.tag)
        assertFalse(selected.alreadyEmitted)

        // The same node is the entry of chain "链式". The builder would propose
        // "g-7" and then skip emitting it. The previous hop's detour must use
        // "自己", the tag that was actually written.
        val chained = resolveSharedEntryTag(
            isEntry = true,
            proposedTag = "g-7",
            proxyId = 7L,
            globalOutbounds = globals,
        )
        assertEquals("自己", chained.tag)
        assertTrue(chained.alreadyEmitted)
        assertEquals("自己", globals[7L])
    }

    @Test
    fun activeProxyTagIsWhatTheChainDependsOn() {
        val globals = hashMapOf<Long, String>()
        val selected = resolveSharedEntryTag(true, "proxy", 7L, globals)
        assertEquals("proxy", selected.tag)

        val chained = resolveSharedEntryTag(true, "g-7", 7L, globals)
        assertEquals("proxy", chained.tag)
        assertTrue(chained.alreadyEmitted)
    }

    @Test
    fun exitHopIsNotReplacedByAnotherChainsEntry() {
        val globals = hashMapOf(7L to "自己")

        // Index 0 is the landing profile. It needs its own outbound even when
        // some other chain already used this id as an entry.
        val exit = resolveSharedEntryTag(
            isEntry = false,
            proposedTag = "c-2-7",
            proxyId = 7L,
            globalOutbounds = globals,
        )
        assertEquals("c-2-7", exit.tag)
        assertFalse(exit.alreadyEmitted)
        assertEquals("自己", globals[7L])
    }

    @Test
    fun firstChainEntryIsEmittedUnderTheProposedTag() {
        val globals = hashMapOf<Long, String>()
        val entry = resolveSharedEntryTag(true, "g-9", 9L, globals)
        assertEquals("g-9", entry.tag)
        assertFalse(entry.alreadyEmitted)
        assertEquals("g-9", globals[9L])

        val again = resolveSharedEntryTag(true, "g-9", 9L, globals)
        assertEquals("g-9", again.tag)
        assertTrue(again.alreadyEmitted)
    }
}
