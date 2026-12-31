package io.nekohasekai.sagernet.fmt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsDetourCompatTest {

    @Test
    fun generatedDirectDnsDropsDetourToEmptyDirect() {
        val config = mutableMapOf<String, Any?>(
            "dns" to mutableMapOf<String, Any?>(
                "servers" to mutableListOf(
                    mutableMapOf<String, Any?>("type" to "local", "tag" to "dns-local", "detour" to "direct"),
                    mutableMapOf<String, Any?>(
                        "type" to "https",
                        "tag" to "dns-direct",
                        "server" to "223.5.5.5",
                        "path" to "/dns-query",
                        "detour" to "direct",
                    ),
                    mutableMapOf<String, Any?>(
                        "type" to "https",
                        "tag" to "dns-remote",
                        "server" to "dns.google",
                        "path" to "/dns-query",
                        "domain_resolver" to "dns-direct",
                    ),
                    mutableMapOf<String, Any?>(
                        "type" to "fakeip",
                        "tag" to "dns-fake",
                        "inet4_range" to "198.18.0.0/15",
                    ),
                ),
            ),
            "outbounds" to mutableListOf(
                mutableMapOf<String, Any?>("type" to "mieru", "tag" to "node", "server" to "1.2.3.4"),
                mutableMapOf<String, Any?>("type" to "direct", "tag" to "direct"),
                mutableMapOf<String, Any?>("type" to "direct", "tag" to "bypass"),
            ),
            "route" to mutableMapOf<String, Any?>("default_domain_resolver" to "dns-direct"),
        )

        stripDnsDetourToEmptyDirect(config)

        val servers = ((config["dns"] as Map<*, *>)["servers"] as List<*>).map { it as Map<*, *> }
        assertNull(servers[0]["detour"])
        assertNull(servers[1]["detour"])
        assertEquals("dns-direct", servers[2]["domain_resolver"])
        assertEquals("dns-direct", (config["route"] as Map<*, *>)["default_domain_resolver"])
        assertEquals("mieru", ((config["outbounds"] as List<*>)[0] as Map<*, *>)["type"])
    }

    @Test
    fun nonEmptyDirectAndProxyDetoursStay() {
        val config = mutableMapOf<String, Any?>(
            "dns" to mutableMapOf<String, Any?>(
                "servers" to mutableListOf(
                    mutableMapOf<String, Any?>("type" to "https", "tag" to "dns-direct", "detour" to "direct"),
                    mutableMapOf<String, Any?>("type" to "udp", "tag" to "dns-remote", "detour" to "proxy"),
                    mutableMapOf<String, Any?>("type" to "tls", "tag" to "dns-bypass", "detour" to "bypass"),
                ),
            ),
            "outbounds" to mutableListOf(
                mutableMapOf<String, Any?>("type" to "direct", "tag" to "direct", "bind_interface" to "wlan0"),
                mutableMapOf<String, Any?>("type" to "socks", "tag" to "proxy"),
                mutableMapOf<String, Any?>("type" to "direct", "tag" to "bypass"),
            ),
        )

        stripDnsDetourToEmptyDirect(config)

        val servers = ((config["dns"] as Map<*, *>)["servers"] as List<*>).map { it as Map<*, *> }
        assertEquals("direct", servers[0]["detour"])
        assertEquals("proxy", servers[1]["detour"])
        assertNull(servers[2]["detour"])
    }

    @Test
    fun missingDirectOutboundStillDropsDetourDirect() {
        val tags = emptyDirectOutboundTags(
            listOf(mapOf("type" to "socks", "tag" to "proxy")),
        )
        assertTrue(tags.contains("direct"))
        assertFalse(tags.contains("proxy"))
    }
}
