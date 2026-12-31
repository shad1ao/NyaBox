package io.nekohasekai.sagernet.fmt

/**
 * sing-box / mbox 1.12+ DNS transports dial like outbounds. Omitting detour
 * already uses a direct dialer, and pointing detour at an empty direct
 * outbound fails at start with "detour to an empty direct outbound makes no sense".
 *
 * Keep detour when the target outbound is not an empty direct, including a
 * direct outbound that sets bind, mark, or other dialer options.
 */
@Suppress("UNCHECKED_CAST")
internal fun stripDnsDetourToEmptyDirect(config: MutableMap<String, Any?>) {
    val emptyDirectTags = emptyDirectOutboundTags(config["outbounds"] as? List<*>)
    val dnsSource = config["dns"] as? Map<*, *> ?: return
    val dns = dnsSource.entries.associate { it.key.toString() to it.value }.toMutableMap()
    config["dns"] = dns
    val servers = dns["servers"] as? List<*> ?: return
    dns["servers"] = servers.map { item ->
        val source = item as? Map<*, *> ?: return@map item
        val server = source.entries.associate { it.key.toString() to it.value }.toMutableMap()
        val detour = server["detour"] as? String
        if (detour != null && detour in emptyDirectTags) {
            server.remove("detour")
        }
        server
    }
}

internal fun emptyDirectOutboundTags(outbounds: List<*>?): Set<String> {
    val emptyDirectTags = HashSet<String>()
    var sawDirectTag = false
    outbounds?.forEachIndexed { index, item ->
        val outbound = item as? Map<*, *> ?: return@forEachIndexed
        val tag = (outbound["tag"] as? String)?.takeIf { it.isNotEmpty() } ?: index.toString()
        if (tag == TAG_DIRECT) sawDirectTag = true
        if (outbound["type"] == "direct" && isEmptyDirectOutbound(outbound)) {
            emptyDirectTags.add(tag)
        }
    }
    // mbox creates an implicit empty direct outbound tagged "direct" when the
    // config does not already provide a default outbound.
    if (!sawDirectTag) emptyDirectTags.add(TAG_DIRECT)
    return emptyDirectTags
}

internal fun isEmptyDirectOutbound(outbound: Map<*, *>): Boolean {
    return outbound.keys.all { key -> key == "type" || key == "tag" }
}
