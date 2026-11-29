package io.nekohasekai.sagernet.fmt

/**
 * Tag chosen for one hop, and whether an outbound with that tag is already in the config.
 *
 * The entry hop (the profile closest to the device, last in the resolved chain) is emitted
 * once. A later chain that dials through the same profile must depend on that existing tag.
 * Leaving the detour on the unused "g-<id>" tag makes sing-box refuse to start:
 * dependency[...] not found for outbound[...]. That is what happens when a node is selected
 * on its own after it has also been added to a chain (selector group, or a route that uses
 * the chain).
 */
internal data class SharedEntryHop(
    val tag: String,
    val alreadyEmitted: Boolean,
)

internal fun resolveSharedEntryTag(
    isEntry: Boolean,
    proposedTag: String,
    proxyId: Long,
    globalOutbounds: MutableMap<Long, String>,
): SharedEntryHop {
    if (!isEntry) return SharedEntryHop(proposedTag, false)
    val existing = globalOutbounds[proxyId]
    if (existing != null) return SharedEntryHop(existing, true)
    globalOutbounds[proxyId] = proposedTag
    return SharedEntryHop(proposedTag, false)
}
