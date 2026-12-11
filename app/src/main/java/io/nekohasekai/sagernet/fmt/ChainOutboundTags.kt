package io.nekohasekai.sagernet.fmt

/**
 * Tag for one hop. [alreadyEmitted] is always false: the caller writes an outbound
 * with [tag].
 *
 * A later chain must not reuse an earlier tag. In a selector group that tag is often
 * the profile display name, and pointing `detour` at it makes sing-box fail with
 * `dependency[<display name>] not found for outbound[g-<id>]`. If [proposedTag] was
 * already used, a numeric suffix keeps the new outbound unique.
 */
internal data class SharedEntryHop(
    val tag: String,
    val alreadyEmitted: Boolean,
)

internal fun resolveSharedEntryTag(
    proposedTag: String,
    usedTags: MutableSet<String>,
): SharedEntryHop {
    var tag = proposedTag
    var suffix = 2
    while (!usedTags.add(tag)) {
        tag = "$proposedTag-$suffix"
        suffix++
    }
    return SharedEntryHop(tag, false)
}
