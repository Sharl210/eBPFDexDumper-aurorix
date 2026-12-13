package com.aurorix.ebpfdexdumper

import java.io.File
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import java.util.concurrent.CancellationException

/** Whole-file comparison only. Names, extensions and archive contents are never inspected. */
internal object FileComparison {
    const val MAX_REFERENCES = 32
    const val MAX_FILES = 8192
    private const val MAX_BYTES = 256L * 1024 * 1024
    private const val TOTAL_BYTES = 2L * 1024 * 1024 * 1024

    enum class Verdict { SAME, NO_MATCH, UNCHECKED }

    class Source(val size: Long, val stream: InputStream, val unchanged: () -> Boolean = { true })

    class Report(val referencesRead: Int, val referencesTotal: Int, val verdicts: List<Verdict>) {
        val same = verdicts.count { it == Verdict.SAME }
        val different = verdicts.count { it == Verdict.NO_MATCH }
        val unchecked = verdicts.size - same - different
    }

    // A List has content equality; a ByteArray as a data class field would compare by identity.
    private data class Fingerprint(val length: Long, val sha256: List<Byte>)

    /** Open lazily, one regular file at a time. A failure never supplies a partial digest. */
    fun compare(
        references: List<() -> Source>,
        files: List<() -> Source>,
        checkCancelled: () -> Unit = {},
    ): Report {
        require(references.size in 1..MAX_REFERENCES && files.size <= MAX_FILES)
        val buffer = ByteArray(64 * 1024)
        var remaining = TOTAL_BYTES

        fun fingerprint(open: () -> Source): Fingerprint? {
            checkCancelled()
            return try {
                val source = open()
                source.stream.use { input ->
                    if (source.size !in 0L..minOf(MAX_BYTES, remaining)) return null
                    // Charge even failed reads to bound work when a provider stops partway.
                    remaining -= source.size
                    val digest = MessageDigest.getInstance("SHA-256")
                    var read = 0L
                    while (read < source.size) {
                        checkCancelled()
                        val n = input.read(buffer, 0, minOf(buffer.size.toLong(), source.size - read).toInt())
                        if (n <= 0) return null
                        digest.update(buffer, 0, n)
                        read += n
                    }
                    checkCancelled()
                    if (input.read() != -1 || !source.unchanged()) return null
                    Fingerprint(read, digest.digest().toList())
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                checkCancelled()
                null
            }
        }

        val verified = references.mapNotNull(::fingerprint)
        val keys = verified.toHashSet()
        val verdicts = files.map { open ->
            checkCancelled()
            val fingerprint = if (keys.isEmpty()) null else fingerprint(open)
            when {
                fingerprint == null -> Verdict.UNCHECKED
                fingerprint in keys -> Verdict.SAME
                verified.size < references.size -> Verdict.UNCHECKED
                else -> Verdict.NO_MATCH
            }
        }
        checkCancelled()
        return Report(verified.size, references.size, verdicts)
    }
}

/** Pin the selected directory during listing; never enumerate paths or use privileged fallbacks. */
internal class ComparisonDirectory(root: File, run: File) {
    private val directory: Path = run.toPath()
    private val resolved: Path

    init {
        val base = root.toPath()
        require(base.isAbsolute && directory.startsWith(base) && directory == directory.normalize())
        resolved = base.toRealPath().resolve(base.relativize(directory))
        require(directory.toRealPath() == resolved && Files.isDirectory(resolved, LinkOption.NOFOLLOW_LINKS))
    }

    fun checkedPath(listed: File): String {
        val path = listed.toPath()
        require(path.startsWith(directory) && path != directory && path == path.normalize())
        val expected = resolved.resolve(directory.relativize(path))
        require(path.toRealPath() == expected && Files.isRegularFile(expected, LinkOption.NOFOLLOW_LINKS))
        return expected.toString()
    }
}
