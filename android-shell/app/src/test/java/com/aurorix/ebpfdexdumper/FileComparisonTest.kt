package com.aurorix.ebpfdexdumper

import com.aurorix.ebpfdexdumper.FileComparison.Source
import com.aurorix.ebpfdexdumper.FileComparison.Verdict.NO_MATCH
import com.aurorix.ebpfdexdumper.FileComparison.Verdict.SAME
import com.aurorix.ebpfdexdumper.FileComparison.Verdict.UNCHECKED
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CancellationException

class FileComparisonTest {
    @get:Rule val temporary = TemporaryFolder()

    private fun source(text: String): () -> Source = {
        val bytes = text.toByteArray()
        Source(bytes.size.toLong(), bytes.inputStream())
    }

    @Test fun comparesWholeFilesAgainstAnyReferenceInOriginalOrder() {
        val report = FileComparison.compare(
            references = listOf(source("abc"), source(""), source("123"), source("abc")),
            files = listOf(source("abd"), source("123"), source("abc"), source(""), source("abc!"), source("abc")),
        )
        assertEquals(listOf(NO_MATCH, SAME, SAME, SAME, NO_MATCH, SAME), report.verdicts)
        assertEquals(4, report.referencesRead)
        assertEquals(4, report.same)
        assertEquals(2, report.different)
        assertEquals(0, report.unchecked)
    }

    @Test fun partialReferenceSetCanOnlyProvePositiveMatches() {
        val report = FileComparison.compare(
            listOf(source("A"), { throw IOException("unavailable") }),
            listOf(source("a"), source("A"), { throw SecurityException() }),
        )
        assertEquals(listOf(UNCHECKED, SAME, UNCHECKED), report.verdicts)
        assertEquals(1, report.referencesRead)
        assertEquals(2, report.referencesTotal)
        assertEquals(2, report.unchecked)
    }

    @Test fun invalidReferencesNeverOpenResults() {
        val report = FileComparison.compare(
            listOf({ Source(-1, "".byteInputStream()) }),
            listOf({ throw AssertionError("Must not open without a reference") }),
        )
        assertEquals(listOf(UNCHECKED), report.verdicts)
    }

    @Test fun truncatedGrowingChangedAndOversizedFilesCannotSupplyDigests() {
        val report = FileComparison.compare(
            listOf(source("a")),
            listOf(
                { Source(2, "a".byteInputStream()) },
                { Source(1, "ab".byteInputStream()) },
                { Source(1, "a".byteInputStream()) { false } },
                { Source(Long.MAX_VALUE, "a".byteInputStream()) },
                source("a"),
            ),
        )
        assertEquals(listOf(UNCHECKED, UNCHECKED, UNCHECKED, UNCHECKED, SAME), report.verdicts)
    }

    @Test fun readFailuresCountTowardTheSharedBudget() {
        val truncated = { Source(256L * 1024 * 1024, "".byteInputStream()) }
        val almost = { Source(256L * 1024 * 1024 - 1, "".byteInputStream()) }
        val report = FileComparison.compare(
            listOf(source("a")), List(7) { truncated } + listOf(almost, source("a")),
        )
        assertEquals(List(9) { UNCHECKED }, report.verdicts)
    }

    @Test fun countsAreBoundedBeforeFirstRead() {
        val neverOpen: () -> Source = { throw AssertionError("Unexpected read") }
        assertThrows(IllegalArgumentException::class.java) {
            FileComparison.compare(List(FileComparison.MAX_REFERENCES + 1) { neverOpen }, emptyList())
        }
        assertThrows(IllegalArgumentException::class.java) {
            FileComparison.compare(listOf(neverOpen), List(FileComparison.MAX_FILES + 1) { neverOpen })
        }
        assertThrows(IllegalArgumentException::class.java) { FileComparison.compare(emptyList(), emptyList()) }
    }

    @Test fun cancellationClosesTheActiveStreamAndStopsReading() {
        var closed = false
        val bytes = ByteArray(130_000)
        val input = object : ByteArrayInputStream(bytes) {
            override fun close() { closed = true }
        }
        assertThrows(CancellationException::class.java) {
            FileComparison.compare(listOf(source("a")), listOf({ Source(bytes.size.toLong(), input) })) {
                if (input.available() < bytes.size) throw CancellationException()
            }
        }
        assertTrue(closed)
        assertTrue(input.available() > 0)
    }

    @Test fun rejectsDirectoriesSiblingsAndLinksInsideOrOutsideTheListedTree() {
        val run = temporary.newFolder("root", "run")
        val base = requireNotNull(run.parentFile)
        val sibling = temporary.newFile("root/run-other")
        val original = temporary.newFile("root/run/original")
        val directory = ComparisonDirectory(base, run)
        assertEquals(original.canonicalPath, directory.checkedPath(original))
        assertThrows(IllegalArgumentException::class.java) { directory.checkedPath(run) }
        assertThrows(IllegalArgumentException::class.java) { directory.checkedPath(sibling) }
        assertThrows(IllegalArgumentException::class.java) { directory.checkedPath(run.resolve("../run-other")) }
        val alias = run.resolve("alias")
        Files.createSymbolicLink(alias.toPath(), original.toPath())
        assertThrows(IllegalArgumentException::class.java) { directory.checkedPath(alias) }
        val outside = run.resolve("outside")
        Files.createSymbolicLink(outside.toPath(), sibling.toPath())
        assertThrows(IllegalArgumentException::class.java) { directory.checkedPath(outside) }
    }
}
