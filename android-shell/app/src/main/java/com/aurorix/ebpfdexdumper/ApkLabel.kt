package com.aurorix.ebpfdexdumper

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

/**
 * Reads a launch label out of an installed APK without aapt.
 *
 * Cloned apps live under another Android user, so PackageManager (which only
 * answers for the profile its context belongs to) cannot resolve their labels,
 * and no `aapt`/`aapt2` binary ships on the device. The label therefore has to
 * come from the APK itself: `AndroidManifest.xml` inside an APK is Android's
 * binary XML, which this reader decodes just far enough to reach
 * `application/android:label`.
 *
 * Only two label shapes are handled, which is what installed apps use in
 * practice: an inline string, and a `@string/name` reference resolved against
 * `resources.arsc`. Anything else falls back to the package name at the caller.
 */
object ApkLabel {

    /** Reads `versionName` from the APK manifest. */
    fun version(apkPath: String): String? = manifestOf(apkPath)?.versionName

    /** Reads the Application class the manifest declares, if any. */
    fun applicationName(apkPath: String): String? = runCatching {
        manifestOf(apkPath)?.applicationName?.takeIf { it.isNotBlank() }
    }.getOrNull()

    /** Reads `android:appComponentFactory`, the packer hook when present. */
    fun componentFactory(apkPath: String): String? = runCatching {
        manifestOf(apkPath)?.componentFactory?.takeIf { it.isNotBlank() }
    }.getOrNull()

    private fun privilegedManifest(apkPath: String): Pair<ByteArray, ByteArray?>? {
        val tmp = runCatching { File.createTempFile("axon", ".zip") }.getOrNull() ?: return null
        return try {
            val finished = runCatching {
                ProcessBuilder("su", "-c", "cat '$apkPath' > '${tmp.absolutePath}'")
                    .redirectErrorStream(true)
                    .start()
                    .waitFor(20, TimeUnit.SECONDS)
            }.getOrDefault(false)
            if (!finished) return null
            // Parse the local copy directly: going back through readParts would
            // call this function again and loop forever.
            runCatching {
                ZipFile(tmp).use { zip ->
                    val entry = zip.entries().asSequence()
                        .firstOrNull { it.name == "AndroidManifest.xml" } ?: return@runCatching null
                    val manifest = zip.getInputStream(entry).use { it.readBytes() }
                    val arscEntry = zip.entries().asSequence()
                        .firstOrNull { it.name == "resources.arsc" }
                    val arsc = arscEntry?.let { zip.getInputStream(it).use { input -> input.readBytes() } }
                    manifest to arsc
                }
            }.getOrNull()
        } finally {
            tmp.delete()
        }
    }

    /** Parses an APK's manifest, trying direct access before the privileged copy. */
    private fun manifestOf(apkPath: String): BinaryXml.Result? {
        val direct = runCatching {
            ZipFile(File(apkPath)).use { zip ->
                val entry = zip.entries().asSequence().firstOrNull { it.name == "AndroidManifest.xml" }
                    ?: return null
                BinaryXml.parse(zip.getInputStream(entry).use { it.readBytes() })
            }
        }.getOrNull()
        if (direct != null) return direct
        val (manifest, _) = privilegedManifest(apkPath) ?: return null
        return BinaryXml.parse(manifest)
    }

    /** Resolves the display label, including `@string/...` references. */
    fun read(apkPath: String): String? {
        val (manifest, arsc) = readParts(apkPath) ?: return null
        val parsed = BinaryXml.parse(manifest) ?: return null
        val raw = parsed.applicationLabel ?: return null
        if (!raw.startsWith("@")) return raw
        val id = raw.removePrefix("@").toLongOrNull(16) ?: return null
        val arscBytes = arsc ?: return null
        return Arsc.stringForId(arscBytes, id.toInt())
    }

    /** Reads manifest and resources bytes, with the privileged fallback. */
    private fun readParts(apkPath: String): Pair<ByteArray, ByteArray?>? {
        val direct = runCatching {
            ZipFile(File(apkPath)).use { zip ->
                val entry = zip.entries().asSequence().firstOrNull { it.name == "AndroidManifest.xml" }
                    ?: return null
                val manifest = zip.getInputStream(entry).use { it.readBytes() }
                val arscEntry = zip.entries().asSequence().firstOrNull { it.name == "resources.arsc" }
                val arsc = arscEntry?.let { zip.getInputStream(it).use { input -> input.readBytes() } }
                manifest to arsc
            }
        }.getOrNull()
        if (direct != null) return direct
        return privilegedManifest(apkPath)
    }

    /** Minimal binary-XML reader: enough to find the application label. */
    private object BinaryXml {
        private const val RES_STRING_POOL_TYPE = 0x0001
        private const val RES_XML_START_ELEMENT_TYPE = 0x0102

        /**
         * The attribute name for `android:label` is not stored as text; it is a
         * resource id from the android package (0x0101000f). The string pool
         * still carries the raw attribute names, so both forms are accepted.
         */
        private const val ATTR_LABEL_ID = 0x0101000f

        data class Result(
            val applicationLabel: String?,
            val versionName: String? = null,
            /** `android:name` on <application>, empty when the app declares none. */
            val applicationName: String? = null,
            /** `android:appComponentFactory`; the packer entry point when present. */
            val componentFactory: String? = null,
        )

        fun parse(bytes: ByteArray): Result? {
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            val headerSize = buf.getShort(2).toInt() and 0xFFFF
            var pos = headerSize
            var strings: List<String> = emptyList()
            var label: String? = null
            var version: String? = null
            var appName: String? = null
            var factory: String? = null

            while (pos + 8 <= bytes.size) {
                val type = buf.getShort(pos).toInt() and 0xFFFF
                val size = buf.getInt(pos + 4)
                if (size <= 0 || pos + size > bytes.size) break
                when (type) {
                    RES_STRING_POOL_TYPE -> strings = readStringPool(buf, pos)
                    RES_XML_START_ELEMENT_TYPE -> {
                        val elementName = strings.getOrNull(buf.getInt(pos + 20))
                        if (elementName == "manifest" && version == null) {
                            version = readAttribute(buf, pos, strings, "versionName")
                        }
                        if (elementName == "application") {
                            if (label == null) label = readLabelAttribute(buf, pos, strings)
                            if (appName == null) appName = readAttribute(buf, pos, strings, "name")
                            if (factory == null) {
                                factory = readAttribute(buf, pos, strings, "appComponentFactory")
                            }
                        }
                    }
                }
                pos += size
            }
            return Result(label, version, appName, factory)
        }

        private fun readStringPool(buf: ByteBuffer, start: Int): List<String> {
            val headerSize = buf.getShort(start + 2).toInt() and 0xFFFF
            val count = buf.getInt(start + 8)
            val flags = buf.getInt(start + 16)
            val stringsStart = buf.getInt(start + 20)
            val utf8 = flags and 0x100 != 0
            val offsets = IntArray(count) { buf.getInt(start + headerSize + it * 4) }
            val base = start + stringsStart
            return offsets.map { off ->
                val at = base + off
                if (utf8) readUtf8(buf, at) else readUtf16(buf, at)
            }
        }

        private fun readUtf8(buf: ByteBuffer, at: Int): String {
            var p = at
            // Length is stored as one or two bytes; the high bit means two.
            if (buf.get(p).toInt() and 0x80 != 0) p += 2 else p += 1
            var len = buf.get(p).toInt() and 0xFF
            if (len and 0x80 != 0) {
                len = ((len and 0x7F) shl 8) or (buf.get(p + 1).toInt() and 0xFF)
                p += 2
            } else {
                p += 1
            }
            val bytes = ByteArray(len) { buf.get(p + it) }
            return String(bytes, Charsets.UTF_8)
        }

        private fun readUtf16(buf: ByteBuffer, at: Int): String {
            var p = at
            var len = buf.getShort(p).toInt() and 0xFFFF
            if (len and 0x8000 != 0) {
                len = ((len and 0x7FFF) shl 16) or (buf.getShort(p + 2).toInt() and 0xFFFF)
                p += 4
            } else {
                p += 2
            }
            val chars = CharArray(len) { buf.getChar(p + it * 2) }
            return String(chars)
        }

        /**
         * Reads attribute values of one start-element record.
         *
         * Layout after the chunk header: ns, name, attributeStart, attributeSize,
         * attributeCount, idIndex, classIndex, styleIndex. Each attribute is
         * ns, name, rawValue, typedValue(size, res0, dataType, data).
         */
        private fun readLabelAttribute(buf: ByteBuffer, start: Int, strings: List<String>): String? =
            readAttribute(buf, start, strings, "label")

        /** Reads one string-valued attribute of the current start element. */
        private fun readAttribute(
            buf: ByteBuffer,
            start: Int,
            strings: List<String>,
            wanted: String,
        ): String? {
            val attributeStart = buf.getShort(start + 24).toInt() and 0xFFFF
            val attributeSize = buf.getShort(start + 26).toInt() and 0xFFFF
            val attributeCount = buf.getShort(start + 28).toInt() and 0xFFFF
            if (attributeSize <= 0) return null
            var at = start + 24 + attributeStart
            repeat(attributeCount) {
                val nameIndex = buf.getInt(at + 4)
                val rawIndex = buf.getInt(at + 8)
                val dataType = buf.get(at + 15).toInt() and 0xFF
                val data = buf.getInt(at + 16)
                val name = strings.getOrNull(nameIndex)
                if (name == wanted || (wanted == "label" && name?.isEmpty() == true && data != 0)) {
                    return when {
                        rawIndex >= 0 && rawIndex < strings.size -> strings[rawIndex]
                        dataType == 0x03 -> strings.getOrNull(data)
                        dataType == 0x01 -> "@0x%08x".format(data)
                        else -> null
                    }
                }
                at += attributeSize
            }
            return null
        }
    }

    /** Minimal resources.arsc lookup for a string resource id. */
    private object Arsc {
        fun stringForId(arsc: ByteArray, id: Int): String? = runCatching {
            val buf = ByteBuffer.wrap(arsc).order(ByteOrder.LITTLE_ENDIAN)
            val packageId = (id ushr 24) and 0xFF
            val typeId = (id ushr 16) and 0xFF
            val entryId = id and 0xFFFF

            val globalStrings = collectGlobalStrings(buf)
            if (globalStrings.isEmpty()) return null

            var pos = buf.getShort(2).toInt() and 0xFFFF
            while (pos + 8 <= arsc.size) {
                val type = buf.getShort(pos).toInt() and 0xFFFF
                val size = buf.getInt(pos + 4)
                if (size <= 0 || pos + size > arsc.size) break
                if (type == 0x0200) { // RES_TABLE_PACKAGE_TYPE
                    val pkgId = buf.getInt(pos + 8) and 0xFF
                    if (pkgId == packageId) {
                        val found = findInPackage(buf, pos, size, typeId, entryId, globalStrings)
                        if (found != null) return found
                    }
                }
                pos += size
            }
            null
        }.getOrNull()

        private fun collectGlobalStrings(buf: ByteBuffer): List<String> {
            var pos = buf.getShort(2).toInt() and 0xFFFF
            while (pos + 8 <= buf.capacity()) {
                val type = buf.getShort(pos).toInt() and 0xFFFF
                val size = buf.getInt(pos + 4)
                if (size <= 0) break
                if (type == 0x0001) return ApkLabel.BinaryXmlAccess.stringPool(buf, pos)
                pos += size
            }
            return emptyList()
        }

        private fun findInPackage(
            buf: ByteBuffer,
            pkgStart: Int,
            pkgSize: Int,
            typeId: Int,
            entryId: Int,
            strings: List<String>,
        ): String? {
            val headerSize = buf.getShort(pkgStart + 2).toInt() and 0xFFFF
            // Key strings live at offset 276 in the package header; the entry
            // value carries the resolved string index directly, so the key pool
            // itself is not needed here.

            var pos = pkgStart + headerSize
            val pkgEnd = pkgStart + pkgSize
            while (pos + 8 <= pkgEnd) {
                val type = buf.getShort(pos).toInt() and 0xFFFF
                val size = buf.getInt(pos + 4)
                if (size <= 0 || pos + size > pkgEnd) break
                if (type == 0x0201) { // RES_TABLE_TYPE_TYPE
                    val currentType = buf.get(pos + 8).toInt() and 0xFF
                    if (currentType == typeId) {
                        val entryCount = buf.getInt(pos + 12)
                        val entriesStart = buf.getInt(pos + 16)
                        val offsetsBase = pos + (buf.getShort(pos + 2).toInt() and 0xFFFF)
                        if (entryId < entryCount) {
                            val entryOffsetRaw = buf.getInt(offsetsBase + entryId * 4)
                            // 0xFFFFFFFF marks an absent entry.
                            if (entryOffsetRaw != -1) {
                                val entryPos = pos + entriesStart + entryOffsetRaw
                                val value = readEntryValue(buf, entryPos, strings)
                                if (value != null) return value
                            }
                        }
                    }
                }
                pos += size
            }
            return null
        }

        private fun readEntryValue(buf: ByteBuffer, entryStart: Int, strings: List<String>): String? {
            val entrySize = buf.getShort(entryStart).toInt() and 0xFFFF
            val flags = buf.getShort(entryStart + 2).toInt() and 0xFFFF
            val valuePos = if (flags and 0x0008 != 0) entryStart else entryStart + entrySize
            val dataType = buf.get(valuePos + 3).toInt() and 0xFF
            val data = buf.getInt(valuePos + 4)
            return when (dataType) {
                0x03 -> strings.getOrNull(data)
                else -> null
            }
        }
    }

    /** Bridges the string-pool reader for both manifest and resources.arsc. */
    internal object BinaryXmlAccess {
        fun stringPool(buf: ByteBuffer, start: Int): List<String> {
            val headerSize = buf.getShort(start + 2).toInt() and 0xFFFF
            val count = buf.getInt(start + 8)
            val flags = buf.getInt(start + 16)
            val stringsStart = buf.getInt(start + 20)
            val utf8 = flags and 0x100 != 0
            val offsets = IntArray(count) { buf.getInt(start + headerSize + it * 4) }
            val base = start + stringsStart
            return offsets.map { off -> readString(buf, base + off, utf8) }
        }

        private fun readString(buf: ByteBuffer, at: Int, utf8: Boolean): String {
            return if (utf8) {
                var p = at
                if (buf.get(p).toInt() and 0x80 != 0) p += 2 else p += 1
                var len = buf.get(p).toInt() and 0xFF
                if (len and 0x80 != 0) {
                    len = ((len and 0x7F) shl 8) or (buf.get(p + 1).toInt() and 0xFF)
                    p += 2
                } else {
                    p += 1
                }
                String(ByteArray(len) { buf.get(p + it) }, Charsets.UTF_8)
            } else {
                var p = at
                var len = buf.getShort(p).toInt() and 0xFFFF
                if (len and 0x8000 != 0) {
                    len = ((len and 0x7FFF) shl 16) or (buf.getShort(p + 2).toInt() and 0xFFFF)
                    p += 4
                } else {
                    p += 2
                }
                String(CharArray(len) { buf.getChar(p + it * 2) })
            }
        }
    }
}