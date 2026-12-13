package com.aurorix.ebpfdexdumper

/** Main-thread session log. Keep early context and recent errors even on a very long run. */
class SessionLog(private val maxChars: Int = 96_000) {
    init { require(maxChars >= 5) }
    private val first = StringBuilder()
    private val recent = ArrayDeque<String>()
    private var recentChars = 0
    private var omitted = false
    private val firstLimit = maxChars / 5
    private val recentLimit = maxChars - firstLimit

    fun clear() {
        first.clear()
        recent.clear()
        recentChars = 0
        omitted = false
    }

    fun append(line: String) {
        if (line.isBlank()) return
        if (recent.isEmpty() && first.length + line.length + 1 <= firstLimit) {
            first.append(line).append('\n')
            return
        }
        val entry = if (line.length >= recentLimit) {
            omitted = true
            line.takeLast(recentLimit - 1)
        } else line
        while (recentChars + entry.length + 1 > recentLimit) {
            recentChars -= recent.removeFirst().length + 1
            omitted = true
        }
        recent.addLast(entry)
        recentChars += entry.length + 1
    }

    fun snapshot(): String = buildString {
        append(first)
        if (omitted) append("… 日志过长，部分内容已省略 …\n")
        recent.joinTo(this, "\n")
    }.trimEnd('\n')

    // Only displayed text is cut at 200 lines; copying reads the live buffer instead.
    fun preview(): String {
        val text = snapshot()
        var start = text.length
        repeat(200) {
            start = text.lastIndexOf('\n', start - 1)
            if (start < 0) return text
        }
        return text.substring(start + 1)
    }
}
