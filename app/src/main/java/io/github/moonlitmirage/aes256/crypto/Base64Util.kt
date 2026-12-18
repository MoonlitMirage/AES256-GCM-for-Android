package io.github.moonlitmirage.aes256.crypto

/**
 * 标准 RFC 4648 Base64 编解码（无换行，支持可选填充 `=`）。
 *
 * 不依赖 android.util.Base64，方便在本地 JVM 单元测试中直接验证加解密逻辑。
 */
object Base64Util {

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private val DECODE = IntArray(256) { -1 }.also { table ->
        ALPHABET.forEachIndexed { i, c -> table[c.code] = i }
    }

    fun encode(data: ByteArray): String {
        val sb = StringBuilder((data.size + 2) / 3 * 4)
        var i = 0
        val n = data.size
        while (i < n) {
            val b0 = data[i].toInt() and 0xFF
            val b1 = if (i + 1 < n) data[i + 1].toInt() and 0xFF else -1
            val b2 = if (i + 2 < n) data[i + 2].toInt() and 0xFF else -1

            sb.append(ALPHABET[b0 shr 2])
            sb.append(ALPHABET[((b0 and 0x03) shl 4) or (if (b1 >= 0) b1 shr 4 else 0)])
            sb.append(if (b1 >= 0) ALPHABET[((b1 and 0x0F) shl 2) or (if (b2 >= 0) b2 shr 6 else 0)] else '=')
            sb.append(if (b2 >= 0) ALPHABET[b2 and 0x3F] else '=')
            i += 3
        }
        return sb.toString()
    }

    fun decode(input: String): ByteArray {
        val compact = StringBuilder(input.length)
        var paddingStarted = false
        var paddingCount = 0
        for (ch in input) {
            when {
                ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' -> continue
                ch == '=' -> {
                    paddingStarted = true
                    paddingCount++
                    require(paddingCount <= 2) { "invalid base64" }
                    compact.append('=')
                }
                else -> {
                    require(!paddingStarted) { "invalid base64" }
                    val code = ch.code
                    require(code < DECODE.size && DECODE[code] >= 0) { "invalid base64" }
                    compact.append(ch)
                }
            }
        }

        val dataLen = compact.length - paddingCount
        require(dataLen > 0) { "invalid base64" }
        val remainder = dataLen % 4
        require(remainder != 1) { "invalid base64" }
        if (paddingCount > 0) {
            require(compact.length % 4 == 0) { "invalid base64" }
            require(
                (remainder == 2 && paddingCount == 2) ||
                    (remainder == 3 && paddingCount == 1)
            ) { "invalid base64" }
        }

        val out = ByteArray(dataLen / 4 * 3 + when (remainder) {
            2 -> 1
            3 -> 2
            else -> 0
        })
        var outPos = 0
        var i = 0
        while (i + 4 <= dataLen) {
            val a = DECODE[compact[i].code]
            val b = DECODE[compact[i + 1].code]
            val c = DECODE[compact[i + 2].code]
            val d = DECODE[compact[i + 3].code]
            out[outPos++] = ((a shl 2) or (b shr 4)).toByte()
            out[outPos++] = ((b shl 4) or (c shr 2)).toByte()
            out[outPos++] = ((c shl 6) or d).toByte()
            i += 4
        }

        if (remainder == 2) {
            val a = DECODE[compact[i].code]
            val b = DECODE[compact[i + 1].code]
            // 非规范编码：第二个字符的低 4 位必须为 0
            require((b and 0x0F) == 0) { "invalid base64" }
            out[outPos] = ((a shl 2) or (b shr 4)).toByte()
        } else if (remainder == 3) {
            val a = DECODE[compact[i].code]
            val b = DECODE[compact[i + 1].code]
            val c = DECODE[compact[i + 2].code]
            // 非规范编码：第三个字符的低 2 位必须为 0
            require((c and 0x03) == 0) { "invalid base64" }
            out[outPos++] = ((a shl 2) or (b shr 4)).toByte()
            out[outPos] = ((b shl 4) or (c shr 2)).toByte()
        }
        return out
    }
}
