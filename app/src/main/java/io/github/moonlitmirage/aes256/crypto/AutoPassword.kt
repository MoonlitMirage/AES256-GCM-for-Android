package io.github.moonlitmirage.aes256.crypto

import java.security.SecureRandom
import java.util.Random

/**
 * 自动合成的完整口令。
 * [base] 是合成前的基础口令，[full] 是上次生成并显示给用户的完整口令。
 * 仅保存在内存中，不得序列化到磁盘或 savedInstanceState。
 */
internal data class AutoPasswordState(
    val base: String,
    val full: String
)

/**
 * 自动随机后缀口令的生成与状态判断。
 *
 * 分隔符只用于可读性；本对象从不解析口令字符串中的分隔符。
 */
internal object AutoPassword {

    const val SUFFIX_BITS = 256
    const val SUFFIX_BYTES = SUFFIX_BITS / 8
    const val GROUP_SIZE = 8
    const val SEPARATOR = "-"

    private val HEX = charArrayOf(
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'
    )
    private val secureRandom = SecureRandom()

    /**
     * 生成 256 位随机后缀：32 个安全随机字节转为 64 位大写十六进制，
     * 每 8 位用 '-' 分组。分组连字符不增加也不消耗熵。
     */
    fun generateSuffix(random: Random = secureRandom): String {
        val bytes = ByteArray(SUFFIX_BYTES)
        random.nextBytes(bytes)
        val hexLength = SUFFIX_BYTES * 2
        val grouped = StringBuilder(hexLength + hexLength / GROUP_SIZE - 1)
        for (index in 0 until hexLength) {
            if (index > 0 && index % GROUP_SIZE == 0) grouped.append(SEPARATOR)
            val value = bytes[index / 2].toInt() and 0xFF
            val nibble = if (index % 2 == 0) (value ushr 4) and 0x0F else value and 0x0F
            grouped.append(HEX[nibble])
        }
        return grouped.toString()
    }

    /** 基础口令 + 一个分隔符 + 随机后缀；基础口令中的任何字符（包括 '-'）都原样保留。 */
    fun compose(base: String, suffix: String): String = base + SEPARATOR + suffix

    /**
     * 仅当口令框当前文本与内存记录的“上次生成完整口令”完全相等时，才还原出基础口令；
     * 其它所有情况（内存为空、用户编辑过、退出后回来、粘贴了别人的口令）都把当前整串当作原始口令。
     */
    fun baseForNextEncryption(currentText: String, state: AutoPasswordState?): String =
        if (state != null && currentText == state.full) state.base else currentText
}
