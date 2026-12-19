package io.github.moonlitmirage.aes256

import io.github.moonlitmirage.aes256.crypto.AutoPassword
import io.github.moonlitmirage.aes256.crypto.AutoPasswordState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoPasswordTest {

    @Test
    fun suffixIs256BitsAsGroupedUppercaseHex() {
        val suffix = AutoPassword.generateSuffix()
        val groups = suffix.split(AutoPassword.SEPARATOR)
        assertEquals(8, groups.size)
        assertTrue(groups.all { it.length == 8 })
        assertTrue(suffix.all { it == '-' || it in '0'..'9' || it in 'A'..'F' })

        val hex = suffix.replace(AutoPassword.SEPARATOR, "")
        assertEquals(AutoPassword.SUFFIX_BITS, hex.length * 4)
        assertEquals(32, hex.chunked(2).map { it.toInt(16).toByte() }.size)
        assertNotEquals("连续两次生成的后缀不应相同", suffix, AutoPassword.generateSuffix())
    }

    @Test
    fun composePreservesBaseExactlyIncludingSeparatorsAndSpaces() {
        val suffix = AutoPassword.generateSuffix()
        assertEquals("666-$suffix", AutoPassword.compose("666", suffix))
        // 基础口令末尾的 '-' 原样保留，再追加一个分隔 '-' -> 出现连续两个 '-'
        assertEquals("a-b c-中文--$suffix", AutoPassword.compose("a-b c-中文-", suffix))
    }

    @Test
    fun memoryStateHitRestoresBaseAndMismatchTreatsWholeTextAsBase() {
        val suffix = AutoPassword.generateSuffix()
        val full = AutoPassword.compose("666", suffix)
        val state = AutoPasswordState("666", full)

        // 未编辑：命中内存 -> 回到基础口令 666
        assertEquals("666", AutoPassword.baseForNextEncryption(full, state))
        // 手动编辑后（与上次 full 不相等）或内存已清空 -> 整个文本作为新的基础口令
        assertEquals("${full}X", AutoPassword.baseForNextEncryption("${full}X", state))
        assertEquals(full, AutoPassword.baseForNextEncryption(full, null))
        // 含分隔符的原始口令整串当基础口令，不做切分
        assertEquals("abc-def", AutoPassword.baseForNextEncryption("abc-def", state))
    }

    @Test
    fun consecutiveEncryptionGetsNewSuffixWithoutCumulativeAppend() {
        val suffix1 = AutoPassword.generateSuffix()
        val full1 = AutoPassword.compose("666", suffix1)
        val state1 = AutoPasswordState("666", full1)

        val base2 = AutoPassword.baseForNextEncryption(full1, state1)
        val suffix2 = AutoPassword.generateSuffix()
        val full2 = AutoPassword.compose(base2, suffix2)

        assertEquals("666", base2)
        assertNotEquals(full1, full2)
        assertTrue(full2.startsWith("666-"))
        assertTrue(!full2.contains(suffix1))
    }

    @Test
    fun afterExitNoMemoryTreatsPreviousFullAsBaseAndAppendsNewSuffix() {
        val suffix1 = AutoPassword.generateSuffix()
        val full1 = AutoPassword.compose("666", suffix1)
        // 退出后 autoPasswordState 为 null
        val baseAfterExit = AutoPassword.baseForNextEncryption(full1, null)
        val suffix2 = AutoPassword.generateSuffix()
        val full2 = AutoPassword.compose(baseAfterExit, suffix2)

        assertEquals(full1, baseAfterExit)
        assertTrue(full2.startsWith("$full1-"))
        assertTrue(full2.endsWith(suffix2))
    }
}
