package io.github.moonlitmirage.aes256

import io.github.moonlitmirage.aes256.crypto.Base64Util
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Base64 解码必须严格：接受标准填充/无填充与 ASCII 空白，拒绝非规范尾比特与非法字符。
 */
class Base64UtilTest {

    @Test
    fun acceptsCanonicalPaddedAndUnpaddedForms() {
        assertArrayEquals("Man".toByteArray(), Base64Util.decode("TWFu"))
        assertArrayEquals("Ma".toByteArray(), Base64Util.decode("TWE="))
        assertArrayEquals("Ma".toByteArray(), Base64Util.decode("TWE"))
        assertArrayEquals("M".toByteArray(), Base64Util.decode("TQ=="))
        assertArrayEquals("M".toByteArray(), Base64Util.decode("TQ"))
        assertArrayEquals("Man".toByteArray(), Base64Util.decode(" T W\tF\r\nu \n"))
        assertArrayEquals("Ma".toByteArray(), Base64Util.decode("TWE=\n"))
        assertArrayEquals("M".toByteArray(), Base64Util.decode("TQ=\r\n="))
    }

    @Test
    fun rejectsMalformedInputWithIllegalArgumentException() {
        val invalid = listOf(
            "",
            " ",
            "A",
            "TQ=",
            "TQ===",
            "TWFu=",
            "TWE==",
            "====",
            "=",
            "TW=E",
            "TQ==AAAA",
            "TR",       // 非规范尾比特
            "TR==",
            "TWF=",     // 非规范尾比特
            "TQ==!",
            "_w==",     // URL-safe 字符不在标准字母表
            "TWFu\u0000",
            "这不是Base64",
            "TWFu中文"
        )
        for (input in invalid) {
            assertThrows("应拒绝: $input", IllegalArgumentException::class.java) {
                Base64Util.decode(input)
            }
        }
        assertEquals("TWFu", Base64Util.encode("Man".toByteArray()))
        assertEquals("TWE=", Base64Util.encode("Ma".toByteArray()))
        assertEquals("TQ==", Base64Util.encode("M".toByteArray()))
    }
}
