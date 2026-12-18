package io.github.moonlitmirage.aes256

import io.github.moonlitmirage.aes256.crypto.AesGcmCipher
import io.github.moonlitmirage.aes256.crypto.CryptoSpec
import io.github.moonlitmirage.aes256.crypto.FileCipher
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.SequenceInputStream
import java.nio.charset.StandardCharsets
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class FileCipherTest {

    private val password = "file-test-password-123"
    private val headerBytes = CryptoSpec.FILE_HEADER_BYTES
    private val chunkBytes = CryptoSpec.FILE_CHUNK_BYTES
    private val tagBytes = CryptoSpec.TAG_BYTES
    private val cipherChunkBytes = chunkBytes + tagBytes

    private fun pattern(size: Int): ByteArray =
        ByteArray(size) { i -> ((i * 31 + (i ushr 8) * 17) and 0xFF).toByte() }

    private fun encrypt(data: ByteArray, key: String = password): ByteArray =
        ByteArrayOutputStream().also { out ->
            FileCipher.encryptFile(ByteArrayInputStream(data), out, key)
        }.toByteArray()

    private fun decrypt(cipher: ByteArray, key: String = password, max: Long? = null): ByteArray {
        val out = ByteArrayOutputStream()
        FileCipher.decryptFile(
            openInput = { ByteArrayInputStream(cipher) },
            openOutput = { out },
            password = key,
            maxPlaintextBytes = max
        )
        return out.toByteArray()
    }

    private fun assertDecryptFails(
        cipher: ByteArray,
        key: String = password,
        max: Long? = null
    ): IllegalArgumentException {
        var outputOpened = false
        val out = ByteArrayOutputStream()
        val error = assertThrows(IllegalArgumentException::class.java) {
            FileCipher.decryptFile(
                openInput = { ByteArrayInputStream(cipher) },
                openOutput = {
                    outputOpened = true
                    out
                },
                password = key,
                maxPlaintextBytes = max
            )
        }
        assertFalse("认证失败时不得打开最终输出流", outputOpened)
        assertEquals(0, out.size())
        return error
    }

    @Test
    fun v2RoundTripsAcrossChunkBoundariesAndUsesExactLayout() {
        val sizes = listOf(0, 1, 31, 64, chunkBytes - 1, chunkBytes, chunkBytes + 1, 2 * chunkBytes + 123, 4 * chunkBytes + 37)
        for (size in sizes) {
            val plain = pattern(size)
            val cipher = encrypt(plain)
            val chunks = if (size == 0) 1 else (size + chunkBytes - 1) / chunkBytes
            assertEquals("密文长度不符 size=$size", headerBytes + size + chunks * tagBytes, cipher.size)
            assertEquals("CYG2", String(cipher.copyOfRange(0, 4), StandardCharsets.US_ASCII))
            assertArrayEquals("往返失败 size=$size", plain, decrypt(cipher))
        }
    }

    @Test
    fun freshSaltAndNonceMakeCiphertextsDiffer() {
        val plain = "same plaintext".toByteArray()
        val a = encrypt(plain)
        val b = encrypt(plain)
        assertFalse(a.contentEquals(b))
        assertFalse(
            "每次加密的 salt 与 baseNonce 都应重新随机生成",
            a.copyOfRange(4, headerBytes).contentEquals(b.copyOfRange(4, headerBytes))
        )
    }

    @Test
    fun wrongPasswordAndEveryRegionTamperFailBeforeOutput() {
        val cipher = encrypt(pattern(2 * chunkBytes + 100))
        assertTrue(assertDecryptFails(cipher, key = "wrong-password").message!!.contains("解密失败"))

        val offsets = intArrayOf(
            0, 4, 19, 20, 31, 32,
            32 + cipherChunkBytes - 1,
            32 + cipherChunkBytes,
            32 + 2 * cipherChunkBytes - 1,
            32 + 2 * cipherChunkBytes,
            cipher.size - 1
        )
        for (offset in offsets) {
            val tampered = cipher.copyOf()
            tampered[offset] = (tampered[offset].toInt() xor 0x01).toByte()
            assertDecryptFails(tampered)
        }
    }

    @Test
    fun truncationAtCriticalBoundariesFailsBeforeOutput() {
        val cipher = encrypt(pattern(2 * chunkBytes + 100))
        val cuts = listOf(
            0, 1, 3, 4, 19, 20, 31, 32, 33,
            headerBytes + cipherChunkBytes - 1,
            headerBytes + cipherChunkBytes,
            headerBytes + cipherChunkBytes + 1,
            headerBytes + 2 * cipherChunkBytes - 1,
            headerBytes + 2 * cipherChunkBytes,
            cipher.size - 20, cipher.size - 16, cipher.size - 15, cipher.size - 1
        )
        for (cut in cuts) {
            assertDecryptFails(cipher.copyOf(cut))
        }
    }

    @Test
    fun reorderDropDuplicateReplaceAndAppendAreRejected() {
        val cipher = encrypt(pattern(2 * chunkBytes + 100))
        val c0 = cipher.copyOfRange(headerBytes, headerBytes + cipherChunkBytes)
        val c1 = cipher.copyOfRange(headerBytes + cipherChunkBytes, headerBytes + 2 * cipherChunkBytes)
        val c2 = cipher.copyOfRange(headerBytes + 2 * cipherChunkBytes, cipher.size)
        val header = cipher.copyOfRange(0, headerBytes)
        fun join(vararg parts: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            parts.forEach { out.write(it) }
            return out.toByteArray()
        }

        val bad = listOf(
            join(header, c1, c0, c2),
            join(header, c0, c2),
            join(header, c0, c0, c1, c2),
            join(header, c0, c1, c1),
            join(header, c0, c1),
            join(cipher, byteArrayOf(0))
        )
        for (candidate in bad) {
            assertDecryptFails(candidate)
        }

        val other = encrypt(pattern(2 * chunkBytes + 100))
        val otherChunk = other.copyOfRange(headerBytes + cipherChunkBytes, headerBytes + 2 * cipherChunkBytes)
        assertDecryptFails(join(header, c0, otherChunk, c2))
    }

    @Test
    fun plaintextLimitIsEnforcedBeforeWriting() {
        val data = pattern(2048)
        val cipher = encrypt(data)
        assertArrayEquals(data, decrypt(cipher, max = 2048))
        val error = assertDecryptFails(cipher, max = 2047)
        assertTrue(error.message!!.contains("上限"))
        assertArrayEquals(ByteArray(0), decrypt(encrypt(ByteArray(0)), max = 0))
    }

    @Test
    fun shortReadInputStreamIsHandledAsStream() {
        val source = pattern(3 * chunkBytes + 77)
        val slow = object : InputStream() {
            private var pos = 0
            override fun read(): Int =
                if (pos < source.size) source[pos++].toInt() and 0xFF else -1

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (pos >= source.size) return -1
                if (len == 0) return 0
                val n = minOf(len, 13, source.size - pos)
                source.copyInto(b, off, pos, pos + n)
                pos += n
                return n
            }
        }
        val out = ByteArrayOutputStream()
        FileCipher.encryptFile(slow, out, password)
        assertArrayEquals(source, decrypt(out.toByteArray()))
    }

    @Test
    fun legacyCyptFixtureStillDecryptsAndFailsSafely() {
        val plain = pattern(3000)
        val legacy = legacyEncrypt(plain)
        assertEquals("CYPT", String(legacy.copyOfRange(0, 4), StandardCharsets.US_ASCII))
        assertArrayEquals(plain, decrypt(legacy))

        val wrongKey = assertDecryptFails(legacy, key = "wrong-legacy-key")
        assertTrue(wrongKey.message!!.contains("解密失败"))

        val tampered = legacy.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
        assertDecryptFails(tampered)

        val capped = assertDecryptFails(legacy, max = plain.size.toLong() - 1)
        assertTrue(capped.message!!.contains("上限"))
    }

    @Test
    fun oversizedLegacyFileIsRejectedBeforeReadingItAll() {
        val salt = ByteArray(16) { it.toByte() }
        val iv = ByteArray(12) { (it + 16).toByte() }
        val header = "CYPT".toByteArray(StandardCharsets.US_ASCII) + salt + iv
        val endless = object : InputStream() {
            override fun read(): Int = 0
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                b.fill(0, off, off + len)
                return len
            }
        }
        val stream = SequenceInputStream(ByteArrayInputStream(header), endless)
        var outputOpened = false
        val error = assertThrows(IllegalArgumentException::class.java) {
            FileCipher.decryptFile(
                openInput = { stream },
                openOutput = {
                    outputOpened = true
                    ByteArrayOutputStream()
                },
                password = password
            )
        }
        assertTrue(error.message!!.contains("64 MB"))
        assertFalse(outputOpened)
    }

    @Test
    fun documentedKnownAnswerVectorsMatchIndependentJcaComputation() {
        // 独立 JCA 计算：PBKDF2-HMAC-SHA256, 600000 次，
        // password = "test-password-123", salt = 000102...0f, iv/baseNonce = 101112...1b。
        val password = "test-password-123"
        val textVector = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaG1OL9saAiYmqRr4mLFsfRqtNStZftve7h3zwUpD17ozJKeMyyGDKEaKzjGTBnTaYGTFczQ=="
        assertEquals("AES-256-GCM 已知答案测试 🔐", AesGcmCipher.decrypt(textVector, password))

        val fileVector = Base64.getDecoder().decode(
            "Q1lHMgABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhtTi/bGgImJqka+JixbIHKpT3jXZKX1obl85WWd5vRKjD2fDXPI8CVotQaJ6HN1dscukzqlFeOeJoo="
        )
        assertEquals("CYG2", String(fileVector.copyOfRange(0, 4), StandardCharsets.US_ASCII))
        val plain = decrypt(fileVector, key = password)
        assertEquals("AES-256-GCM 分块文件格式测试 🚀", String(plain, StandardCharsets.UTF_8))
    }

    /** 按旧版 CYPT 线格式独立构造 fixture：整份文件只调用一次 GCM doFinal。 */
    private fun legacyEncrypt(plain: ByteArray, key: String = password): ByteArray {
        val salt = ByteArray(CryptoSpec.SALT_BYTES) { (it + 1).toByte() }
        val iv = ByteArray(CryptoSpec.IV_BYTES) { (it + 0x21).toByte() }
        val derived = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(key.toCharArray(), salt, 600_000, 256))
            .encoded
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(derived, "AES"), GCMParameterSpec(128, iv))
        return "CYPT".toByteArray(StandardCharsets.US_ASCII) + salt + iv + cipher.doFinal(plain)
    }
}
