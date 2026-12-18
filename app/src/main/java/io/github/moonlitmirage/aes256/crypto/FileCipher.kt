package io.github.moonlitmirage.aes256.crypto

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 文件加解密。
 *
 * 新写入的文件使用版本 2（"CYG2"）分块认证格式：
 *   [magic "CYG2" 4B][salt 16B][baseNonce 12B]
 *   后接若干 AES-256-GCM 分块（每块密文 + 16B 标签）。
 *
 * 每个明文块最多 64 KiB，使用 baseNonce 与块序号异或得到的唯一 96 位 nonce；
 * AAD 绑定 32B 头、8B 大端块序号和 1B "是否最后一块"标志。
 * 每块独立 doFinal，内存占用只与块大小相关，不依赖加密提供者的整段缓冲行为。
 *
 * 旧版 "CYPT"（整份文件单次 GCM）仅保留只读兼容解密，并限制在 64 MiB 以内。
 */
object FileCipher {

    private const val MAGIC_BYTES = 4
    private const val HEADER_BYTES = CryptoSpec.FILE_HEADER_BYTES
    private const val SALT_BYTES = CryptoSpec.SALT_BYTES
    private const val IV_BYTES = CryptoSpec.IV_BYTES
    private const val TAG_BYTES = CryptoSpec.TAG_BYTES
    private const val CHUNK_BYTES = CryptoSpec.FILE_CHUNK_BYTES
    private const val MAX_CHUNKS = CryptoSpec.MAX_FILE_CHUNKS
    private const val LEGACY_MAX_BYTES = CryptoSpec.LEGACY_FILE_MAX_BYTES

    private const val ERRTXT_INVALID_FILE = "不是本工具加密的文件或文件不完整"
    private const val ERRTXT_WRONG_KEY_OR_TAMPERED = "解密失败：密钥错误、文件已损坏或被篡改"

    private val secureRandom = SecureRandom()

    /**
     * 加密：input 流 -> 新版 "CYG2" 分块密文流。
     * 不关闭调用者传入的流；失败抛 IOException / IllegalArgumentException。
     */
    fun encryptFile(input: InputStream, output: OutputStream, password: String) {
        val salt = ByteArray(SALT_BYTES).also { secureRandom.nextBytes(it) }
        val baseNonce = ByteArray(IV_BYTES).also { secureRandom.nextBytes(it) }
        val key = KeyDerivation.deriveAesKey(password, salt)

        val header = ByteArray(HEADER_BYTES)
        CryptoSpec.FILE_MAGIC_V2.toByteArray(Charsets.US_ASCII).copyInto(header, 0)
        salt.copyInto(header, MAGIC_BYTES)
        baseNonce.copyInto(header, MAGIC_BYTES + SALT_BYTES)
        output.write(header)

        val buffer = ByteArray(CHUNK_BYTES)
        val reader = ChunkReader(input, buffer)
        var chunk: Chunk = reader.next() ?: run {
            // 空文件写一个只含标签的最终空块，防止“删掉全部内容”仍能通过。
            writeChunk(output, key, baseNonce, header, 0, buffer, 0, isFinal = true)
            return
        }
        var index = 0L
        while (true) {
            if (index >= MAX_CHUNKS) {
                throw IllegalArgumentException("文件过大，超出当前格式支持的分块数量")
            }
            writeChunk(output, key, baseNonce, header, index, buffer, chunk.length, chunk.isFinal)
            index++
            if (chunk.isFinal) break
            chunk = reader.next() ?: throw IOException("读取输入流失败")
        }
        output.flush()
    }

    /**
     * 解密：按标记识别新版分块格式或旧版 "CYPT"。
     *
     * 新版格式先完整验证全部块（丢弃明文、不打开输出），通过后再重新打开输入并逐块验证写入。
     * 旧版格式在验证成功后才打开输出；受整段 GCM 提供者限制，旧文件最大 64 MiB。
     *
     * @param openInput 每次调用都返回一份从头开始的输入流；最坏调用两次。
     * @param openOutput 仅在认证通过后调用，返回最终输出流。
     * @param maxPlaintextBytes 明文硬上限；超过时在写出前失败，null 表示不限。
     */
    fun decryptFile(
        openInput: () -> InputStream,
        openOutput: () -> OutputStream,
        password: String,
        maxPlaintextBytes: Long? = null
    ) {
        if (maxPlaintextBytes != null) {
            require(maxPlaintextBytes >= 0) { "maxPlaintextBytes must be >= 0" }
        }

        var verifiedV2Header: ByteArray? = null
        var verifiedV2Key: SecretKey? = null

        openInput().use { input ->
            val magic = readMagic(input)
            when (String(magic, Charsets.US_ASCII)) {
                CryptoSpec.FILE_MAGIC_V2 -> {
                    val header = readV2Header(input, magic)
                    val key = KeyDerivation.deriveAesKey(password, header.copyOfRange(MAGIC_BYTES, MAGIC_BYTES + SALT_BYTES))
                    // 第一遍：只认证，不产生任何输出。
                    processV2(input, header, key, null, maxPlaintextBytes)
                    verifiedV2Header = header
                    verifiedV2Key = key
                }
                CryptoSpec.FILE_MAGIC_V1 -> {
                    val salt = ByteArray(SALT_BYTES).also { readExactly(input, it, ERRTXT_INVALID_FILE) }
                    val iv = ByteArray(IV_BYTES).also { readExactly(input, it, ERRTXT_INVALID_FILE) }
                    decryptLegacy(input, salt, iv, password, openOutput, maxPlaintextBytes)
                }
                else -> throw IllegalArgumentException("不是本工具加密的文件")
            }
        }

        val header = verifiedV2Header ?: return
        val key = verifiedV2Key ?: return

        // 第二遍：先确认输入还是同一份已认证的文件，再打开输出逐块验证写入。
        openInput().use { input ->
            val magic = readMagic(input)
            if (String(magic, Charsets.US_ASCII) != CryptoSpec.FILE_MAGIC_V2) {
                throw IllegalArgumentException("文件在解密期间发生改变")
            }
            val headerAgain = readV2Header(input, magic)
            if (!header.contentEquals(headerAgain)) {
                throw IllegalArgumentException("文件在解密期间发生改变")
            }
            openOutput().use { output ->
                processV2(input, headerAgain, key, output, maxPlaintextBytes)
                output.flush()
            }
        }
    }

    private data class Chunk(val length: Int, val isFinal: Boolean)

    /**
     * 顺序读取定长块，并提前窥探 1 字节判断当前块是否为最后一块。
     * 只在内部缓冲一个块，内存有界。
     */
    private class ChunkReader(
        private val input: InputStream,
        private val buffer: ByteArray
    ) {
        private var hasPending = false
        private var pending = -1

        fun next(): Chunk? {
            var n = 0
            if (hasPending) {
                buffer[0] = pending.toByte()
                hasPending = false
                n = 1
            }
            while (n < buffer.size) {
                val read = input.read(buffer, n, buffer.size - n)
                if (read < 0) {
                    return if (n == 0) null else Chunk(n, isFinal = true)
                }
                if (read == 0) {
                    val one = input.read()
                    if (one < 0) {
                        return if (n == 0) null else Chunk(n, isFinal = true)
                    }
                    buffer[n++] = one.toByte()
                } else {
                    n += read
                }
            }
            val extra = input.read()
            if (extra < 0) return Chunk(n, isFinal = true)
            pending = extra
            hasPending = true
            return Chunk(n, isFinal = false)
        }
    }

    private fun writeChunk(
        output: OutputStream,
        key: SecretKey,
        baseNonce: ByteArray,
        header: ByteArray,
        index: Long,
        buffer: ByteArray,
        length: Int,
        isFinal: Boolean
    ) {
        val cipher = Cipher.getInstance(CryptoSpec.TRANSFORMATION)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            key,
            GCMParameterSpec(CryptoSpec.TAG_BITS, nonceFor(baseNonce, index))
        )
        cipher.updateAAD(buildAad(header, index, isFinal))
        val sealed = cipher.doFinal(buffer, 0, length)
        output.write(sealed)
    }

    private fun processV2(
        input: InputStream,
        header: ByteArray,
        key: SecretKey,
        output: OutputStream?,
        maxPlaintextBytes: Long?
    ) {
        val baseNonce = header.copyOfRange(MAGIC_BYTES + SALT_BYTES, HEADER_BYTES)
        val cipherBuffer = ByteArray(CHUNK_BYTES + TAG_BYTES)
        val reader = ChunkReader(input, cipherBuffer)
        var index = 0L
        var totalPlain = 0L

        while (true) {
            val chunk = reader.next()
                ?: throw IllegalArgumentException("文件不完整：缺少最终认证块")
            if (index >= MAX_CHUNKS) {
                throw IllegalArgumentException("密文分块数量超出格式上限")
            }
            val cipherLength = chunk.length
            if (cipherLength < TAG_BYTES) {
                throw IllegalArgumentException(ERRTXT_INVALID_FILE)
            }
            val plainLength = cipherLength - TAG_BYTES
            if (!chunk.isFinal && plainLength != CHUNK_BYTES) {
                throw IllegalArgumentException(ERRTXT_INVALID_FILE)
            }
            if (plainLength > CHUNK_BYTES) {
                throw IllegalArgumentException(ERRTXT_INVALID_FILE)
            }
            if (maxPlaintextBytes != null && plainLength.toLong() > maxPlaintextBytes - totalPlain) {
                throw IllegalArgumentException("解密后的明文超过 ${maxPlaintextBytes / 1024} KB 上限")
            }

            val cipher = Cipher.getInstance(CryptoSpec.TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                key,
                GCMParameterSpec(CryptoSpec.TAG_BITS, nonceFor(baseNonce, index))
            )
            cipher.updateAAD(buildAad(header, index, chunk.isFinal))
            val plain = try {
                cipher.doFinal(cipherBuffer, 0, cipherLength)
            } catch (e: GeneralSecurityException) {
                throw IllegalArgumentException(ERRTXT_WRONG_KEY_OR_TAMPERED, e)
            }
            try {
                if (plain.size != plainLength) {
                    throw IllegalArgumentException(ERRTXT_INVALID_FILE)
                }
                totalPlain += plainLength
                if (output != null) {
                    output.write(plain)
                }
            } finally {
                plain.fill(0)
            }
            index++
            if (chunk.isFinal) break
        }
    }

    private fun decryptLegacy(
        input: InputStream,
        salt: ByteArray,
        iv: ByteArray,
        password: String,
        openOutput: () -> OutputStream,
        maxPlaintextBytes: Long?
    ) {
        val maxRemaining = LEGACY_MAX_BYTES - (MAGIC_BYTES + SALT_BYTES + IV_BYTES)
        val encrypted = readRemainingBounded(input, maxRemaining)
        if (encrypted.size < TAG_BYTES) {
            throw IllegalArgumentException("文件不完整或不是本工具加密的文件")
        }
        val plainLength = (encrypted.size - TAG_BYTES).toLong()
        if (maxPlaintextBytes != null && plainLength > maxPlaintextBytes) {
            throw IllegalArgumentException("解密后的明文超过 ${maxPlaintextBytes / 1024} KB 上限")
        }

        val key = KeyDerivation.deriveAesKey(password, salt)
        val cipher = Cipher.getInstance(CryptoSpec.TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(CryptoSpec.TAG_BITS, iv)
        )
        val plain = try {
            cipher.doFinal(encrypted)
        } catch (e: GeneralSecurityException) {
            throw IllegalArgumentException(ERRTXT_WRONG_KEY_OR_TAMPERED, e)
        }
        try {
            if (plain.size.toLong() != plainLength) {
                throw IllegalArgumentException(ERRTXT_INVALID_FILE)
            }
            // 只有标签验证成功后才打开最终输出。
            openOutput().use { output ->
                output.write(plain)
                output.flush()
            }
        } finally {
            plain.fill(0)
        }
    }

    private fun readMagic(input: InputStream): ByteArray {
        val magic = ByteArray(MAGIC_BYTES)
        if (readAtMost(input, magic, 0, MAGIC_BYTES) != MAGIC_BYTES) {
            throw IllegalArgumentException(ERRTXT_INVALID_FILE)
        }
        return magic
    }

    private fun readV2Header(input: InputStream, magic: ByteArray): ByteArray {
        val header = ByteArray(HEADER_BYTES)
        magic.copyInto(header, 0)
        val remaining = HEADER_BYTES - MAGIC_BYTES
        if (readAtMost(input, header, MAGIC_BYTES, remaining) != remaining) {
            throw IllegalArgumentException(ERRTXT_INVALID_FILE)
        }
        return header
    }

    private fun readExactly(input: InputStream, target: ByteArray, errorMessage: String) {
        if (readAtMost(input, target, 0, target.size) != target.size) {
            throw IllegalArgumentException(errorMessage)
        }
    }

    /** 读到 EOF 或读满 len；处理偶尔返回 0 的 InputStream 实现。 */
    private fun readAtMost(input: InputStream, target: ByteArray, offset: Int, len: Int): Int {
        var pos = offset
        val end = offset + len
        while (pos < end) {
            val read = input.read(target, pos, end - pos)
            if (read < 0) break
            if (read == 0) {
                val one = input.read()
                if (one < 0) break
                target[pos++] = one.toByte()
            } else {
                pos += read
            }
        }
        return pos - offset
    }

    private fun readRemainingBounded(input: InputStream, maxBytes: Long): ByteArray {
        val chunks = ArrayList<ByteArray>()
        var total = 0L
        while (true) {
            val buffer = ByteArray(CHUNK_BYTES)
            val read = readAtMost(input, buffer, 0, buffer.size)
            if (read == 0) break
            if (total + read > maxBytes) {
                throw IllegalArgumentException("旧版加密文件超过 ${LEGACY_MAX_BYTES / (1024 * 1024)} MB 上限，无法在当前版本安全解密")
            }
            total += read
            chunks.add(if (read == buffer.size) buffer else buffer.copyOf(read))
        }
        val result = ByteArray(total.toInt())
        var offset = 0
        for (chunk in chunks) {
            chunk.copyInto(result, offset)
            offset += chunk.size
        }
        return result
    }

    private fun nonceFor(baseNonce: ByteArray, index: Long): ByteArray {
        val nonce = baseNonce.copyOf()
        for (j in 0 until 8) {
            val pos = nonce.size - 8 + j
            val shift = 56 - 8 * j
            val indexByte = ((index ushr shift) and 0xFFL).toInt()
            nonce[pos] = (nonce[pos].toInt() xor indexByte).toByte()
        }
        return nonce
    }

    private fun buildAad(header: ByteArray, index: Long, isFinal: Boolean): ByteArray {
        val aad = ByteArray(header.size + 8 + 1)
        header.copyInto(aad, 0)
        for (j in 0 until 8) {
            aad[header.size + j] = ((index ushr (56 - 8 * j)) and 0xFFL).toByte()
        }
        aad[header.size + 8] = if (isFinal) 1 else 0
        return aad
    }
}
