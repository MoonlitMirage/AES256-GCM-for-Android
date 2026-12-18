package io.github.moonlitmirage.aes256.crypto

import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * 全项目共享的密码学参数。修改任何值前必须同步更新 FORMAT.md 与兼容性测试。
 */
internal object CryptoSpec {
    const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val KEY_BITS = 256
    const val SALT_BYTES = 16
    const val IV_BYTES = 12
    const val TAG_BITS = 128
    const val TAG_BYTES = TAG_BITS / 8

    const val PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256"
    const val PBKDF2_ITERATIONS = 600_000

    const val FILE_CHUNK_BYTES = 64 * 1024
    const val FILE_HEADER_BYTES = 32
    const val FILE_MAGIC_V2 = "CYG2"
    const val FILE_MAGIC_V1 = "CYPT"

    /** 单密钥最多允许的 GCM 调用次数（块序号 0 .. 2^32-1）。 */
    const val MAX_FILE_CHUNKS = 1L shl 32

    /** 旧版单次 GCM 文件无法真正流式认证，兼容解密时限制整份密文大小。 */
    const val LEGACY_FILE_MAX_BYTES = 64L * 1024 * 1024
}

/**
 * PBKDF2-HMAC-SHA256 密钥派生。
 * 派生完成后清除 PBEKeySpec 与临时字符/密钥数组中的副本（JVM 无法保证擦除调用方传入的 String）。
 */
internal object KeyDerivation {
    fun deriveAesKey(password: String, salt: ByteArray): SecretKey {
        val passwordChars = password.toCharArray()
        val spec = PBEKeySpec(
            passwordChars,
            salt,
            CryptoSpec.PBKDF2_ITERATIONS,
            CryptoSpec.KEY_BITS
        )
        var encoded: ByteArray? = null
        try {
            encoded = SecretKeyFactory.getInstance(CryptoSpec.PBKDF2_ALGORITHM)
                .generateSecret(spec)
                .encoded
            return SecretKeySpec(encoded, "AES")
        } finally {
            spec.clearPassword()
            passwordChars.fill('\u0000')
            encoded?.fill(0)
        }
    }
}
