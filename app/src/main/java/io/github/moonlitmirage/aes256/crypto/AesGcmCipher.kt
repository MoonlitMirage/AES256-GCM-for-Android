package io.github.moonlitmirage.aes256.crypto

import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AES-256-GCM 字符串加解密。
 *
 * 密文为自包含的 Base64 字符串，可直接复制粘贴到 QQ / 微信：
 *   Base64( 随机盐 16B + 随机 IV 12B + AES-GCM 密文及 16B 认证标签 )
 *
 * - 口令：用户输入的任意字符串，经 PBKDF2-HMAC-SHA256（60 万次迭代）+ 随机盐派生为 256 位密钥
 * - 每次加密使用随机盐和随机 IV，同一明文多次加密结果不同
 * - GCM 自带完整性校验：口令错误（派生密钥不匹配）或密文被篡改时解密会明确失败
 */
object AesGcmCipher {

    private val secureRandom = SecureRandom()

    /** 加密：明文 + 口令 -> Base64 密文 */
    fun encrypt(plaintext: String, password: String): String {
        val salt = ByteArray(CryptoSpec.SALT_BYTES).also { secureRandom.nextBytes(it) }
        val key = deriveKey(password, salt)
        val iv = ByteArray(CryptoSpec.IV_BYTES).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance(CryptoSpec.TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(CryptoSpec.TAG_BITS, iv))
        val encrypted = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Base64Util.encode(salt + iv + encrypted)
    }

    /** 解密：Base64 密文 + 口令 -> 明文；失败时抛出带用户可读信息的 [IllegalArgumentException] */
    fun decrypt(cipherText: String, password: String): String {
        val data = try {
            Base64Util.decode(cipherText)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("无效的密文格式")
        }
        if (data.size < CryptoSpec.SALT_BYTES + CryptoSpec.IV_BYTES + 1) {
            throw IllegalArgumentException("无效的密文格式")
        }
        val salt = data.copyOfRange(0, CryptoSpec.SALT_BYTES)
        val iv = data.copyOfRange(CryptoSpec.SALT_BYTES, CryptoSpec.SALT_BYTES + CryptoSpec.IV_BYTES)
        val encrypted = data.copyOfRange(CryptoSpec.SALT_BYTES + CryptoSpec.IV_BYTES, data.size)

        val key = deriveKey(password, salt)
        val cipher = Cipher.getInstance(CryptoSpec.TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(CryptoSpec.TAG_BITS, iv))
        val plain = try {
            cipher.doFinal(encrypted)
        } catch (e: GeneralSecurityException) {
            throw IllegalArgumentException("解密失败：口令错误或密文已被篡改")
        }
        return String(plain, Charsets.UTF_8)
    }

    private fun deriveKey(password: String, salt: ByteArray): SecretKey {
        return KeyDerivation.deriveAesKey(password, salt)
    }
}
