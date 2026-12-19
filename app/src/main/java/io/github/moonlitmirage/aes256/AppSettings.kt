package io.github.moonlitmirage.aes256

import android.content.Context
import android.content.SharedPreferences

/**
 * 应用偏好的唯一事实来源（SSOT）：文件/键名、默认值只在这里出现一次。
 * MainActivity 与 SettingsActivity 都通过本类读写，不再各自声明常量。
 */
internal class AppSettings(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE)

    /** 文本/文件载体：明文侧是否使用 TXT 文件。 */
    var plainFromTxt: Boolean
        get() = prefs.getBoolean(KEY_PLAIN_FROM_TXT, false)
        set(value) {
            prefs.edit().putBoolean(KEY_PLAIN_FROM_TXT, value).apply()
        }

    /** 文本/文件载体：密文侧是否使用 BIN 文件。 */
    var cipherToBin: Boolean
        get() = prefs.getBoolean(KEY_CIPHER_TO_BIN, false)
        set(value) {
            prefs.edit().putBoolean(KEY_CIPHER_TO_BIN, value).apply()
        }

    /** 每次加密自动追加 256 位随机后缀（默认开启）。 */
    var autoRandomSuffix: Boolean
        get() = prefs.getBoolean(KEY_AUTO_RANDOM_SUFFIX, DEFAULT_AUTO_RANDOM_SUFFIX)
        set(value) {
            prefs.edit().putBoolean(KEY_AUTO_RANDOM_SUFFIX, value).apply()
        }

    companion object {
        const val FILE_NAME = "settings"
        const val DEFAULT_AUTO_RANDOM_SUFFIX = true

        private const val KEY_PLAIN_FROM_TXT = "plain_from_txt"
        private const val KEY_CIPHER_TO_BIN = "cipher_to_bin"
        private const val KEY_AUTO_RANDOM_SUFFIX = "auto_random_suffix"
    }
}
