package io.github.moonlitmirage.aes256

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import io.github.moonlitmirage.aes256.crypto.AutoPassword
import io.github.moonlitmirage.aes256.databinding.ActivitySettingsBinding

/**
 * 安全设置页：仅管理“每次加密自动追加 256 位随机后缀”。
 */
class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE
        )
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applySystemBarInsets()

        binding.toolbar.setNavigationOnClickListener { finish() }

        val settings = AppSettings(this)
        binding.swAutoRandomSuffix.text =
            getString(R.string.settings_auto_suffix_switch, AutoPassword.SUFFIX_BITS)
        binding.tvAutoSuffixHint.text =
            getString(R.string.settings_auto_suffix_hint, AutoPassword.SUFFIX_BITS)
        binding.swAutoRandomSuffix.isChecked = settings.autoRandomSuffix

        binding.swAutoRandomSuffix.setOnCheckedChangeListener { _, checked ->
            settings.autoRandomSuffix = checked
        }
    }

    /** edge-to-edge 下避免内容落入状态栏、导航栏与输入法区域。 */
    private fun applySystemBarInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

}
