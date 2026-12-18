package io.github.moonlitmirage.aes256

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.textfield.TextInputEditText
import io.github.moonlitmirage.aes256.crypto.AesGcmCipher
import io.github.moonlitmirage.aes256.crypto.FileCipher
import io.github.moonlitmirage.aes256.databinding.ActivityMainBinding
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream

/**
 * 主界面采用“选择方向 -> 填来源 -> 主操作 -> 看结果”的单向流程：
 *
 * - 顶部「加密模式 / 解密模式」决定明文卡、密文卡谁是输入、谁是输出；
 * - 每张卡片右上角可直接切换载体（文本 / TXT 文件 / BIN 文件），无需进入设置；
 * - 两张卡片会按输入在上、输出在下的顺序排列，中间只保留一个高强调主按钮；
 * - 文件模式下始终显示已选源文件或最近一次保存结果，主按钮文案也随来源/目标变化。
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    private enum class Operation { ENCRYPT, DECRYPT }

    private enum class SourceSide { PLAIN, CIPHER }

    private sealed class OperationResult {
        data class Text(val value: String) : OperationResult()
        data class File(val uri: Uri, val displayName: String) : OperationResult()
    }

    private val clipboardHandler = Handler(Looper.getMainLooper())
    private var clearClipboardRunnable: Runnable? = null

    private var operation = Operation.ENCRYPT
    private var processing = false
    private var updatingUi = false

    /** 当前选择的源文件；输出文件由系统保存对话框在操作开始时创建。 */
    private var plainSourceUri: Uri? = null
    private var plainSourceName: String? = null
    private var cipherSourceUri: Uri? = null
    private var cipherSourceName: String? = null

    /** 最近一次成功保存的输出文件名，仅用于在文件面板中显示结果。 */
    private var lastEncryptedName: String? = null
    private var lastDecryptedName: String? = null

    /** 等待系统文件对话框返回时暂存的动作，配置变化后也能继续。 */
    private var pendingSaveOperation: Operation? = null
    private var pendingPickSide: SourceSide? = null

    /** 文本模式单次载入/解密上限：避免超长文本拖垮 EditText 布局。 */
    private val maxTextBytes = 1024L * 1024L

    private val sourceOpenLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val side = pendingPickSide
            pendingPickSide = null
            if (uri == null || side == null) return@registerForActivityResult

            takeReadPermission(uri)
            val name = displayName(uri)
            when (side) {
                SourceSide.PLAIN -> {
                    releaseReadPermission(plainSourceUri, uri)
                    plainSourceUri = uri
                    plainSourceName = name
                    showMsg(R.string.msg_plain_file_selected)
                }
                SourceSide.CIPHER -> {
                    releaseReadPermission(cipherSourceUri, uri)
                    cipherSourceUri = uri
                    cipherSourceName = name
                    showMsg(R.string.msg_cipher_file_selected)
                }
            }
            refreshUi()
        }

    private val binOutputLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            onSaveDestinationChosen(Operation.ENCRYPT, uri)
        }

    private val txtOutputLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
            onSaveDestinationChosen(Operation.DECRYPT, uri)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applyRootInsets()
        restoreState(savedInstanceState)
        setupToolbar()
        setupListeners()
        refreshUi()
    }

    override fun onResume() {
        super.onResume()
        // 设置页也可能修改载体；返回时重新对齐卡片上的分段按钮。
        if (::binding.isInitialized) refreshUi()
    }

    private fun setupToolbar() {
        binding.toolbar.inflateMenu(R.menu.menu_main)
        binding.toolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.action_settings -> {
                    if (!processing) startActivity(Intent(this, SettingsActivity::class.java))
                    true
                }
                else -> false
            }
        }
    }

    private fun setupListeners() {
        binding.btnAction.setOnClickListener { onActionClick() }

        binding.operationGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || updatingUi || processing) return@addOnButtonCheckedListener
            val selected = when (checkedId) {
                R.id.btnOpEncrypt -> Operation.ENCRYPT
                R.id.btnOpDecrypt -> Operation.DECRYPT
                else -> return@addOnButtonCheckedListener
            }
            if (selected != operation) {
                hideKeyboardAndClearFocus()
                operation = selected
                refreshUi()
                binding.scrollView.post { binding.scrollView.smoothScrollTo(0, 0) }
            }
        }

        binding.plainModeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || updatingUi || processing) return@addOnButtonCheckedListener
            val useFile = checkedId == R.id.btnPlainTxt
            if (useFile != plainFromTxt()) {
                if (useFile) hideKeyboardAndClearFocus()
                prefs().edit().putBoolean(SettingsActivity.KEY_PLAIN_FROM_TXT, useFile).apply()
                refreshUi()
            }
        }

        binding.cipherModeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || updatingUi || processing) return@addOnButtonCheckedListener
            val useFile = checkedId == R.id.btnCipherBin
            if (useFile != cipherToBin()) {
                if (useFile) hideKeyboardAndClearFocus()
                prefs().edit().putBoolean(SettingsActivity.KEY_CIPHER_TO_BIN, useFile).apply()
                refreshUi()
            }
        }

        binding.btnPickPlainFile.setOnClickListener { pickSource(SourceSide.PLAIN) }
        binding.btnPickCipherFile.setOnClickListener { pickSource(SourceSide.CIPHER) }

        binding.btnCopyPlain.setOnClickListener { copyPlain() }
        binding.btnPastePlain.setOnClickListener { pasteIntoPlain() }
        binding.btnClearPlain.setOnClickListener { binding.inputEdit.text?.clear() }
        binding.btnCopyCipher.setOnClickListener { copyCipher() }
        binding.btnPasteCipher.setOnClickListener { pasteIntoCipher() }
        binding.btnClearCipher.setOnClickListener { binding.cipherEdit.text?.clear() }
    }

    /**
     * 按操作方向与两侧载体刷新：
     * - 输入卡片永远在上、输出卡片在下（通过重排 flowContainer 完成）；
     * - 只在文件模式下显示文件面板，并区分“选源文件”与“最近保存结果”；
     * - 同步两组载体分段按钮与设置页偏好。
     */
    private fun refreshUi() {
        if (!::binding.isInitialized) return
        updatingUi = true
        try {
            val plainFile = plainFromTxt()
            val cipherFile = cipherToBin()

            binding.operationGroup.check(
                if (operation == Operation.ENCRYPT) R.id.btnOpEncrypt else R.id.btnOpDecrypt
            )
            binding.plainModeGroup.check(if (plainFile) R.id.btnPlainTxt else R.id.btnPlainText)
            binding.cipherModeGroup.check(if (cipherFile) R.id.btnCipherBin else R.id.btnCipherText)

            if (operation == Operation.ENCRYPT) {
                binding.plainCardTitle.setText(R.string.input_title)
                binding.cipherCardTitle.setText(R.string.cipher_title)
                arrangeFlow(binding.plainCard, binding.actionRow, binding.cipherCard)
            } else {
                binding.cipherCardTitle.setText(R.string.cipher_input_title)
                binding.plainCardTitle.setText(R.string.plain_output_title)
                arrangeFlow(binding.cipherCard, binding.actionRow, binding.plainCard)
            }

            binding.plainTextContainer.isVisible = !plainFile
            binding.plainFilePanel.isVisible = plainFile
            binding.cipherTextContainer.isVisible = !cipherFile
            binding.cipherFilePanel.isVisible = cipherFile

            if (plainFile) refreshPlainFilePanel()
            if (cipherFile) refreshCipherFilePanel()
        } finally {
            updatingUi = false
        }
        applyProcessingState()
    }

    private fun arrangeFlow(first: View, middle: View, last: View) {
        val flow = binding.flowContainer
        if (flow.childCount == 3 && flow.getChildAt(0) === first &&
            flow.getChildAt(1) === middle && flow.getChildAt(2) === last
        ) {
            return
        }
        flow.removeAllViews()
        flow.addView(first)
        flow.addView(middle)
        flow.addView(last)
    }

    private fun refreshPlainFilePanel() {
        val sourceRole = operation == Operation.ENCRYPT
        if (sourceRole) {
            val name = plainSourceName
            binding.plainFileStatus.text =
                name ?: getString(R.string.file_plain_none)
            binding.plainFileHint.setText(R.string.file_plain_source_hint)
            binding.btnPickPlainFile.isVisible = true
            binding.btnPickPlainFile.setText(
                if (name == null) R.string.btn_pick_plain_file else R.string.btn_change_plain_file
            )
        } else {
            val saved = lastDecryptedName
            binding.plainFileStatus.text =
                if (saved == null) getString(R.string.file_plain_result_empty)
                else getString(R.string.file_saved_status, saved)
            binding.plainFileHint.setText(R.string.file_plain_result_hint)
            binding.btnPickPlainFile.isVisible = false
        }
    }

    private fun refreshCipherFilePanel() {
        val resultRole = operation == Operation.ENCRYPT
        if (resultRole) {
            val saved = lastEncryptedName
            binding.cipherFileStatus.text =
                if (saved == null) getString(R.string.file_cipher_result_empty)
                else getString(R.string.file_saved_status, saved)
            binding.cipherFileHint.setText(R.string.file_cipher_result_hint)
            binding.btnPickCipherFile.isVisible = false
        } else {
            val name = cipherSourceName
            binding.cipherFileStatus.text =
                name ?: getString(R.string.file_cipher_none)
            binding.cipherFileHint.setText(R.string.file_cipher_source_hint)
            binding.btnPickCipherFile.isVisible = true
            binding.btnPickCipherFile.setText(
                if (name == null) R.string.btn_pick_cipher_file else R.string.btn_change_cipher_file
            )
        }
    }

    /** 忙碌时禁用所有能改变任务或输入的动作，并显示主按钮进度与文案。 */
    private fun setProcessing(value: Boolean) {
        processing = value
        applyProcessingState()
    }

    private fun applyProcessingState() {
        val enabled = !processing
        binding.progressIndicator.isVisible = processing
        binding.btnAction.isEnabled = enabled
        binding.btnAction.setText(actionLabelRes())
        binding.btnAction.setIconResource(
            if (operation == Operation.ENCRYPT) R.drawable.ic_lock else R.drawable.ic_lock_open
        )

        binding.keyEdit.isEnabled = enabled
        binding.inputEdit.isEnabled = enabled
        binding.cipherEdit.isEnabled = enabled
        setGroupEnabled(binding.operationGroup, enabled)
        setGroupEnabled(binding.plainModeGroup, enabled)
        setGroupEnabled(binding.cipherModeGroup, enabled)
        binding.btnPickPlainFile.isEnabled = enabled
        binding.btnPickCipherFile.isEnabled = enabled
        listOf(
            binding.btnCopyPlain, binding.btnPastePlain, binding.btnClearPlain,
            binding.btnCopyCipher, binding.btnPasteCipher, binding.btnClearCipher
        ).forEach { it.isEnabled = enabled }
        binding.toolbar.menu.findItem(R.id.action_settings)?.isEnabled = enabled
    }

    private fun setGroupEnabled(group: ViewGroup, enabled: Boolean) {
        for (i in 0 until group.childCount) group.getChildAt(i).isEnabled = enabled
    }

    /** 主按钮文案直接说明来源、结果去向与是否自动复制。 */
    private fun actionLabelRes(): Int {
        if (processing) {
            return if (operation == Operation.ENCRYPT) R.string.btn_encrypting else R.string.btn_decrypting
        }
        val plainFile = plainFromTxt()
        val cipherFile = cipherToBin()
        return when (operation) {
            Operation.ENCRYPT -> when {
                plainFile && cipherFile -> R.string.btn_encrypt_files
                plainFile -> R.string.btn_encrypt_file_to_text
                cipherFile -> R.string.btn_encrypt_text_to_file
                else -> R.string.btn_encrypt_text_to_text
            }
            Operation.DECRYPT -> when {
                plainFile && cipherFile -> R.string.btn_decrypt_files
                plainFile -> R.string.btn_decrypt_text_to_file
                cipherFile -> R.string.btn_decrypt_file_to_text
                else -> R.string.btn_decrypt_text_to_text
            }
        }
    }

    private fun onActionClick() {
        if (processing) return
        val key = currentKey() ?: return
        val plainFile = plainFromTxt()
        val cipherFile = cipherToBin()

        when (operation) {
            Operation.ENCRYPT -> {
                if (plainFile) {
                    if (plainSourceUri == null) {
                        showMsg(R.string.msg_need_plain_file)
                        pickSource(SourceSide.PLAIN)
                        return
                    }
                } else if (binding.inputEdit.text.isNullOrEmpty()) {
                    showMsg(R.string.msg_need_content)
                    binding.inputEdit.requestFocus()
                    return
                }
                hideKeyboardAndClearFocus()
                if (cipherFile) {
                    pendingSaveOperation = Operation.ENCRYPT
                    val suggested = if (plainFile) {
                        getString(
                            R.string.encrypt_file_name,
                            stripExtension(plainSourceName ?: displayName(plainSourceUri!!))
                        )
                    } else {
                        getString(R.string.encrypt_text_file_name)
                    }
                    binOutputLauncher.launch(suggested)
                } else {
                    startOperation(Operation.ENCRYPT, key, null)
                }
            }

            Operation.DECRYPT -> {
                if (cipherFile) {
                    if (cipherSourceUri == null) {
                        showMsg(R.string.msg_need_cipher_file)
                        pickSource(SourceSide.CIPHER)
                        return
                    }
                } else if (binding.cipherEdit.text?.toString().orEmpty().isBlank()) {
                    showMsg(R.string.msg_need_cipher)
                    binding.cipherEdit.requestFocus()
                    return
                }
                hideKeyboardAndClearFocus()
                if (plainFile) {
                    pendingSaveOperation = Operation.DECRYPT
                    val suggested = if (cipherFile) {
                        getString(
                            R.string.decrypt_file_name,
                            stripExtension(cipherSourceName ?: displayName(cipherSourceUri!!))
                        )
                    } else {
                        getString(R.string.decrypt_text_file_name)
                    }
                    txtOutputLauncher.launch(suggested)
                } else {
                    startOperation(Operation.DECRYPT, key, null)
                }
            }
        }
    }

    private fun onSaveDestinationChosen(operationForSave: Operation, uri: Uri?) {
        pendingSaveOperation = null
        if (uri == null) return
        val sourceUri = when {
            operationForSave == Operation.ENCRYPT && plainFromTxt() -> plainSourceUri
            operationForSave == Operation.DECRYPT && cipherToBin() -> cipherSourceUri
            else -> null
        }
        if (sourceUri != null && sourceUri == uri) {
            showMsg(R.string.msg_output_same_as_input)
            return
        }
        val key = currentKey() ?: return
        startOperation(operationForSave, key, uri)
    }

    private fun startOperation(selected: Operation, key: String, outputUri: Uri?) {
        if (processing) return
        setProcessing(true)
        lifecycleScope.launch {
            try {
                when (val result = executeOperation(selected, key, outputUri)) {
                    is OperationResult.Text -> applyTextResult(selected, result.value)
                    is OperationResult.File -> {
                        if (selected == Operation.ENCRYPT) {
                            lastEncryptedName = result.displayName
                            showMsg(getString(R.string.msg_file_encrypted_saved, result.displayName))
                        } else {
                            lastDecryptedName = result.displayName
                            showMsg(getString(R.string.msg_file_decrypted_saved, result.displayName))
                        }
                        refreshUi()
                        revealOutput()
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val fallback = if (selected == Operation.ENCRYPT) R.string.msg_encrypt_fail else R.string.msg_decrypt_fail
                showMsg(e.message ?: getString(fallback))
            } finally {
                setProcessing(false)
            }
        }
    }

    private fun applyTextResult(selected: Operation, value: String) {
        if (selected == Operation.ENCRYPT) {
            binding.cipherEdit.setText(value)
            binding.cipherEdit.setSelection(0)
            copyToClipboard(value)
            showMsg(R.string.msg_encrypted_copied)
            revealOutput()
        } else {
            binding.inputEdit.setText(value)
            binding.inputEdit.setSelection(0)
            showMsg(R.string.msg_decrypted)
            revealOutput()
        }
    }

    /** 操作成功后把输出卡片滚入视野；大屏无需滚动时调用无副作用。 */
    private fun revealOutput() {
        binding.scrollView.post { binding.scrollView.fullScroll(View.FOCUS_DOWN) }
    }

    /** 所有四种组合（文本/文件 × 加密/解密）集中在这里，结果只在校验/认证成功后写回 UI。 */
    private suspend fun executeOperation(
        selected: Operation,
        key: String,
        outputUri: Uri?
    ): OperationResult {
        val plainFile = plainFromTxt()
        val cipherFile = cipherToBin()

        if (selected == Operation.ENCRYPT) {
            return when {
                !plainFile && !cipherFile -> {
                    val plain = binding.inputEdit.text?.toString().orEmpty()
                    val cipher = withContext(Dispatchers.Default) { AesGcmCipher.encrypt(plain, key) }
                    OperationResult.Text(cipher)
                }

                plainFile && !cipherFile -> {
                    val input = plainSourceUri ?: throw IOException("未选择明文文件")
                    val text = withContext(Dispatchers.IO) {
                        openRequiredInput(input).use { readUtf8Limited(it, maxTextBytes) }
                    }
                    val cipher = withContext(Dispatchers.Default) { AesGcmCipher.encrypt(text, key) }
                    OperationResult.Text(cipher)
                }

                !plainFile && cipherFile -> {
                    val output = outputUri ?: throw IOException("未选择保存位置")
                    val plain = binding.inputEdit.text?.toString().orEmpty()
                    val name = withContext(Dispatchers.IO) {
                        val out = contentResolver.openOutputStream(output) ?: throw IOException("无法保存文件")
                        out.use {
                            FileCipher.encryptFile(
                                ByteArrayInputStream(plain.toByteArray(Charsets.UTF_8)),
                                it,
                                key
                            )
                        }
                        displayName(output)
                    }
                    OperationResult.File(output, name)
                }

                else -> {
                    val input = plainSourceUri ?: throw IOException("未选择明文文件")
                    val output = outputUri ?: throw IOException("未选择保存位置")
                    val name = withContext(Dispatchers.IO) {
                        openRequiredInput(input).use { ins ->
                            val out = contentResolver.openOutputStream(output) ?: throw IOException("无法保存文件")
                            out.use { FileCipher.encryptFile(ins, it, key) }
                        }
                        displayName(output)
                    }
                    OperationResult.File(output, name)
                }
            }
        }

        return when {
            !cipherFile && !plainFile -> {
                val cipher = binding.cipherEdit.text?.toString().orEmpty()
                val plain = withContext(Dispatchers.Default) { AesGcmCipher.decrypt(cipher, key) }
                OperationResult.Text(plain)
            }

            !cipherFile && plainFile -> {
                val output = outputUri ?: throw IOException("未选择保存位置")
                val cipher = binding.cipherEdit.text?.toString().orEmpty()
                val plain = withContext(Dispatchers.Default) { AesGcmCipher.decrypt(cipher, key) }
                val name = withContext(Dispatchers.IO) {
                    val out = contentResolver.openOutputStream(output) ?: throw IOException("无法保存文件")
                    out.use { it.write(plain.toByteArray(Charsets.UTF_8)) }
                    displayName(output)
                }
                OperationResult.File(output, name)
            }

            cipherFile && !plainFile -> {
                val input = cipherSourceUri ?: throw IOException("未选择密文文件")
                val plain = withContext(Dispatchers.IO) {
                    val bytes = ByteArrayOutputStream()
                    FileCipher.decryptFile(
                        openInput = { openRequiredInput(input) },
                        openOutput = { bytes },
                        password = key,
                        maxPlaintextBytes = maxTextBytes
                    )
                    bytes.toString(Charsets.UTF_8.name())
                }
                OperationResult.Text(plain)
            }

            else -> {
                val input = cipherSourceUri ?: throw IOException("未选择密文文件")
                val output = outputUri ?: throw IOException("未选择保存位置")
                val name = withContext(Dispatchers.IO) {
                    FileCipher.decryptFile(
                        openInput = { openRequiredInput(input) },
                        openOutput = {
                            contentResolver.openOutputStream(output) ?: throw IOException("无法保存文件")
                        },
                        password = key
                    )
                    displayName(output)
                }
                OperationResult.File(output, name)
            }
        }
    }

    private fun currentKey(): String? {
        val key = binding.keyEdit.text?.toString().orEmpty()
        if (key.isEmpty()) {
            showMsg(R.string.msg_need_key)
            binding.keyEdit.requestFocus()
            return null
        }
        return key
    }

    private fun pickSource(side: SourceSide) {
        if (processing) return
        pendingPickSide = side
        hideKeyboardAndClearFocus()
        val mimeTypes = when (side) {
            SourceSide.PLAIN -> arrayOf("text/plain")
            SourceSide.CIPHER -> arrayOf("*/*")
        }
        sourceOpenLauncher.launch(mimeTypes)
    }

    private fun openRequiredInput(uri: Uri): InputStream =
        contentResolver.openInputStream(uri) ?: throw IOException("无法打开文件")

    private fun takeReadPermission(uri: Uri) {
        runCatching {
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    private fun releaseReadPermission(old: Uri?, replacement: Uri) {
        if (old != null && old != replacement) {
            runCatching {
                contentResolver.releasePersistableUriPermission(old, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
        }
    }

    private fun hideKeyboardAndClearFocus() {
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        imm.hideSoftInputFromWindow(binding.root.windowToken, 0)
        binding.root.findFocus()?.clearFocus()
    }

    /** 读取 UTF-8 文本并强制字节上限，避免先整份读入内存再检查大小。 */
    private fun readUtf8Limited(input: InputStream, maxBytes: Long): String {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            if (read == 0) continue
            total += read
            if (total > maxBytes) {
                throw IllegalArgumentException(
                    getString(R.string.msg_file_too_large, (total + 1023) / 1024, maxBytes / 1024)
                )
            }
            out.write(buffer, 0, read)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun prefs() = getSharedPreferences(SettingsActivity.PREFS_NAME, Context.MODE_PRIVATE)

    private fun plainFromTxt() = prefs().getBoolean(SettingsActivity.KEY_PLAIN_FROM_TXT, false)

    private fun cipherToBin() = prefs().getBoolean(SettingsActivity.KEY_CIPHER_TO_BIN, false)

    private fun stripExtension(name: String): String {
        val idx = name.lastIndexOf('.')
        return if (idx > 0) name.substring(0, idx) else name
    }

    /** 从系统文件选择器 URI 中取显示名，用于状态面板和建议输出文件名。 */
    private fun displayName(uri: Uri): String {
        runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val name = cursor.getString(0)
                    if (!name.isNullOrBlank()) return name
                }
            }
        }
        return "file"
    }

    /** 复制明文框内容（共享剪贴板，随后定时尝试清理）。 */
    private fun copyPlain() {
        val plain = binding.inputEdit.text?.toString().orEmpty()
        if (plain.isEmpty()) {
            showMsg(R.string.msg_no_plain)
            return
        }
        copyToClipboard(plain)
        scheduleClipboardClear(plain)
        showMsg(R.string.msg_copied)
    }

    private fun pasteIntoPlain() {
        val text = clipboardText()
        if (text.isNullOrEmpty()) {
            showMsg(R.string.msg_clipboard_empty)
            return
        }
        binding.inputEdit.setText(text)
        binding.inputEdit.setSelection(text.length)
        showMsg(R.string.msg_pasted)
    }

    private fun pasteIntoCipher() {
        val text = clipboardText()
        if (text.isNullOrEmpty()) {
            showMsg(R.string.msg_clipboard_empty)
            return
        }
        binding.cipherEdit.setText(text)
        binding.cipherEdit.setSelection(text.length)
        showMsg(R.string.msg_pasted)
    }

    private fun copyCipher() {
        val cipher = binding.cipherEdit.text?.toString().orEmpty()
        if (cipher.isEmpty()) {
            showMsg(R.string.msg_no_cipher)
            return
        }
        copyToClipboard(cipher)
        showMsg(R.string.msg_copied)
    }

    private fun copyToClipboard(text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("cipher-text", text))
    }

    private fun clipboardText(): String? {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return cm.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)
            ?.coerceToText(this)
            ?.toString()
    }

    /** 仅清理本应用刚复制的明文；期间若剪贴板已被别的内容替换则不动。 */
    private fun scheduleClipboardClear(text: String) {
        clearClipboardRunnable?.let { clipboardHandler.removeCallbacks(it) }
        val runnable = Runnable {
            clearClipboardRunnable = null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val stillOwned = runCatching { clipboardText() == text }.getOrDefault(false)
                if (stillOwned) {
                    runCatching {
                        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.clearPrimaryClip()
                    }
                }
            }
        }
        clearClipboardRunnable = runnable
        clipboardHandler.postDelayed(runnable, CLIPBOARD_CLEAR_DELAY_MS)
    }

    private fun showMsg(resId: Int) = showMsg(getString(resId))

    private fun showMsg(msg: String) {
        Snackbar.make(binding.root, msg, Snackbar.LENGTH_SHORT).show()
    }

    private fun applyRootInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

    private fun restoreState(state: Bundle?) {
        if (state == null) return
        operation = state.getString(KEY_OPERATION)?.let { name ->
            runCatching { Operation.valueOf(name) }.getOrNull()
        } ?: Operation.ENCRYPT
        pendingSaveOperation = state.getString(KEY_PENDING_SAVE)?.let { name ->
            runCatching { Operation.valueOf(name) }.getOrNull()
        }
        pendingPickSide = state.getString(KEY_PENDING_PICK)?.let { name ->
            runCatching { SourceSide.valueOf(name) }.getOrNull()
        }
        plainSourceUri = state.getString(KEY_PLAIN_URI)?.let(Uri::parse)
        plainSourceName = state.getString(KEY_PLAIN_NAME)
        cipherSourceUri = state.getString(KEY_CIPHER_URI)?.let(Uri::parse)
        cipherSourceName = state.getString(KEY_CIPHER_NAME)
        lastEncryptedName = state.getString(KEY_LAST_ENCRYPTED)
        lastDecryptedName = state.getString(KEY_LAST_DECRYPTED)
        if (plainSourceUri != null && plainSourceName == null) {
            plainSourceName = runCatching { displayName(plainSourceUri!!) }.getOrNull()
        }
        if (cipherSourceUri != null && cipherSourceName == null) {
            cipherSourceName = runCatching { displayName(cipherSourceUri!!) }.getOrNull()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(KEY_OPERATION, operation.name)
        outState.putString(KEY_PENDING_SAVE, pendingSaveOperation?.name)
        outState.putString(KEY_PENDING_PICK, pendingPickSide?.name)
        outState.putString(KEY_PLAIN_URI, plainSourceUri?.toString())
        outState.putString(KEY_PLAIN_NAME, plainSourceName)
        outState.putString(KEY_CIPHER_URI, cipherSourceUri?.toString())
        outState.putString(KEY_CIPHER_NAME, cipherSourceName)
        outState.putString(KEY_LAST_ENCRYPTED, lastEncryptedName)
        outState.putString(KEY_LAST_DECRYPTED, lastDecryptedName)
    }

    override fun onDestroy() {
        clearClipboardRunnable?.let { clipboardHandler.removeCallbacks(it) }
        clearClipboardRunnable = null
        super.onDestroy()
    }

    companion object {
        private const val CLIPBOARD_CLEAR_DELAY_MS = 60_000L
        private const val KEY_OPERATION = "ui_operation"
        private const val KEY_PENDING_SAVE = "ui_pending_save"
        private const val KEY_PENDING_PICK = "ui_pending_pick"
        private const val KEY_PLAIN_URI = "ui_plain_uri"
        private const val KEY_PLAIN_NAME = "ui_plain_name"
        private const val KEY_CIPHER_URI = "ui_cipher_uri"
        private const val KEY_CIPHER_NAME = "ui_cipher_name"
        private const val KEY_LAST_ENCRYPTED = "ui_last_encrypted"
        private const val KEY_LAST_DECRYPTED = "ui_last_decrypted"
    }
}
