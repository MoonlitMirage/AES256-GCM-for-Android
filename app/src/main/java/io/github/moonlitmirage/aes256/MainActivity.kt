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
import android.text.method.PasswordTransformationMethod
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
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import com.google.android.material.snackbar.Snackbar
import io.github.moonlitmirage.aes256.crypto.AesGcmCipher
import io.github.moonlitmirage.aes256.crypto.AutoPassword
import io.github.moonlitmirage.aes256.crypto.AutoPasswordState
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
 * 单屏接力式工作台：固定视口、不滚动整页，只让输入文本框在自身区域内部滚动。
 *
 * 顶部「加密模式 / 解密模式」表示当前输入属于哪一侧；一次成功后自动把结果交给相反方向：
 * - 加密成功 → 密文填入解密输入，顶部切到「解密模式」（文件模式则选用刚生成的 BIN）；
 * - 解密成功 → 明文填入加密输入，顶部切到「加密模式」（文件模式则选用刚生成的 TXT）。
 *
 * 两个方向各自保留草稿，随时点顶部另一模式即可回到原输入继续修改。
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val settings by lazy { AppSettings(this) }

    private enum class Operation { ENCRYPT, DECRYPT }

    private enum class SourceSide { PLAIN, CIPHER }

    private enum class EditField { KEY, INPUT }

    /**
     * 每个方向各自保留输入草稿，切换方向再切回来不会丢失。
     * [fromResult] 表示当前内容刚由上一方向的操作生成（顶部仍是目标侧模式，但标题显示「…结果」）。
     */
    private data class Work(
        var input: String = "",
        var fromResult: Boolean = false
    )

    private sealed class OperationResult {
        data class Text(val value: String) : OperationResult()
        data class File(val uri: Uri, val displayName: String) : OperationResult()
    }

    private val clipboardHandler = Handler(Looper.getMainLooper())
    private var clearClipboardRunnable: Runnable? = null

    private val encryptWork = Work()
    private val decryptWork = Work()

    private var operation = Operation.ENCRYPT
    private var processing = false
    private var updatingUi = false
    private var imeVisible = false
    private var lastFocusedField: EditField? = null

    /** 仅内存：上次自动合成的完整口令；绝不写入磁盘或 savedInstanceState。 */
    private var autoPasswordState: AutoPasswordState? = null
    private var writingGeneratedPassword = false
    private var internalTransitionPending = false

    /** 文件来源：加密时读取明文 TXT，解密时读取密文 BIN。 */
    private var plainSourceUri: Uri? = null
    private var plainSourceName: String? = null
    private var cipherSourceUri: Uri? = null
    private var cipherSourceName: String? = null

    /** 等待系统文件选择器返回时暂存，配置变化后也能继续。 */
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
                    encryptWork.fromResult = false
                    showMsg(R.string.msg_plain_file_selected)
                }
                SourceSide.CIPHER -> {
                    releaseReadPermission(cipherSourceUri, uri)
                    cipherSourceUri = uri
                    cipherSourceName = name
                    decryptWork.fromResult = false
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

    private fun setupToolbar() {
        binding.toolbar.inflateMenu(R.menu.menu_main)
        binding.toolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.action_settings -> {
                    if (!processing) {
                        internalTransitionPending = true
                        startActivity(Intent(this, SettingsActivity::class.java))
                    }
                    true
                }
                else -> false
            }
        }
    }

    override fun onResume() {
        super.onResume()
        internalTransitionPending = false
        if (!::binding.isInitialized) return
        if (!autoRandomSuffixEnabled()) autoPasswordState = null
        refreshAutoPasswordUi()
        applyProcessingState()
    }

    private fun setupListeners() {
        binding.btnAction.setOnClickListener { onActionClick() }
        binding.btnCopyPassword.setOnClickListener { copyPassword() }
        binding.btnClearPassword.setOnClickListener { clearPassword() }
        binding.btnPickFile.setOnClickListener { pickSourceForCurrentOperation() }
        binding.btnCopyInput.setOnClickListener { copyInput() }
        binding.btnPasteInput.setOnClickListener { pasteInput() }
        binding.btnClearInput.setOnClickListener { clearInput() }

        // 键盘弹出时进入“专注编辑态”：只保留当前正在输入的卡片和主操作，避免固定视口被压缩。
        val focusChanged = View.OnFocusChangeListener { view, hasFocus ->
            if (hasFocus) {
                lastFocusedField = when (view.id) {
                    R.id.keyEdit -> EditField.KEY
                    R.id.inputEdit -> EditField.INPUT
                    else -> lastFocusedField
                }
            }
            binding.root.post { if (::binding.isInitialized) applyProcessingState() }
        }
        binding.keyEdit.setOnFocusChangeListener(focusChanged)
        binding.inputEdit.setOnFocusChangeListener(focusChanged)
        binding.root.viewTreeObserver.addOnGlobalFocusChangeListener { _, newFocus ->
            when (newFocus) {
                binding.inputEdit -> lastFocusedField = EditField.INPUT
                binding.keyEdit -> lastFocusedField = EditField.KEY
            }
            binding.root.post { if (::binding.isInitialized) applyProcessingState() }
        }

        // 输入草稿实时保存到当前方向的 Work，切换模式/方向或旋转屏幕都不丢。
        binding.inputEdit.doAfterTextChanged { editable ->
            if (!updatingUi && !processing) {
                val work = currentWork()
                work.input = editable?.toString().orEmpty()
                if (work.fromResult) {
                    work.fromResult = false
                    binding.cardTitle.setText(cardTitleRes(work))
                }
            }
        }

        // 用户手动改动过口令框任何字符，就清空自动合成状态；之后整段文本视为原始口令。
        binding.keyEdit.doAfterTextChanged { editable ->
            val state = autoPasswordState
            // 某些控件（如显示/隐藏密码切换）会以相同文本重新 setText 并触发回调；
            // 只有文本真的不再等于上次生成的完整口令时才视为用户编辑。
            if (!writingGeneratedPassword && state != null && editable?.toString() != state.full) {
                autoPasswordState = null
                refreshAutoPasswordUi()
            }
        }

        binding.operationGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || updatingUi || processing) return@addOnButtonCheckedListener
            val selected = when (checkedId) {
                R.id.btnOpEncrypt -> Operation.ENCRYPT
                R.id.btnOpDecrypt -> Operation.DECRYPT
                else -> return@addOnButtonCheckedListener
            }
            if (selected != operation) {
                syncInputFromField()
                hideKeyboardAndClearFocus()
                operation = selected
                refreshUi()
            }
        }

        // 卡片头部：切换“来源”载体。加密时是明文侧，解密时是密文侧。
        binding.sourceModeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || updatingUi || processing) return@addOnButtonCheckedListener
            val useFile = checkedId == R.id.btnSourceFile
            val sideIsPlain = operation == Operation.ENCRYPT
            val current = if (sideIsPlain) plainFromTxt() else cipherToBin()
            if (useFile != current) {
                syncInputFromField()
                if (useFile) hideKeyboardAndClearFocus()
                if (sideIsPlain) settings.plainFromTxt = useFile else settings.cipherToBin = useFile
                currentWork().fromResult = false
                refreshUi()
            }
        }

        // 底部：切换“输出为”载体。加密时是密文侧，解密时是明文侧。
        binding.destinationModeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || updatingUi || processing) return@addOnButtonCheckedListener
            val useFile = checkedId == R.id.btnDestFile
            val sideIsCipher = operation == Operation.ENCRYPT
            val current = if (sideIsCipher) cipherToBin() else plainFromTxt()
            if (useFile != current) {
                syncInputFromField()
                if (useFile) hideKeyboardAndClearFocus()
                if (sideIsCipher) settings.cipherToBin = useFile else settings.plainFromTxt = useFile
                refreshUi()
            }
        }
    }

    /** 刷新当前方向的输入侧视图：标题、来源载体、文本/源文件面板以及目标载体。 */
    private fun refreshUi() {
        if (!::binding.isInitialized) return
        val work = currentWork()
        val plainFile = plainFromTxt()
        val cipherFile = cipherToBin()
        val sourceFile = if (operation == Operation.ENCRYPT) plainFile else cipherFile
        val destFile = if (operation == Operation.ENCRYPT) cipherFile else plainFile

        updatingUi = true
        try {
            // 不能只依赖 MaterialButtonToggleGroup.check()：按钮组在处理中曾被逐个禁用时，
            // check() 可能不更新子按钮的 checked 状态，造成两个按钮同时呈选中态。
            // 这里直接为每个子按钮设置互斥的 isChecked。
            binding.btnOpEncrypt.isChecked = operation == Operation.ENCRYPT
            binding.btnOpDecrypt.isChecked = operation == Operation.DECRYPT
            binding.cardTitle.setText(cardTitleRes(work))
            binding.btnSourceFile.setText(
                if (operation == Operation.ENCRYPT) R.string.btn_mode_txt_file else R.string.btn_mode_bin_file
            )
            binding.btnSourceText.isChecked = !sourceFile
            binding.btnSourceFile.isChecked = sourceFile

            binding.inputTextContainer.isVisible = !sourceFile
            binding.inputFilePanel.isVisible = sourceFile

            if (!sourceFile) {
                if (binding.inputEdit.text?.toString() != work.input) {
                    binding.inputEdit.setText(work.input)
                    binding.inputEdit.setSelection(work.input.length)
                }
                binding.inputLayout.hint = getString(
                    if (operation == Operation.ENCRYPT) R.string.input_label else R.string.cipher_label
                )
            } else if (operation == Operation.ENCRYPT) {
                val name = plainSourceName
                binding.inputFileStatus.text = name ?: getString(R.string.file_plain_none)
                binding.inputFileHint.setText(R.string.file_plain_source_hint)
                binding.btnPickFile.setText(
                    if (name == null) R.string.btn_pick_plain_file else R.string.btn_change_plain_file
                )
            } else {
                val name = cipherSourceName
                binding.inputFileStatus.text = name ?: getString(R.string.file_cipher_none)
                binding.inputFileHint.setText(R.string.file_cipher_source_hint)
                binding.btnPickFile.setText(
                    if (name == null) R.string.btn_pick_cipher_file else R.string.btn_change_cipher_file
                )
            }

            binding.btnDestFile.setText(
                if (operation == Operation.ENCRYPT) R.string.btn_mode_bin_file else R.string.btn_mode_txt_file
            )
            binding.btnDestText.isChecked = !destFile
            binding.btnDestFile.isChecked = destFile
        } finally {
            updatingUi = false
        }
        applyProcessingState()
    }

    /** 刚生成的结果显示「明文结果 / 密文结果」，普通输入或已被用户修改后显示「…输入」。 */
    private fun cardTitleRes(work: Work): Int = when {
        operation == Operation.ENCRYPT && work.fromResult -> R.string.plain_result_title
        operation == Operation.ENCRYPT -> R.string.input_title
        work.fromResult -> R.string.cipher_result_title
        else -> R.string.cipher_input_title
    }

    /** 忙碌时禁用所有能改变任务或输入的动作，并切换主按钮与进度状态。 */
    private fun setProcessing(value: Boolean) {
        processing = value
        applyProcessingState()
    }

    private fun applyProcessingState() {
        if (!::binding.isInitialized) return
        val enabled = !processing
        val inputEngaged = binding.inputEdit.hasFocus() || lastFocusedField == EditField.INPUT
        val keyEngaged = binding.keyEdit.hasFocus() || lastFocusedField == EditField.KEY
        val editingInput = imeVisible && enabled && inputEngaged
        val editingKey = imeVisible && enabled && !editingInput && keyEngaged

        binding.progressIndicator.isVisible = processing
        binding.keyCard.isVisible = !editingInput
        binding.operationGroup.isVisible = !editingInput && !editingKey
        binding.workspaceCard.isVisible = !editingKey
        binding.destinationModeRow.isVisible = !editingInput && !editingKey
        binding.actionRow.isVisible = !editingKey

        binding.keyEdit.isEnabled = enabled
        binding.inputEdit.isEnabled = enabled
        setGroupEnabled(binding.operationGroup, enabled)
        setGroupEnabled(binding.sourceModeGroup, enabled)
        setGroupEnabled(binding.destinationModeGroup, enabled)
        binding.btnPickFile.isEnabled = enabled
        binding.btnCopyInput.isEnabled = enabled
        binding.btnPasteInput.isEnabled = enabled
        binding.btnClearInput.isEnabled = enabled
        binding.btnAction.isEnabled = enabled
        binding.btnAction.setText(actionLabelRes())
        binding.btnAction.setIconResource(
            if (operation == Operation.ENCRYPT) R.drawable.ic_lock else R.drawable.ic_lock_open
        )
        binding.btnCopyPassword.isEnabled = enabled
        binding.btnClearPassword.isEnabled = enabled
        binding.toolbar.menu.findItem(R.id.action_settings)?.isEnabled = enabled
    }

    private fun setGroupEnabled(group: ViewGroup, enabled: Boolean) {
        for (i in 0 until group.childCount) group.getChildAt(i).isEnabled = enabled
    }

    /** 主按钮文案直接说明来源、结果去向以及是否自动复制。 */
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
        val work = currentWork()
        val sourceFile = sourceIsFile()
        val destFile = resultIsFile()
        syncInputFromField()

        when (operation) {
            Operation.ENCRYPT -> {
                if (sourceFile) {
                    if (plainSourceUri == null) {
                        showMsg(R.string.msg_need_plain_file)
                        pickSource(SourceSide.PLAIN)
                        return
                    }
                } else if (work.input.isEmpty()) {
                    showMsg(R.string.msg_need_content)
                    binding.inputEdit.requestFocus()
                    return
                }
                hideKeyboardAndClearFocus()
                if (destFile) {
                    val suggested = if (sourceFile) {
                        getString(
                            R.string.encrypt_file_name,
                            stripExtension(plainSourceName ?: displayName(plainSourceUri!!))
                        )
                    } else {
                        getString(R.string.encrypt_text_file_name)
                    }
                    internalTransitionPending = true
                    binOutputLauncher.launch(suggested)
                } else {
                    startOperation(Operation.ENCRYPT, key, null)
                }
            }

            Operation.DECRYPT -> {
                if (sourceFile) {
                    if (cipherSourceUri == null) {
                        showMsg(R.string.msg_need_cipher_file)
                        pickSource(SourceSide.CIPHER)
                        return
                    }
                } else if (work.input.isBlank()) {
                    showMsg(R.string.msg_need_cipher)
                    binding.inputEdit.requestFocus()
                    return
                }
                hideKeyboardAndClearFocus()
                if (destFile) {
                    val suggested = if (sourceFile) {
                        getString(
                            R.string.decrypt_file_name,
                            stripExtension(cipherSourceName ?: displayName(cipherSourceUri!!))
                        )
                    } else {
                        getString(R.string.decrypt_text_file_name)
                    }
                    internalTransitionPending = true
                    txtOutputLauncher.launch(suggested)
                } else {
                    startOperation(Operation.DECRYPT, key, null)
                }
            }
        }
    }

    private fun onSaveDestinationChosen(operationForSave: Operation, uri: Uri?) {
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
        val effectiveKey = if (selected == Operation.ENCRYPT) {
            prepareEncryptionPassword(key)
        } else {
            key
        }
        setProcessing(true)
        lifecycleScope.launch {
            try {
                when (val result = executeOperation(selected, effectiveKey, outputUri)) {
                    is OperationResult.Text -> {
                        if (selected == Operation.ENCRYPT) {
                            // 密文结果直接成为解密输入，顶部模式随之切到「解密模式」。
                            decryptWork.input = result.value
                            decryptWork.fromResult = true
                            copyToClipboard(result.value)
                            operation = Operation.DECRYPT
                            refreshUi()
                            showMsg(R.string.msg_encrypted_copied)
                        } else {
                            // 明文结果直接成为加密输入，顶部模式随之切到「加密模式」。
                            encryptWork.input = result.value
                            encryptWork.fromResult = true
                            operation = Operation.ENCRYPT
                            refreshUi()
                            showMsg(R.string.msg_decrypted)
                        }
                    }

                    is OperationResult.File -> {
                        takeReadPermission(result.uri)
                        if (selected == Operation.ENCRYPT) {
                            releaseReadPermission(cipherSourceUri, result.uri)
                            cipherSourceUri = result.uri
                            cipherSourceName = result.displayName
                            decryptWork.fromResult = true
                            operation = Operation.DECRYPT
                            refreshUi()
                            showMsg(getString(R.string.msg_file_encrypted_saved, result.displayName))
                        } else {
                            releaseReadPermission(plainSourceUri, result.uri)
                            plainSourceUri = result.uri
                            plainSourceName = result.displayName
                            encryptWork.fromResult = true
                            operation = Operation.ENCRYPT
                            refreshUi()
                            showMsg(getString(R.string.msg_file_decrypted_saved, result.displayName))
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val fallback = if (selected == Operation.ENCRYPT) R.string.msg_encrypt_fail else R.string.msg_decrypt_fail
                showMsg(e.message ?: getString(fallback))
            } finally {
                setProcessing(false)
                // 处理期间按钮组被禁用；重新启用后再刷新一次，确保方向与两侧载体选中态一致。
                refreshUi()
            }
        }
    }

    /** 所有组合（文本/文件 × 加密/解密）集中在这里，结果只在校验/认证成功后写回 UI。 */
    private suspend fun executeOperation(
        selected: Operation,
        key: String,
        outputUri: Uri?
    ): OperationResult {
        val work = workFor(selected)
        val plainFile = plainFromTxt()
        val cipherFile = cipherToBin()

        if (selected == Operation.ENCRYPT) {
            return when {
                !plainFile && !cipherFile -> {
                    val cipher = withContext(Dispatchers.Default) { AesGcmCipher.encrypt(work.input, key) }
                    OperationResult.Text(cipher)
                }

                plainFile && !cipherFile -> {
                    val input = plainSourceUri ?: throw IOException("请选择要加密的明文文件")
                    val text = withContext(Dispatchers.IO) {
                        openRequiredInput(input).use { readUtf8Limited(it, maxTextBytes) }
                    }
                    val cipher = withContext(Dispatchers.Default) { AesGcmCipher.encrypt(text, key) }
                    OperationResult.Text(cipher)
                }

                !plainFile && cipherFile -> {
                    val output = outputUri ?: throw IOException("请选择保存位置")
                    val name = withContext(Dispatchers.IO) {
                        val out = contentResolver.openOutputStream(output) ?: throw IOException("无法保存文件")
                        out.use {
                            FileCipher.encryptFile(
                                ByteArrayInputStream(work.input.toByteArray(Charsets.UTF_8)),
                                it,
                                key
                            )
                        }
                        displayName(output)
                    }
                    OperationResult.File(output, name)
                }

                else -> {
                    val input = plainSourceUri ?: throw IOException("请选择要加密的明文文件")
                    val output = outputUri ?: throw IOException("请选择保存位置")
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
                val plain = withContext(Dispatchers.Default) { AesGcmCipher.decrypt(work.input, key) }
                OperationResult.Text(plain)
            }

            !cipherFile && plainFile -> {
                val output = outputUri ?: throw IOException("请选择保存位置")
                val plain = withContext(Dispatchers.Default) { AesGcmCipher.decrypt(work.input, key) }
                val name = withContext(Dispatchers.IO) {
                    val out = contentResolver.openOutputStream(output) ?: throw IOException("无法保存文件")
                    out.use { it.write(plain.toByteArray(Charsets.UTF_8)) }
                    displayName(output)
                }
                OperationResult.File(output, name)
            }

            cipherFile && !plainFile -> {
                val input = cipherSourceUri ?: throw IOException("请选择要解密的密文文件")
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
                val input = cipherSourceUri ?: throw IOException("请选择要解密的密文文件")
                val output = outputUri ?: throw IOException("请选择保存位置")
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

    /**
     * 仅在真正开始加密前调用：
     * - 内存状态命中当前口令框完整串 -> 还原原始 base；
     * - 否则整个当前文本都是 base（内存为空/手动编辑/退出后回来）；
     * - 总是生成新的 256 位随机后缀，写回并明文显示，然后返回完整口令给 PBKDF2。
     */
    private fun prepareEncryptionPassword(rawKey: String): String {
        if (!autoRandomSuffixEnabled()) {
            autoPasswordState = null
            refreshAutoPasswordUi()
            return rawKey
        }
        val current = binding.keyEdit.text?.toString().orEmpty()
        val base = AutoPassword.baseForNextEncryption(current, autoPasswordState)
        val full = AutoPassword.compose(base, AutoPassword.generateSuffix())
        autoPasswordState = AutoPasswordState(base, full)
        writingGeneratedPassword = true
        try {
            binding.keyEdit.setText(full)
            binding.keyEdit.setSelection(full.length)
            // 切换明文显示时 Material 的眼睛按钮可能以相同文本再次 setText 并触发监听；
            // 放在 writingGeneratedPassword 保护范围内，避免刚生成的状态被误清空。
            revealGeneratedPassword()
        } finally {
            writingGeneratedPassword = false
        }
        refreshAutoPasswordUi()
        return full
    }

    private fun revealGeneratedPassword() {
        if (binding.keyEdit.transformationMethod is PasswordTransformationMethod) {
            // Material 的 endIconView 属性是包内可见的；通过公开资源 ID 找到眼睛按钮并触发同一个切换逻辑。
            binding.keyInputLayout.findViewById<View>(
                com.google.android.material.R.id.text_input_end_icon
            )?.performClick()
        }
    }

    private fun refreshAutoPasswordUi() {
        if (!::binding.isInitialized) return
        val active = autoPasswordState != null
        // 复制/清空按钮常驻；只有“已生成随机后缀”的提示按状态显示。
        binding.autoPasswordStatus.isVisible = active
        binding.btnCopyPassword.isEnabled = !processing
        binding.btnClearPassword.isEnabled = !processing
    }

    /** 常驻“复制口令”：复制当前口令框完整内容（无论是否为自动随机后缀），并纳入剪贴板限时清理。 */
    private fun copyPassword() {
        val current = binding.keyEdit.text?.toString().orEmpty()
        if (current.isEmpty()) {
            showMsg(R.string.msg_need_key)
            binding.keyEdit.requestFocus()
            return
        }
        copyToClipboard(current)
        scheduleClipboardClear(current)
        showMsg(R.string.msg_password_copied)
    }

    /** 常驻“清空”：清空口令框；文本监听器会同步清除自动后缀状态并隐藏状态提示。 */
    private fun clearPassword() {
        binding.keyEdit.text?.clear()
        autoPasswordState = null
        refreshAutoPasswordUi()
    }

    private fun pickSourceForCurrentOperation() {
        pickSource(if (operation == Operation.ENCRYPT) SourceSide.PLAIN else SourceSide.CIPHER)
    }

    private fun pickSource(side: SourceSide) {
        if (processing) return
        pendingPickSide = side
        hideKeyboardAndClearFocus()
        val mimeTypes = when (side) {
            SourceSide.PLAIN -> arrayOf("text/plain")
            SourceSide.CIPHER -> arrayOf("*/*")
        }
        internalTransitionPending = true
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

    private fun currentWork(): Work = workFor(operation)

    private fun workFor(op: Operation): Work = if (op == Operation.ENCRYPT) encryptWork else decryptWork

    /** 加密时来源是明文侧；解密时来源是密文侧。 */
    private fun sourceIsFile(): Boolean =
        if (operation == Operation.ENCRYPT) plainFromTxt() else cipherToBin()

    /** 加密时结果是密文侧；解密时结果是明文侧。 */
    private fun resultIsFile(): Boolean =
        if (operation == Operation.ENCRYPT) cipherToBin() else plainFromTxt()

    private fun syncInputFromField() {
        if (!sourceIsFile()) {
            currentWork().input = binding.inputEdit.text?.toString().orEmpty()
        }
    }

    private fun autoRandomSuffixEnabled() = settings.autoRandomSuffix

    private fun plainFromTxt() = settings.plainFromTxt

    private fun cipherToBin() = settings.cipherToBin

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

    /** 输入态“复制”：明文复制进入 60 秒清理计时，密文复制不敏感。 */
    private fun copyInput() {
        val text = binding.inputEdit.text?.toString().orEmpty()
        if (text.isEmpty()) {
            showMsg(if (operation == Operation.ENCRYPT) R.string.msg_no_plain else R.string.msg_no_cipher)
            return
        }
        copyToClipboard(text)
        if (operation == Operation.ENCRYPT) scheduleClipboardClear(text)
        showMsg(R.string.msg_copied)
    }

    private fun pasteInput() {
        val text = clipboardText()
        if (text.isNullOrEmpty()) {
            showMsg(R.string.msg_clipboard_empty)
            return
        }
        binding.inputEdit.setText(text)
        binding.inputEdit.setSelection(text.length)
        showMsg(R.string.msg_pasted)
    }

    /** 用户清空内容后，标题回到「…输入」；即使原本就是空结果也重置来源标记。 */
    private fun clearInput() {
        val work = currentWork()
        binding.inputEdit.text?.clear()
        work.input = ""
        if (work.fromResult) {
            work.fromResult = false
            binding.cardTitle.setText(cardTitleRes(work))
        }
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
        val anchor = when {
            binding.operationGroup.isVisible -> binding.operationGroup
            binding.actionRow.isVisible -> binding.actionRow
            binding.workspaceCard.isVisible -> binding.workspaceCard
            else -> binding.keyCard
        }
        Snackbar.make(binding.root, msg, Snackbar.LENGTH_SHORT)
            .setAnchorView(anchor)
            .show()
    }

    private fun applyRootInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            val imeNow = insets.isVisible(WindowInsetsCompat.Type.ime())
            if (imeNow != imeVisible) {
                imeVisible = imeNow
                if (!imeNow) lastFocusedField = null
                // 在系统把固定视口压扁之前同步切换，避免输入框瞬时高度为 0 而丢焦点。
                applyProcessingState()
            }
            WindowInsetsCompat.CONSUMED
        }
    }

    private fun restoreState(state: Bundle?) {
        if (state == null) return
        operation = state.getString(KEY_OPERATION)?.let { name ->
            runCatching { Operation.valueOf(name) }.getOrNull()
        } ?: Operation.ENCRYPT
        pendingPickSide = state.getString(KEY_PENDING_PICK)?.let { name ->
            runCatching { SourceSide.valueOf(name) }.getOrNull()
        }
        encryptWork.input = state.getString(KEY_ENCRYPT_INPUT).orEmpty()
        decryptWork.input = state.getString(KEY_DECRYPT_INPUT).orEmpty()
        encryptWork.fromResult = state.getBoolean(KEY_ENCRYPT_FROM_RESULT, false)
        decryptWork.fromResult = state.getBoolean(KEY_DECRYPT_FROM_RESULT, false)
        plainSourceUri = state.getString(KEY_PLAIN_URI)?.let(Uri::parse)
        plainSourceName = state.getString(KEY_PLAIN_NAME)
        cipherSourceUri = state.getString(KEY_CIPHER_URI)?.let(Uri::parse)
        cipherSourceName = state.getString(KEY_CIPHER_NAME)
        if (plainSourceUri != null && plainSourceName == null) {
            plainSourceName = runCatching { displayName(plainSourceUri!!) }.getOrNull()
        }
        if (cipherSourceUri != null && cipherSourceName == null) {
            cipherSourceName = runCatching { displayName(cipherSourceUri!!) }.getOrNull()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        syncInputFromField()
        super.onSaveInstanceState(outState)
        outState.putString(KEY_OPERATION, operation.name)
        outState.putString(KEY_PENDING_PICK, pendingPickSide?.name)
        outState.putString(KEY_ENCRYPT_INPUT, encryptWork.input)
        outState.putString(KEY_DECRYPT_INPUT, decryptWork.input)
        outState.putBoolean(KEY_ENCRYPT_FROM_RESULT, encryptWork.fromResult)
        outState.putBoolean(KEY_DECRYPT_FROM_RESULT, decryptWork.fromResult)
        outState.putString(KEY_PLAIN_URI, plainSourceUri?.toString())
        outState.putString(KEY_PLAIN_NAME, plainSourceName)
        outState.putString(KEY_CIPHER_URI, cipherSourceUri?.toString())
        outState.putString(KEY_CIPHER_NAME, cipherSourceName)
    }

    override fun onDestroy() {
        clearClipboardRunnable?.let { clipboardHandler.removeCallbacks(it) }
        clearClipboardRunnable = null
        autoPasswordState = null
        super.onDestroy()
    }

    override fun onStop() {
        // 真正离开 App（Home/返回/切走）会清空会话状态；App 内文件选择器/设置页过渡则保留。
        // 旋转/进程重建时 Activity 字段本身不保留，也会按“原始口令”处理。
        if (!isChangingConfigurations && !internalTransitionPending) {
            autoPasswordState = null
            if (::binding.isInitialized) refreshAutoPasswordUi()
        }
        super.onStop()
    }

    companion object {
        private const val CLIPBOARD_CLEAR_DELAY_MS = 60_000L
        private const val KEY_OPERATION = "ui_operation"
        private const val KEY_PENDING_PICK = "ui_pending_pick"
        private const val KEY_ENCRYPT_INPUT = "ui_encrypt_input"
        private const val KEY_DECRYPT_INPUT = "ui_decrypt_input"
        private const val KEY_ENCRYPT_FROM_RESULT = "ui_encrypt_from_result"
        private const val KEY_DECRYPT_FROM_RESULT = "ui_decrypt_from_result"
        private const val KEY_PLAIN_URI = "ui_plain_uri"
        private const val KEY_PLAIN_NAME = "ui_plain_name"
        private const val KEY_CIPHER_URI = "ui_cipher_uri"
        private const val KEY_CIPHER_NAME = "ui_cipher_name"
    }
}
