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
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import com.google.android.material.snackbar.Snackbar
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
 * 单屏工作台：固定视口、不滚动整页，只让卡片内的文本区域内部滚动。
 *
 * 流程：
 * 1. 顶部选择「加密模式 / 解密模式」；
 * 2. 在唯一的主卡片里输入文本或选择源文件，卡片右上角切换来源载体；
 * 3. 底部「输出到」选择目标载体，主按钮直接说明动作（并保存/并复制/到文本框）；
 * 4. 成功后同一张卡片原地变成只读结果态：文本结果可复制，文件结果显示保存文件名；
 *    可「返回修改」，也可一键把文本结果切换成相反方向的输入（去解密 / 去加密）。
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    private enum class Operation { ENCRYPT, DECRYPT }

    private enum class SourceSide { PLAIN, CIPHER }

    private enum class Stage { INPUT, RESULT }

    private enum class EditField { KEY, INPUT }

    /** 每个方向各自保留“输入草稿 + 上一次结果”，切换方向再切回来不会丢失。 */
    private data class Work(
        var stage: Stage = Stage.INPUT,
        var input: String = "",
        var result: String? = null,
        var resultCopied: Boolean = false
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

    /** 文件来源：加密时读取明文 TXT，解密时读取密文 BIN。 */
    private var plainSourceUri: Uri? = null
    private var plainSourceName: String? = null
    private var cipherSourceUri: Uri? = null
    private var cipherSourceName: String? = null

    /** 最近一次成功保存的文件名，用于结果态显示。 */
    private var lastEncryptedName: String? = null
    private var lastDecryptedName: String? = null

    /** 等待系统文件对话框返回时暂存，配置变化后也能继续。 */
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
        setupListeners()
        refreshUi()
    }

    private fun setupListeners() {
        binding.btnAction.setOnClickListener { onPrimaryClick() }
        binding.btnBackToEdit.setOnClickListener { backToEdit() }
        binding.btnResultAlt.setOnClickListener { useResultForOppositeOperation() }
        binding.btnPickFile.setOnClickListener { pickSourceForCurrentOperation() }

        binding.btnCopyInput.setOnClickListener { copyInput() }
        binding.btnPasteInput.setOnClickListener { pasteInput() }
        binding.btnClearInput.setOnClickListener { binding.inputEdit.text?.clear() }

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
            if (!updatingUi && !processing && currentWork().stage == Stage.INPUT) {
                currentWork().input = editable?.toString().orEmpty()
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
                prefs().edit()
                    .putBoolean(if (sideIsPlain) KEY_PLAIN_FROM_TXT else KEY_CIPHER_TO_BIN, useFile)
                    .apply()
                resetResultsForModeChange()
                refreshUi()
            }
        }

        // 底部：切换“输出到”载体。加密时是密文侧，解密时是明文侧。
        binding.destinationModeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || updatingUi || processing) return@addOnButtonCheckedListener
            val useFile = checkedId == R.id.btnDestFile
            val sideIsCipher = operation == Operation.ENCRYPT
            val current = if (sideIsCipher) cipherToBin() else plainFromTxt()
            if (useFile != current) {
                syncInputFromField()
                if (useFile) hideKeyboardAndClearFocus()
                prefs().edit()
                    .putBoolean(if (sideIsCipher) KEY_CIPHER_TO_BIN else KEY_PLAIN_FROM_TXT, useFile)
                    .apply()
                resetResultsForModeChange()
                refreshUi()
            }
        }
    }

    private fun onPrimaryClick() {
        if (processing) return
        if (currentWork().stage == Stage.RESULT) {
            copyCurrentResult()
        } else {
            onActionClick()
        }
    }

    /**
     * 单卡片刷新：
     * [INPUT] 显示卡片标题 + 来源载体切换 + 输入文本/源文件面板 + 目标载体 + 主操作。
     * [RESULT] 显示结果标题 + 状态徽标 + 只读文本结果/已保存文件 + 复制/返回/反向操作。
     */
    private fun refreshUi() {
        if (!::binding.isInitialized) return
        val work = currentWork()
        val resultStage = work.stage == Stage.RESULT
        val plainFile = plainFromTxt()
        val cipherFile = cipherToBin()
        val sourceFile = if (operation == Operation.ENCRYPT) plainFile else cipherFile
        val destFile = if (operation == Operation.ENCRYPT) cipherFile else plainFile

        updatingUi = true
        try {
            binding.operationGroup.check(
                if (operation == Operation.ENCRYPT) R.id.btnOpEncrypt else R.id.btnOpDecrypt
            )

            if (!resultStage) {
                binding.cardTitle.setText(
                    if (operation == Operation.ENCRYPT) R.string.input_title else R.string.cipher_input_title
                )
                binding.sourceModeGroup.isVisible = true
                binding.resultStatus.isVisible = false
                binding.btnSourceFile.setText(
                    if (operation == Operation.ENCRYPT) R.string.btn_mode_txt_file else R.string.btn_mode_bin_file
                )
                binding.sourceModeGroup.check(if (sourceFile) R.id.btnSourceFile else R.id.btnSourceText)
            } else {
                binding.cardTitle.setText(
                    if (operation == Operation.ENCRYPT) R.string.cipher_result_title else R.string.plain_result_title
                )
                binding.sourceModeGroup.isVisible = false
                binding.resultStatus.isVisible = true
                binding.resultStatus.setText(resultStatusRes(work, destFile))
            }

            val showInputText = !resultStage && !sourceFile
            val showInputFile = !resultStage && sourceFile
            val showResultText = resultStage && !destFile
            val showResultFile = resultStage && destFile
            binding.inputTextContainer.isVisible = showInputText
            binding.inputFilePanel.isVisible = showInputFile
            binding.resultTextContainer.isVisible = showResultText
            binding.resultFilePanel.isVisible = showResultFile

            if (showInputText) {
                if (binding.inputEdit.text?.toString() != work.input) {
                    binding.inputEdit.setText(work.input)
                    binding.inputEdit.setSelection(work.input.length)
                }
                binding.inputLayout.hint = getString(
                    if (operation == Operation.ENCRYPT) R.string.input_label else R.string.cipher_label
                )
            }

            if (showInputFile) {
                if (operation == Operation.ENCRYPT) {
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
            }

            if (showResultText) {
                val result = work.result.orEmpty()
                if (binding.resultEdit.text?.toString() != result) {
                    binding.resultEdit.setText(result)
                    binding.resultEdit.setSelection(0)
                }
                binding.resultInputLayout.hint = getString(
                    if (operation == Operation.ENCRYPT) R.string.cipher_result_title else R.string.plain_result_title
                )
            }

            if (showResultFile) {
                val saved = if (operation == Operation.ENCRYPT) lastEncryptedName else lastDecryptedName
                binding.resultFileTitle.setText(
                    if (operation == Operation.ENCRYPT) R.string.file_encrypted_success
                    else R.string.file_decrypted_success
                )
                binding.resultFileStatus.text = if (saved != null) {
                    getString(R.string.file_saved_status, saved)
                } else {
                    getString(
                        if (operation == Operation.ENCRYPT) R.string.file_cipher_result_empty
                        else R.string.file_plain_result_empty
                    )
                }
                binding.resultFileHint.setText(
                    if (operation == Operation.ENCRYPT) R.string.file_encrypted_saved_hint
                    else R.string.file_decrypted_saved_hint
                )
                binding.resultFileIcon.setImageResource(
                    if (operation == Operation.ENCRYPT) R.drawable.ic_lock else R.drawable.ic_lock_open
                )
            }

            if (!resultStage) {
                binding.btnDestFile.setText(
                    if (operation == Operation.ENCRYPT) R.string.btn_mode_bin_file else R.string.btn_mode_txt_file
                )
                binding.destinationModeGroup.check(if (destFile) R.id.btnDestFile else R.id.btnDestText)
            }
        } finally {
            updatingUi = false
        }
        applyProcessingState()
    }

    private fun resultStatusRes(work: Work, resultIsFile: Boolean): Int = when {
        resultIsFile -> R.string.status_saved
        work.resultCopied -> R.string.status_copied
        operation == Operation.ENCRYPT -> R.string.status_encrypted
        else -> R.string.status_decrypted
    }

    /** 忙碌时禁用所有能改变任务或输入的动作，并切换主按钮与进度状态。 */
    private fun setProcessing(value: Boolean) {
        processing = value
        applyProcessingState()
    }

    private fun applyProcessingState() {
        if (!::binding.isInitialized) return
        val enabled = !processing
        val work = currentWork()
        val resultStage = work.stage == Stage.RESULT
        val resultIsFile = resultIsFile()
        val inputEngaged = binding.inputEdit.hasFocus() || lastFocusedField == EditField.INPUT
        val keyEngaged = binding.keyEdit.hasFocus() || lastFocusedField == EditField.KEY
        val editingInput = imeVisible && enabled && !resultStage && inputEngaged
        val editingKey = imeVisible && enabled && !editingInput && keyEngaged

        binding.progressIndicator.isVisible = processing && !resultStage
        binding.keyCard.isVisible = !editingInput
        binding.operationGroup.isVisible = !editingInput && !editingKey
        binding.workspaceCard.isVisible = !editingKey
        binding.keyEdit.isEnabled = enabled
        binding.inputEdit.isEnabled = enabled
        setGroupEnabled(binding.operationGroup, enabled)
        setGroupEnabled(binding.sourceModeGroup, enabled)
        setGroupEnabled(binding.destinationModeGroup, enabled)
        binding.btnPickFile.isEnabled = enabled
        binding.btnCopyInput.isEnabled = enabled
        binding.btnPasteInput.isEnabled = enabled
        binding.btnClearInput.isEnabled = enabled
        binding.btnBackToEdit.isEnabled = enabled
        binding.btnResultAlt.isEnabled = enabled

        binding.destinationModeRow.isVisible = !resultStage && !editingInput && !editingKey
        if (resultStage) {
            binding.actionRow.isVisible = !resultIsFile
            binding.resultSecondaryRow.isVisible = true
            binding.btnAction.isEnabled = enabled
            binding.btnAction.setText(
                if (operation == Operation.ENCRYPT) R.string.btn_copy_cipher_result
                else R.string.btn_copy_plain_result
            )
            binding.btnAction.setIconResource(R.drawable.ic_copy)
            binding.btnResultAlt.isVisible = !resultIsFile
            binding.btnResultAlt.setText(
                if (operation == Operation.ENCRYPT) R.string.btn_go_decrypt else R.string.btn_go_encrypt
            )
            binding.btnResultAlt.setIconResource(
                if (operation == Operation.ENCRYPT) R.drawable.ic_lock_open else R.drawable.ic_lock
            )
        } else {
            binding.actionRow.isVisible = !editingKey
            binding.resultSecondaryRow.isVisible = false
            binding.btnAction.isEnabled = enabled
            binding.btnAction.setText(actionLabelRes())
            binding.btnAction.setIconResource(
                if (operation == Operation.ENCRYPT) R.drawable.ic_lock else R.drawable.ic_lock_open
            )
        }
    }

    private fun setGroupEnabled(group: ViewGroup, enabled: Boolean) {
        for (i in 0 until group.childCount) group.getChildAt(i).isEnabled = enabled
    }

    /** 输入态主按钮文案直接说明来源、结果去向以及是否自动复制。 */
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

    private fun backToEdit() {
        if (processing) return
        val work = currentWork()
        if (work.stage != Stage.RESULT) return
        work.stage = Stage.INPUT
        refreshUi()
    }

    /** 结果态文本可一键变成反方向的输入，方便加密后立刻验证能否还原。 */
    private fun useResultForOppositeOperation() {
        if (processing) return
        val work = currentWork()
        val text = work.result ?: return
        if (work.stage != Stage.RESULT) return
        hideKeyboardAndClearFocus()
        if (operation == Operation.ENCRYPT) {
            decryptWork.input = text
            decryptWork.stage = Stage.INPUT
            decryptWork.result = null
            decryptWork.resultCopied = false
            operation = Operation.DECRYPT
        } else {
            encryptWork.input = text
            encryptWork.stage = Stage.INPUT
            encryptWork.result = null
            encryptWork.resultCopied = false
            operation = Operation.ENCRYPT
        }
        refreshUi()
    }

    private fun copyCurrentResult() {
        val work = currentWork()
        if (work.stage != Stage.RESULT) return
        val text = work.result ?: return
        copyToClipboard(text)
        // 手动复制明文同样进入 60 秒自动清理；密文不敏感。
        if (operation == Operation.DECRYPT) scheduleClipboardClear(text)
        work.resultCopied = true
        refreshUi()
        showMsg(R.string.msg_copied)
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
                    pendingSaveOperation = Operation.ENCRYPT
                    val suggested = if (sourceFile) {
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
                    pendingSaveOperation = Operation.DECRYPT
                    val suggested = if (sourceFile) {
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
                    is OperationResult.Text -> {
                        val work = workFor(selected)
                        work.stage = Stage.RESULT
                        work.result = result.value
                        if (selected == Operation.ENCRYPT) {
                            work.resultCopied = true
                            copyToClipboard(result.value)
                        } else {
                            work.resultCopied = false
                        }
                        refreshUi()
                        showMsg(
                            if (selected == Operation.ENCRYPT) R.string.msg_encrypted_copied
                            else R.string.msg_decrypted
                        )
                    }

                    is OperationResult.File -> {
                        if (selected == Operation.ENCRYPT) {
                            lastEncryptedName = result.displayName
                        } else {
                            lastDecryptedName = result.displayName
                        }
                        val work = workFor(selected)
                        work.stage = Stage.RESULT
                        work.result = null
                        work.resultCopied = false
                        refreshUi()
                        showMsg(
                            getString(
                                if (selected == Operation.ENCRYPT) R.string.msg_file_encrypted_saved
                                else R.string.msg_file_decrypted_saved,
                                result.displayName
                            )
                        )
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
                    val input = plainSourceUri ?: throw IOException("未选择明文文件")
                    val text = withContext(Dispatchers.IO) {
                        openRequiredInput(input).use { readUtf8Limited(it, maxTextBytes) }
                    }
                    val cipher = withContext(Dispatchers.Default) { AesGcmCipher.encrypt(text, key) }
                    OperationResult.Text(cipher)
                }

                !plainFile && cipherFile -> {
                    val output = outputUri ?: throw IOException("未选择保存位置")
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
                val plain = withContext(Dispatchers.Default) { AesGcmCipher.decrypt(work.input, key) }
                OperationResult.Text(plain)
            }

            !cipherFile && plainFile -> {
                val output = outputUri ?: throw IOException("未选择保存位置")
                val plain = withContext(Dispatchers.Default) { AesGcmCipher.decrypt(work.input, key) }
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
        val work = currentWork()
        if (work.stage == Stage.INPUT && !sourceIsFile()) {
            work.input = binding.inputEdit.text?.toString().orEmpty()
        }
    }

    /** 任一载体改变都会使之前留在结果态的展示失效，回到输入态；输入草稿保留。 */
    private fun resetResultsForModeChange() {
        encryptWork.stage = Stage.INPUT
        encryptWork.result = null
        encryptWork.resultCopied = false
        decryptWork.stage = Stage.INPUT
        decryptWork.result = null
        decryptWork.resultCopied = false
    }

    private fun prefs() = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun plainFromTxt() = prefs().getBoolean(KEY_PLAIN_FROM_TXT, false)

    private fun cipherToBin() = prefs().getBoolean(KEY_CIPHER_TO_BIN, false)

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
            currentWork().stage == Stage.RESULT && binding.actionRow.isVisible -> binding.actionRow
            currentWork().stage == Stage.RESULT -> binding.resultSecondaryRow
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
        pendingSaveOperation = state.getString(KEY_PENDING_SAVE)?.let { name ->
            runCatching { Operation.valueOf(name) }.getOrNull()
        }
        pendingPickSide = state.getString(KEY_PENDING_PICK)?.let { name ->
            runCatching { SourceSide.valueOf(name) }.getOrNull()
        }
        restoreWork(state, KEY_ENCRYPT_PREFIX, encryptWork)
        restoreWork(state, KEY_DECRYPT_PREFIX, decryptWork)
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

    private fun restoreWork(state: Bundle, prefix: String, work: Work) {
        work.stage = state.getString(prefix + "stage")?.let { name ->
            runCatching { Stage.valueOf(name) }.getOrNull()
        } ?: Stage.INPUT
        work.input = state.getString(prefix + "input").orEmpty()
        work.result = state.getString(prefix + "result")
        work.resultCopied = state.getBoolean(prefix + "copied", false)
    }

    private fun saveWork(outState: Bundle, prefix: String, work: Work) {
        outState.putString(prefix + "stage", work.stage.name)
        outState.putString(prefix + "input", work.input)
        outState.putString(prefix + "result", work.result)
        outState.putBoolean(prefix + "copied", work.resultCopied)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        syncInputFromField()
        super.onSaveInstanceState(outState)
        outState.putString(KEY_OPERATION, operation.name)
        outState.putString(KEY_PENDING_SAVE, pendingSaveOperation?.name)
        outState.putString(KEY_PENDING_PICK, pendingPickSide?.name)
        saveWork(outState, KEY_ENCRYPT_PREFIX, encryptWork)
        saveWork(outState, KEY_DECRYPT_PREFIX, decryptWork)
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
        private const val PREFS_NAME = "settings"
        private const val KEY_PLAIN_FROM_TXT = "plain_from_txt"
        private const val KEY_CIPHER_TO_BIN = "cipher_to_bin"

        private const val CLIPBOARD_CLEAR_DELAY_MS = 60_000L
        private const val KEY_OPERATION = "ui_operation"
        private const val KEY_PENDING_SAVE = "ui_pending_save"
        private const val KEY_PENDING_PICK = "ui_pending_pick"
        private const val KEY_ENCRYPT_PREFIX = "ui_encrypt_"
        private const val KEY_DECRYPT_PREFIX = "ui_decrypt_"
        private const val KEY_PLAIN_URI = "ui_plain_uri"
        private const val KEY_PLAIN_NAME = "ui_plain_name"
        private const val KEY_CIPHER_URI = "ui_cipher_uri"
        private const val KEY_CIPHER_NAME = "ui_cipher_name"
        private const val KEY_LAST_ENCRYPTED = "ui_last_encrypted"
        private const val KEY_LAST_DECRYPTED = "ui_last_decrypted"
    }
}
