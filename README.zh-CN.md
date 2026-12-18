# AES256-GCM for Android

一个 Android 端 AES-256-GCM 加解密小工具，支持文本和文件两种模式。

## 功能

**文本模式**
- 明文 + 密码 → Base64 密文，可直接复制粘贴到 QQ / 微信
- 密文 + 密码 → 明文
- 一键复制、粘贴、清空；明文前后空白与换行原样保留

**文件模式**
- 新版 `CYG2` 文件按 64 KiB 分块认证，流式加解密、内存占用有界、不卡 UI
- 旧版 `CYPT` 文件仍可解密（只读兼容，整份文件上限 64 MiB）
- 支持 `.bin`（密文）与 `.txt`（明文）导出；超过 1 MiB 的文本不载入编辑框

## 加密方案

- **密钥派生**：PBKDF2-HMAC-SHA256，600,000 次迭代，随机 16 字节盐
- **文本模式**：AES-256-GCM，128 位标签，随机 12 字节 IV，一次认证整条消息
- **文件模式 v2**：AES-256-GCM，每块最多 64 KiB，随机 baseNonce 与块序号派生唯一 nonce，
  AAD 绑定完整头部、块序号和“最后一块”标志；每块独立认证
- **完整性**：密码错误、密文被改、截断、重排、替换或删块都会明确失败，认证通过前不写明文
- **兼容性**：文本旧密文与旧 `CYPT` 文件保持可解密；新文件不再生成旧格式

## 密文格式

**文本模式（Base64 编码前）**

```
[Salt 16B][IV 12B][密文 + GCM Tag 16B]
```

**文件模式（新版 `CYG2`）**

```
[Magic "CYG2" 4B][Salt 16B][BaseNonce 12B][逐块 (密文 + GCM Tag 16B)]...
```

完整分块/AAD 规则、旧格式说明与已知答案测试向量见 [FORMAT.md](FORMAT.md)。

## 安全说明

- **口令强度决定实际安全性**：密文可离线无限次猜测，600,000 次 PBKDF2 挡不住弱口令/数字 PIN。请使用高熵口令或随机密钥文件。
- 密码输入框不会复制到剪贴板；但手动“复制明文”会写入系统共享剪贴板，API 28+ 下本应用会在 60 秒后尝试清除（仅在内容仍为本次复制的明文时）。
- 应用设置 `FLAG_SECURE` 阻止截屏/最近任务缩略图；不申请联网权限。
- 设备被 Root/恶意控制、恶意输入法、已解锁的他人操作不属于本工具能防御的范围。
- 密码丢失无法恢复：没有后门、没有备份。

## 技术栈

- Kotlin
- AndroidX AppCompat + View Binding
- Kotlin Coroutines
- 最低支持 Android 8.0（API 26）——`PBKDF2WithHmacSHA256` 在 Android 上的最低可用版本
- 应用包名（`applicationId` / `namespace`）：`io.github.moonlitmirage.aes256`

## 项目结构

```
app/src/main/java/io/github/moonlitmirage/aes256/
├── MainActivity.kt          主界面、文件选择、剪贴板清理
├── SettingsActivity.kt      设置页（文件模式开关）
└── crypto/
    ├── CryptoSpec.kt        统一参数 + PBKDF2（清理临时密钥副本）
    ├── AesGcmCipher.kt      文本加解密
    ├── FileCipher.kt        CYG2 分块流式文件加解密 / CYPT 只读兼容
    └── Base64Util.kt        严格 RFC 4648 Base64 实现
```

## 编译运行

```bash
git clone https://github.com/MoonlitMirage/AES256-GCM-for-Android.git
cd AES256-GCM-for-Android
./gradlew assembleDebug
```

或用 Android Studio 直接打开运行。纯 JVM 单元测试覆盖 Base64、文本加密、文件分块/篡改/截断/上限、旧格式兼容与已知答案向量（共 19 项）。

## 说明

**为什么做这个工具**

隐私是一项基本权利，不是需要向谁申请的特权。

我们每天在聊天软件里说的话——和家人的私事、和朋友的想法、工作上的敏感信息——大多是以平台可读的形式存在的。这个项目把 AES-256-GCM 做成普通人也能用的 Android 工具：输入一句话，得到一串密文，发出去；对方输入同样的密码，还原出原文。

**请合法使用**

加密工具本身是中性的。请确保你对所传内容拥有处置权，并遵守你所处地区的法律法规。作者不对使用者的行为负责。

## License

MIT
