# Android JKS Tool

使用 python 语言编写的开源轻量化 Android JKS 签名密钥工具，分为 CLI (`android_jks_tool.py`) 和 GUI (`android_jks_gui.pyw`) 两部分。

## 软件功能简介

`android_jks_tool.py` 用 **OpenSSL + keytool + apksigner** 完成以下操作（不带任何参数启动时进入分步交互向导）：

1. **`generate`**：按用户提供的主体信息，用 OpenSSL 生成 RSA 私钥与自签名 X.509 证书，再封装为标准 **JKS** 密钥库。支持独立的**密钥库密码（storepass）**与**别名密码（keypass）**。
2. **`convert`**：输入 JKS、别名、密钥库密码、别名密码，转换为 Android 签名工具使用的：
   - `<name>.pk8`：未加密的 PKCS#8 DER 私钥
   - `<name>.x509.pem`：PEM 编码的 X.509 证书
3. **`sign`**：用 JKS（输入两个密码，可选 Windows DPAPI 记住密码）或 `.pk8/.x509.pem`（免密）给 APK 签名，可选择 v1/v2/v3/v4 签名方案。
4. **`forget-passwords`**：删除本机用 DPAPI 保存的 JKS 签名密码。

> 为什么不直接用 OpenSSL 写 JKS？
> OpenSSL 不支持 Java 专有的 JKS 存储格式，所以 JKS 的读写由 JDK 自带的 `keytool` 完成；
> 密钥生成、证书签发、PKCS#12 打包/解包、最终 `.pk8` 和 `.x509.pem` 均由 OpenSSL 完成。
> 转换时使用随机一次性密码的临时 PKCS#12 作为 JKS 与 OpenSSL 之间的桥梁，结束后自动删除。
> APK 签名由 Android SDK Build Tools 的 `apksigner` 完成。

## 图形界面

Windows 下双击同目录的 `android_jks_gui.pyw`，或在项目目录运行 `python android_jks_gui.pyw`。界面使用 Python 自带的 Tkinter，需要保留同目录的 `android_jks_tool.py`。外部工具要求见下文。

- 在「工具与密码」中检测工具路径，也可手动选择可执行文件，路径设置仅本次启动有效。
- 在「APK 签名」中先选择 APK，界面会自动填写输出路径，可按需修改。选择 JKS 或 PKCS#8 + X.509，勾选签名方案后点击「签名并验证」。API 范围可留空。
- 「生成 JKS」和「转换 JKS」支持选择保存位置。转换会导出未加密的私钥，请选用受控目录。
- 输入的密码保留在当前窗口，点击「清空输入的密码」可清除各页密码框。只有主动选择「成功后记住密码」才会使用 Windows DPAPI 保存签名密码；已保存的密码在「工具与密码」中删除。

## 分步交互模式（推荐新手）

**不带任何参数启动脚本**即进入交互向导，不需要记住命令行选项：

```powershell
python android_jks_tool.py
```

向导先用编号菜单选择功能，然后逐项提问：

```text
================================================================
 Android JKS 签名密钥工具 - 分步交互模式
================================================================
请选择要执行的操作：
  1. 生成 JKS 签名密钥
  2. 将 JKS 转换为 .pk8 / .x509.pem
  3. 给 APK 签名
  q. 退出
请选择 [1]:
```

- 选择 **1（生成 JKS）** 后依次询问：输出 JKS 路径（默认 `release.jks`）、密钥别名（默认 `android`）、证书主题 CN（必填）、组织 O、部门 OU、城市 L、省/州 ST、国家代码 C、RSA 长度（默认 4096）、有效期天数（默认 10000）、密钥库密码、别名密码，最后展示摘要并确认是否开始生成。
- 选择 **2（转换 JKS）** 后依次询问：输入 JKS 路径、密钥别名、输出目录（默认当前目录）、输出文件名前缀（默认同别名）、密钥库密码、别名密码，最后展示摘要并确认是否开始转换。
- 选择 **3（给 APK 签名）** 后依次询问：密钥类型（JKS 或 PKCS#8/X.509 证书对）、密钥/证书路径、JKS 密码（仅 JKS）、是否使用或记住本机密码、APK 路径、签名方案、输出 APK 路径，最后展示摘要并确认是否开始签名。
- 每一步都会校验输入：填写不合法时只重新询问当前项；直接回车采用提示中的默认值（必填项 CN、JKS 路径、别名等没有默认值时会要求重新填写）。
- 两个密码在向导中始终通过隐藏输入询问；别名密码直接回车表示与密钥库密码相同。
- 目标文件已存在时会单独询问是否覆盖，默认不覆盖。
- 在最终确认处输入 `n` 会取消且不写入任何文件；按 `Ctrl+C` 也可随时取消。
- 向导不会读取 `ANDROID_JKS_STORE_PASS` / `ANDROID_JKS_KEY_PASS` 环境变量，所有信息均来自当前问答。需要自动化时请使用下方的命令行模式。

## 环境要求

- Python 3.10+（只用标准库，无需 `pip install`）
- OpenSSL 1.1.1+（建议 3.x）
- `keytool`（JDK 9+，建议 JDK 17+；Android Studio 自带的 JBR 即可）
- `apksigner`（Android SDK Build Tools 24.0.3+；建议 30+ 以支持 v3/v4 签名）

脚本会按以下顺序自动寻找 `openssl` / `keytool` / `apksigner`：

1. 命令行参数 `--openssl` / `--keytool` / `--apksigner`
2. 环境变量 `ANDROID_JKS_OPENSSL` / `ANDROID_JKS_KEYTOOL` / `ANDROID_JKS_APKSIGNER`
3. `PATH`
4. 常见安装位置（Java `JAVA_HOME`、Android Studio JBR、Git for Windows 自带 OpenSSL、OpenSSL-Win64、Android SDK `build-tools` 等）

## 1. 生成 JKS 签名密钥

交互方式（推荐，两个密码都会隐藏输入；别名密码直接回车表示与密钥库密码相同）：

```powershell
python android_jks_tool.py generate -o release.jks --alias release `
  --cn "Example App" --org "Example Inc." --ou "Mobile" `
  --locality "Beijing" --state "Beijing" --country CN
```

非交互方式（适合 CI；两个密码都放在环境变量中，不要把密码写进命令参数）：

```powershell
$env:ANDROID_JKS_STORE_PASS = "StorePass123"
$env:ANDROID_JKS_KEY_PASS   = "KeyPass456"
python android_jks_tool.py generate -o release.jks --alias release `
  --cn "Example App" --org "Example Inc." --country CN
```

`generate` 参数：

| 参数 | 说明 |
|---|---|
| `-o, --output` | 必填，输出 `.jks` 路径；父目录不存在会自动创建 |
| `-a, --alias` | 可选，密钥别名，默认 `android`；仅允许字母/数字/`.`/`_`/`-`，最长 64，保存为小写 |
| `--cn` | 必填，证书主题 CN，如应用名或开发者名，最长 64 字符 |
| `--org` | 可选，主题 O（组织/公司），最长 64 字符 |
| `--ou` | 可选，主题 OU（部门/团队），最长 64 字符 |
| `--locality` | 可选，主题 L（城市），最长 64 字符 |
| `--state` | 可选，主题 ST（省/州），最长 64 字符 |
| `--country` | 可选，主题 C，两位字母代码，如 `CN`、`US` |
| `--validity-days` | 可选，证书有效期天数，默认 `10000`（约 27 年） |
| `--key-size` | 可选，RSA 长度：`2048` / `3072` / `4096`，默认 `4096` |
| `--force` | 可选，目标 JKS 已存在时覆盖（先写临时文件，全部校验通过后才替换） |
| `--store-pass-env` | 可选，指定保存密钥库密码的环境变量名（默认先看 `ANDROID_JKS_STORE_PASS`） |
| `--key-pass-env` | 可选，指定保存别名密码的环境变量名（默认先看 `ANDROID_JKS_KEY_PASS`） |
| `--openssl` / `--keytool` | 可选，显式指定可执行文件路径 |

生成细节：

- 私钥：RSA 2048/3072/4096，`genpkey` 生成；证书签名摘要：SHA-256。
- 证书扩展：`BasicConstraints: CA=FALSE`（critical）、`KeyUsage: digitalSignature, keyEncipherment`（critical）、`ExtendedKeyUsage: codeSigning`、SKI/AKI。
- JKS 写完后，脚本会用生成的两个密码做一次完整的端到端回读校验（JKS → 临时 PKCS#12 → OpenSSL 解包 → 比对证书），通过后才写入最终路径。
- 别名密码可以与密钥库密码不同；`keytool` 要求密码至少 6 个字符。
- 如果输出已存在且没有 `--force`，脚本会在执行任何生成操作前报错。

## 2. 将 JKS 转换为 `.pk8` 和 `.x509.pem`

```powershell
python android_jks_tool.py convert -k release.jks --alias release --out-dir dist --name release
```

输出：

```text
dist/release.pk8         # 未加密 PKCS#8 DER 私钥
dist/release.x509.pem    # PEM 证书，只包含证书块，不带 Bag Attributes
```

交互时会分别隐藏提示输入：

- 密钥库密码（storepass）
- 别名密码（keypass；直接回车表示与密钥库密码相同）

CI 非交互方式：

```powershell
$env:ANDROID_JKS_STORE_PASS = "StorePass123"
$env:ANDROID_JKS_KEY_PASS   = "KeyPass456"
python android_jks_tool.py convert -k release.jks --alias release --out-dir dist --name release
```

`convert` 参数：

| 参数 | 说明 |
|---|---|
| `-k, --keystore` | 必填，输入 JKS 路径 |
| `-a, --alias` | 必填，密钥别名（不区分大小写；支持已有 JKS 中的空格、中文等别名） |
| `-d, --out-dir` | 可选，输出目录，默认当前目录；不存在会自动创建 |
| `--name` | 可选，输出文件名前缀，默认使用别名（小写）。别名含空格/中文等不能直接作为文件名的字符时，必须用 `--name` 指定 |
| `--force` | 可选，覆盖已存在的输出文件 |
| `--store-pass-env` / `--key-pass-env` | 可选，指定读取两个密码的环境变量名 |
| `--openssl` / `--keytool` | 可选，显式指定可执行文件路径 |

转换流程：

1. `keytool -importkeystore` 用用户的两个密码读取 JKS 指定别名，转存为随机一次性密码的临时 PKCS#12（若别名、密钥库密码或别名密码错误，会在此步失败）。
2. OpenSSL 从临时 PKCS#12 解出证书，规范化为纯 PEM 的 `.x509.pem`。
3. OpenSSL 解出私钥，再用 `pkcs8 -topk8 -nocrypt -outform DER` 输出未加密的 `.pk8`。
4. 校验：OpenSSL 分别读取 `.pk8` 与 `.x509.pem` 的公钥，比较 DER 字节确认二者匹配。
5. 全部通过后才原子替换到目标文件；任何一步失败都不会留下半成品输出。

## 3. 给 APK 签名

签名由 `apksigner` 完成；支持 JKS 或未加密 PKCS#8/X.509 证书对。若输出 APK 已存在，请加 `--force`。选择 v4 时会额外生成 `<输出 APK>.idsig`。

### 用 JKS 签名

```powershell
python android_jks_tool.py sign -t jks `
  --key-path release.jks `
  --alias release `
  --apk app.apk `
  --schemes v1,v2,v3 `
  --out app-signed.apk
```

运行时会隐藏输入：

- 密钥库密码（storepass）
- 别名密码（keypass；直接回车表示与密钥库密码相同）

如需在可信设备上记住密码，可加 `--remember-passwords`：

```powershell
python android_jks_tool.py sign -t jks `
  --key-path release.jks --alias release `
  --apk app.apk --schemes v1,v2,v3 `
  --remember-passwords
```

保存成功后，后续可用：

```powershell
python android_jks_tool.py sign -t jks `
  --key-path release.jks --alias release `
  --apk app.apk --schemes v1,v2,v3 `
  --use-saved-passwords
```

密码保存在 Windows 当前用户的 DPAPI 加密缓存中，不会落盘明文。删除保存的密码：

```powershell
python android_jks_tool.py forget-passwords --keystore release.jks --alias release
# 或删除全部保存密码
python android_jks_tool.py forget-passwords --all
```

### 用 `.pk8` + `.x509.pem` 免密签名

```powershell
python android_jks_tool.py sign -t pk8 `
  --key-path release.pk8 `
  --cert-path release.x509.pem `
  --apk app.apk `
  --schemes v1,v2,v3 `
  --out app-signed.apk
```

`.pk8` 必须是未加密的 PKCS#8 DER 私钥；`.x509.pem` 可以是 X.509 PEM 或 DER。此模式不需要任何密码，但 `.pk8` 本身是明文私钥，务必放在受控环境。

### `sign` 参数

| 参数 | 说明 |
|---|---|
| `-t, --key-type` | 必填，`jks` 或 `pk8` |
| `--key-path` | 必填，JKS 文件路径（JKS 模式）或 `.pk8` 私钥路径（PKCS#8 模式） |
| `--cert-path` | 仅 PKCS#8 模式必填，X.509 证书路径 |
| `-a, --alias` | 仅 JKS 模式必填，密钥别名 |
| `--apk` | 必填，待签名 APK |
| `-s, --schemes` | 必填，逗号分隔的签名方案：`v1`、`v2`、`v3`、`v4` |
| `-o, --out` | 可选，输出 APK；默认生成 `<原 APK 名>-signed.apk` |
| `--force` | 可选，输出 APK 已存在时覆盖 |
| `--min-sdk-version` / `--max-sdk-version` | 可选，传给 `apksigner` 的 Android API Level 范围 |
| `--remember-passwords` | 可选，仅 JKS；签名成功后用 Windows DPAPI 保存两个密码 |
| `--use-saved-passwords` | 可选，仅 JKS；直接使用本机已保存密码 |
| `--apksigner` | 可选，指定 `apksigner` 可执行文件路径 |
| `--store-pass-env` / `--key-pass-env` | 可选，指定读取 JKS 两个密码的环境变量名 |

签名成功后，脚本会调用 `apksigner verify --print-certs --verbose` 校验输出 APK，并打印签名证书信息。

## 安全说明

- 两个用户密码不会作为命令行参数传递（避免出现在进程列表/历史记录中），也不会写入任何输出文件或日志。OpenSSL 使用 stdin 接收一次性临时密码；keytool 和 apksigner 使用 `:env` 从子进程环境变量读取密码。
- JKS 签名可选 `--remember-passwords`，密码只在 Windows 当前用户的 DPAPI 加密缓存中保存密文（默认位于 `%APPDATA%\android_jks_tool\passwords.json`）；可用 `forget-passwords` 随时删除。跨用户/跨设备不会复用。
- 交互输入使用 `getpass` 隐藏回显。自动化场景建议通过进程级环境变量传入，不要写进脚本或版本库。
- 临时目录会在正常结束或异常退出时清理；如果进程被强制终止，输出目录下可能残留隐藏临时目录（`.android_jks_gen_*` / `.android_jks_conv_*` / `.android_jks_sign_*`），请手动删除。临时目录内的明文私钥只在本地短暂存在，POSIX 权限设为 `0700/0600`；Windows 下依赖当前用户目录 ACL，请确保输出目录仅授权用户可访问。
- `.pk8` 是**未加密私钥**，仅应放在受控的构建环境中并及时清理；`.jks` 和密码请离线备份。
- 所有检查失败（已有文件、密码错误、别名错误、工具缺失、证书不匹配）均返回非零退出码，且不会打印密码。

## 快速自检

```powershell
# 查看 JKS 内容（用 keytool 验证别名与条目类型）
keytool -list -v -keystore release.jks -storetype JKS

# 验证 .pk8 与 .x509.pem 匹配（openssl 输出应一致）
openssl pkey -inform DER -in dist\release.pk8 -pubout
openssl x509 -in dist\release.x509.pem -pubkey -noout

# 验证签名后的 APK
apksigner verify --print-certs --verbose app-signed.apk
```
