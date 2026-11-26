# Android 证书绑定 / 双向认证绕过（Frida）

基于 Frida 的通用抓包辅助脚本：**一次注入，同时绕过 App 的服务器证书校验（SSL Pinning），并在 App 使用双向认证（mTLS）时导出客户端私钥与证书链为 PKCS#12**，供 Burp Suite 等工具导入后完成 HTTPS 抓包。


简介：是一个基于Frida和js的抓包辅助工具，用于绕过app证书验证，py文件是ai转换的js代码，使用前要安装依赖，下方有教程（readme也是ai的，嘿嘿嘿，不想写了）

---

## 目录

- [功能特性](#功能特性)
- [工作原理](#工作原理)
- [环境要求](#环境要求)
- [安装](#安装)
- [使用方法](#使用方法)
- [导出证书与抓包配置](#导出证书与抓包配置)
- [Hook 覆盖清单](#hook-覆盖清单)
- [日志说明](#日志说明)
- [限制与注意事项](#限制与注意事项)
- [常见问题](#常见问题)
- [文件说明](#文件说明)

---

## 功能特性

- **Java 层通用绕过**：TrustManager、HostnameVerifier、OkHttp `CertificatePinner`、Network Security Config、Conscrypt、WebView、Cronet。
- **Native 层补充**：BoringSSL 的 `SSL_CTX_set_verify` / `SSL_set_verify`，以及 Flutter 引擎的证书校验返回值。
- **mTLS 客户端证书导出**：Hook `PrivateKeyEntry`，自动写出带私钥的 `.p12`，无需手工从 App 资源里翻证书。
- **逐段隔离**：每个 Hook 独立注册、独立容错，某个类不存在只跳过该段，不影响其余部分。
- **两种加载方式**：Python 加载器（spawn / attach）或直接用 `frida` CLI 加载独立 JS。

---

## 工作原理

mTLS 并不是"另一种认证"，而是**单向校验 + 多出来的一步**：

| 方向 | 谁校验谁 | 对应处理 |
|---|---|---|
| ① 客户端校验服务端 | App 校验代理伪造的证书 / pin / 域名 | TrustManager、CertificatePinner、HostnameVerifier、Conscrypt、NSC 等 |
| ② 服务端校验客户端 | 服务端要求 App 出示私钥与证书链 | `PrivateKeyEntry.getPrivateKey` / `getCertificateChain` 导出 p12 |

只做 ① 会被服务端以 `certificate required` 拒绝；只做 ② 则 App 在第 ① 步就已断开。因此**两组 Hook 是叠加关系，不是二选一**。

脚本没有"先探测再分支"的逻辑：Frida 的 `implementation = function(){}` 只是登记回调，注册阶段同步读取任何运行时 flag 都恒为初始值。所以所有 Hook 在 `Java.perform` 中**一次性无条件注册**，判断放在回调内部（`if (!dumped)` / `if (canDump)` / `try-catch`），由事件是否发生决定干不干活。未使用 mTLS 的 App 永远不会调用 `getPrivateKey`，这些 Hook 不会产出文件、不改变行为。

每段注册由 `safeHook(label, fn)` 包裹：某段因类不存在或签名不匹配而失败时，只打印日志并继续下一段，避免一个 `ClassNotFoundException` 让整个脚本中断。

---

## 环境要求

| 项 | 要求 |
|---|---|
| 设备 | 已 root 的 Android 设备或模拟器（需可执行 `su`）；已在 Android 9 / API 28 / x86_64 / SELinux Permissive 环境验证 |
| Frida | CLI、`frida-python`、设备上的 `frida-server` **三者版本必须一致**，本项目使用 **16.5.7** |
| Python | 3.x，需安装 `frida`（已在 3.14 验证） |
| adb | 可在终端直接调用 `adb` |
| 抓包工具 | Burp Suite（或其它支持客户端 TLS 证书的代理） |

> **版本提示**：Frida 17 起 `frida-java-bridge` 不再随 GumJS 捆绑。用 Python `session.create_script()` 直接加载未编译的 `.js` 会得到 `Java is not defined`；`frida` CLI / REPL 仍内置 bridge，可正常 `-l` 加载。若需使用 17+，请用 `frida.Compiler()` 编译带 `import Java from "frida-java-bridge"` 的 agent，或保持 16.5.7。

---

## 安装

### 1. 安装 Python 侧依赖

```bash
pip install frida==16.5.7
```

### 2. 部署 frida-server

先查设备 ABI，再到 [Frida Releases](https://github.com/frida/frida/releases) 下载**同版本**的 `frida-server-16.5.7-android-<ABI>.xz`，解压后推送：

```bash
adb shell getprop ro.product.cpu.abi        # 例如 x86_64 / arm64-v8a
xz -d frida-server-16.5.7-android-<ABI>.xz
adb push frida-server-16.5.7-android-<ABI> /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell "su -c 'nohup /data/local/tmp/frida-server >/data/local/tmp/fs.log 2>&1 &'"
```

`frida-server` 不会开机自启，**每次设备/模拟器重启后都要重新拉起**。用 `frida-ps -U` 能列出进程即表示就绪。

> 在 Git Bash / MSYS 下向 `/data/...` 推送时，若路径被改写，加 `MSYS_NO_PATHCONV=1` 前缀。

---

## 使用方法

### Python 加载器

```bash
# spawn 模式（推荐）：抢在 App 初始化网络栈之前注册 Hook
python 绕过证书.py <包名>

# attach 模式：附加到已运行的进程
python 绕过证书.py -n <进程名>
```

| 参数 | 行为 |
|---|---|
| 无参数 | 打印用法并以退出码 1 结束 |
| `<包名>` | `spawn` → 注入脚本 → `resume` |
| `-n <进程名>` | 直接 `attach` 到已运行进程 |

### 直接用 frida CLI

```bash
frida -U -f <包名> -l 绕过证书检测.js --no-pause
frida -U -n <进程名> -l 绕过证书检测.js
```

**保持运行窗口不关闭**：Python 进程退出即会话断开，脚本卸载、所有 Hook 失效。`Ctrl+C` 会执行 `script.unload()` 与 `session.detach()` 正常收尾。

---

## 导出证书与抓包配置

脚本注入后不会立即产出文件，需要**操作 App 触发一次双向认证请求**。

**输出位置**：`context.getFilesDir()`，通常为 `/data/data/<包名>/files/`（多用户/工作资料下为 `/data/user/0/<包名>/files/`）。最多生成 2 份，由 `dumpedKey` / `dumpedChain` 各控制一次：

| 文件 | 内容 |
|---|---|
| `client_dump_<时间戳>.p12` | 私钥 + 单个证书 |
| `chain_dump_<时间戳>.p12` | 私钥 + 完整证书链（**优先使用**） |

**证书密码**：`hooker`（脚本顶部 `P12_PASSWORD`）

```bash
adb shell "su -c 'cp /data/data/<包名>/files/*dump*.p12 /sdcard/'"
adb pull /sdcard/chain_dump_<时间戳>.p12 .
```

**Burp Suite**：`Settings → Network → TLS → Client TLS Certificates → Add`，选择 `.p12`，密码填 `hooker`，`Destination host` 填目标域名或 `*`。

导出的 `.p12` 含客户端私钥，建议在项目 `.gitignore` 中加入 `*.p12`。

---

## Hook 覆盖清单

### 服务器证书校验

| 层 | 目标 | 处理 |
|---|---|---|
| Java | `X509TrustManager` + `SSLContext.init` | 注册全放行的 TrustManager，替换 `init` 的 TrustManager 数组 |
| Java | `HttpsURLConnection` HostnameVerifier | `verify()` 恒返回 `true`，并 hook `setHostnameVerifier` |
| Java | `okhttp3.CertificatePinner` | 空实现 `check()` 两个重载，`findMatchingPins()` 返回空列表 |
| Java | Network Security Config | `isCleartextTrafficPermitted()` 返回 `true`；`NetworkSecurityTrustManager.checkPins()` 空实现 |
| Java | Conscrypt `TrustManagerImpl` | 遍历 `checkTrustedRecursive.overloads`，统一返回空 `ArrayList` |
| Java | `WebViewClient.onReceivedSslError` | `handler.proceed()` |
| Java | Cronet | `enablePublicKeyPinningBypassForLocalTrustAnchors(true)` |
| Native | `libssl.so` | Hook `SSL_CTX_set_verify` / `SSL_set_verify`，将 mode 改为 `SSL_VERIFY_NONE` |
| Native | `libflutter.so` | 字节特征定位 `ssl_verify_result`，`onLeave` 强制返回 1 |

### 客户端证书（mTLS）

| 目标 | 处理 |
|---|---|
| `KeyStore$PrivateKeyEntry.getPrivateKey` | 取到私钥后导出 `client_dump_*.p12` |
| `KeyStore$PrivateKeyEntry.getCertificateChain` | 取到证书链后导出 `chain_dump_*.p12` |

mTLS 的两个回调整段包在 `try/catch` 内，导出失败只打印日志，不会把异常抛回 App 导致网络栈初始化失败。

---

## 日志说明

```
[+] TrustManager + SSLContext.init
[+] HostnameVerifier
[+] NSC cleartext
[+] NSC pin 校验
[+] conscrypt TrustManagerImpl
[+] WebViewClient
[~] okhttp3.CertificatePinner 跳过: ClassNotFoundException
[~] Cronet 跳过: ClassNotFoundException
[~] libflutter 跳过: unable to find module
[*] 注册完成；请逐段确认上面是 [+] 还是 [~]
```

| 前缀 | 含义 |
|---|---|
| `[+]` | 该段 Hook 注册成功 |
| `[~]` | 该段被跳过，通常是目标进程未使用该库（属预期）；也可能是类名/签名与目标环境不匹配，需按实际版本调整 |
| `[!]` | 警告，例如取不到 `getFilesDir()` 导致导出功能被禁用 |

**核心段（TrustManager、HostnameVerifier）必须显示 `[+]`**；出现 `[~]` 说明服务器证书绕过未生效。

---

## 限制与注意事项

- **spawn 时机**：`currentApplication()` 在进程启动早期可能返回 `null`，此时会打印 `[!] 无法取得导出目录`，p12 导出被禁用。可改用 attach 到「已启动但尚未发起目标请求」的进程。
- **Conscrypt 签名**：`checkTrustedRecursive` 的重载随 Android 版本变化，个别重载的返回类型可能不是 `List`；若运行时报错，按目标设备的 `.overloads` 返回值筛选。
- **Flutter 特征**：`libflutter.so` 的字节特征与引擎版本绑定，换目标 App 往往需要重新定位；匹配不到时不会输出提示，需以实际抓包结果确认。
- **Native 符号**：静态链接且 strip 过的 BoringSSL 可能不导出 `SSL_CTX_set_verify` / `SSL_set_verify`，脚本会静默跳过；`SSL_CTX_set_custom_verify`（Flutter / Chromium 系常用）当前未覆盖。
- **异常边界**：`safeHook` 只捕获注册阶段的同步异常；`implementation` 回调体是之后才执行的，新增回调需自行包 `try/catch`。
- **两份 JS 需同步**：`绕过证书.py` 内嵌的是 `绕过证书检测.js` 的副本，修改逻辑时两份都要改，否则两种加载方式行为不一致。
- 脚本在 Java 层与 Native 层均做了通用覆盖，但**是否生效请以 `[+]` / `[~]` 日志和实际抓包结果为准**。

---

## 常见问题

**`ModuleNotFoundError: No module named 'frida'`**
当前解释器没装 frida-python。执行 `pip install frida==16.5.7`，并确认运行脚本的解释器和装包的解释器是同一个。

**无参数运行直接结束、退出码 1**
这是设计行为（打印用法后退出）。必须传 `<包名>` 或 `-n <进程名>`；在 IDE 里运行时把参数填到 Script parameters / Program arguments。

**`Java is not defined`**
使用了 Frida 17+ 且通过 Python 直接加载未编译 JS。改用 16.5.7、使用 `frida` CLI，或用 `frida.Compiler()` 编译 agent。

**全部是 `[~]` 或抓包仍失败**
确认注入的是目标 App 进程、且注入时机早于网络栈初始化；spawn 模式通常比 attach 更可靠。

**没有生成 p12**
App 未使用双向认证，或尚未触发对应的网络请求；另外检查是否出现 `[!] 无法取得导出目录`。

---

## 文件说明

```
.
├── 绕过证书.py        # Python 加载器，内嵌完整 GumJS 脚本
├── 绕过证书检测.js    # 同一份逻辑的独立 JS，供 frida CLI 使用
└── README.md
```

Frida 的 Hook 运行在目标进程内的 GumJS 引擎里，Python 侧只负责连接设备、注入脚本、保持会话，因此 JS 逻辑保留在字符串中原样内嵌。
