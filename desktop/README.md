# 2FA 悬浮窗（TwoFAWidget）

常驻 macOS 的置顶小卡片，同时显示 **吴钊颖** 和 **周忠鑫** 的 6 位 TOTP 动态码，每 30 秒自动刷新，带倒计时圆环。设置页也在这张黑卡片里直接切换，不会另开窗口。

纯 Swift / SwiftUI 原生实现，无 Electron、无 npm 依赖，`.app` 约 400 KB。

![验证码页](docs/screenshot.png)

## 验证码页

| 位置 | 作用 |
| --- | --- |
| 标题右侧 `—` | 收起到菜单栏 |
| 标题右侧 `⚙` | 翻到设置页（同一张卡片内切换） |
| 菜单栏盾牌图标 | 显示/隐藏窗口、设置、始终置顶、退出 |

- **点任意一行即可复制**验证码，行内有"已复制"提示。
- 按住卡片空白处可拖动；窗口位置自动记忆，并保证不贴边、不跑出屏幕。
- 不抢焦点：点它不会打断你正在打字的窗口。

## 设置页

![设置页](docs/settings.png)

点 `⚙` 后卡片原地切换成设置页，标题栏变成 `‹ 2FA 设置 ＋ ✓`：

- 直接改**姓名**和 **Base32 密钥**，输入即生效，不用重新编译；设置页不重复显示验证码，回主页看即可
- 密钥填错时该行右侧出现橙色警示图标；验证码页对应行显示 `— — —`，不会静默给出错误验证码
- `＋` 添加账号、行尾 `×` 删除、`✓` 或 `‹` 返回验证码页
- 账号增减时卡片高度自动调整，顶部边缘固定

进入设置页时应用会被激活以便接收键盘输入；点 ✓ 返回后恢复成不抢焦点的悬浮窗。

## 界面设计

按 macOS 系统组件的语言来做，没有自定义贴图：

- **玻璃材质**：`NSVisualEffectView` 的 `.hudWindow` 材质 + `darkAqua` 外观，能透出桌面内容，和系统音量 HUD 同一套玻璃
- **列表而不是卡片**：账号之间只有 1pt 发丝分隔线，不加底色块——避免"盒子套盒子"的灰糊感
- **字体**：全 SF Pro；验证码用 tabular figures（`.monospacedDigit()`），换码时数字不会左右跳动
- **倒计时**：26pt 细环，2pt 线宽，直接用苹果系统色盘——systemGreen `#30D158`、systemOrange `#FF9F0A`、systemRed `#FF453A`
- **输入框**：平时就是一行文字，聚焦时出现淡填充 + 1pt 薄荷绿描边，既不拥挤也不用系统蓝
- **圆角与描边**：20pt 连续曲率 + 0.8pt 上亮下暗的渐变描边，模拟玻璃边缘高光
- **交互**：按钮和行只在 hover 时浮现底色

### 改聚焦颜色

`Sources/WidgetView.swift` 顶部有个 `Theme`：

```swift
enum Theme {
    static let progress   = Color(nsColor: .systemGreen)   // #30D158
    static let warning    = Color(nsColor: .systemOrange)  // #FF9F0A
    static let danger     = Color(nsColor: .systemRed)     // #FF453A
    static let focusBorder = Color(nsColor: .systemGreen).opacity(0.6)
}
```

用 `NSColor` 的系统色可以直接拿到苹果原生色值。想换聚焦色，把 `focusBorder` 改成 `.systemBlue` / `.systemPink` / `.systemPurple` 等即可，改完 `./build.sh`。

### 点击与拖拽

- 应用未激活时，**第一次点击就生效**（重写了 `acceptsFirstMouse`），不需要点两次。
- 按住卡片空白处拖动是移动窗口；点击按钮、账号行会正常触发，不会被拖拽吞掉。
- 按钮热区 26×22pt，比图标本身大一圈。

## 桌面 / 通知中心小组件

App 内嵌了一个 WidgetKit 扩展，可以在 macOS 的小组件里显示验证码。

**添加方式**：右键点桌面 →「编辑小组件…」→ 搜索 `2FA`（或 `两步验证`）→ 选「2FA 验证码」→ 拖到桌面。
通知中心同样：点菜单栏时间 → 滚到底部「编辑小组件」。

支持三种尺寸：

| 尺寸 | 显示内容 |
| --- | --- |
| 小 | 第一个账号的名字 + 大号验证码 |
| 中 | 最多两个账号，带倒计时环 |
| 大 | 最多六个账号 |

![桌面小组件](docs/widget.png)

实现要点：

- 时间线一次性给出**未来 10 分钟共 20 个条目**（严格对齐到 30 秒边界），换码时刻准确，不依赖系统刷新频率
- 倒计时环和 App 内完全一致：2pt 轨道 + 按剩余比例收缩的进度弧 + 环内实时数字；弧的颜色同样是 绿 → 10 秒内橙 → 5 秒内红
- 环内数字是**纯秒数**（`26`），和 App 完全一致。系统自带的 `Text(timerInterval:)` 只能渲染成 `0:26`（分:秒），所以这里没用它，而是**每秒生成一个时间线条目**（120 条覆盖 2 分钟）来驱动画面——弧和数字都随之每秒推进
- 扩展是沙盒进程，读不到 App 的配置目录，所以主 App 每次保存会把 JSON 镜像到 App Group 容器和扩展沙盒容器，扩展侧按顺序回读
- 在 App 里改账号后，会调用 `WidgetCenter.reloadAllTimelines()` 让小组件立刻刷新

### 构建扩展时踩过的坑（重要）

手工用 `swiftc` 拼 appex（不走 Xcode 工程）有几个必须满足的条件，缺一个都会「静默不显示」：

1. **必须是真证书签名**。ad-hoc 会让 `amfid` 判定无效：`AppleMobileFileIntegrityError -423 "adhoc signed"`。
2. **链接入口必须是 `_NSExtensionMain`**。只靠 Swift `@main` 的话，`WidgetBundle.main()` 跑完立即返回，进程 5 毫秒就退出，chronod 报 `connection invalidated`。
   ```bash
   -Xlinker -e -Xlinker _NSExtensionMain
   ```
3. **外层 App 不能用 `codesign --deep`**，否则会覆盖扩展签名、丢掉 entitlements。
4. **扩展改完要 bump `CFBundleVersion`**，否则 chronod 认为没变化，继续用缓存的界面。
5. **沙盒扩展里不要调 `containerURL(forSecurityApplicationGroupIdentifier:)`**。没有 App Group 权限时会阻塞，撞上 10 秒看门狗（`Watchdog provision violated`）。
6. 图库按 **`CFBundleName`** 分组排序，不是 `CFBundleDisplayName`——名字起成 `TwoFAWidget` 会让它在 `T` 里很难找。

## 数据存在哪

```
~/Library/Application Support/TwoFAWidget/accounts.json          # 主位置
~/Library/Group Containers/group.local.twofa.widget/            # 同步给小组件
~/Library/Containers/local.twofa.widget.extension/Data/...      # 同步给小组件（兜底）
```

权限 `600`（仅当前用户可读），每次编辑自动保存。首次启动用 `Sources/Secrets.swift` 的默认名单生成，之后一切以 JSON 为准。

恢复默认名单：删掉该文件后重启应用。

```bash
rm ~/Library/Application\ Support/TwoFAWidget/accounts.json
```

## 安装与运行

已安装到「应用程序」，在**启动台**或**访达 → 应用程序**里搜 `TwoFAWidget` 即可打开（图标是一把锁）。

```bash
open /Applications/TwoFAWidget.app   # 直接运行
./install.sh                         # 重新编译并覆盖安装（改完代码用这个）
./build.sh                           # 只编译到 build/，不安装
```

首次双击若提示"无法验证开发者"，右键 → 打开（本地自编译、未公证）。

开机自启：系统设置 → 通用 → 登录项 → `+` 选中 `build/TwoFAWidget.app`。

## 算法校验

```bash
./build/totp-check
```

打印当前时间、各账号验证码与剩余秒数，可与手机验证器对照。

## 目录结构

```
desktop/
├── Sources/
│   ├── TOTP.swift            # Base32 解码 + TOTP(HMAC-SHA1)
│   ├── Account.swift         # 账号模型与密钥校验
│   ├── AccountStore.swift    # 单一数据源 + JSON 持久化
│   ├── Secrets.swift         # 首次启动的默认名单（已 gitignore）
│   ├── Secrets.example.swift # 模板
│   ├── WidgetView.swift      # 验证码页 + 设置页 + 面板状态
│   └── main.swift            # 无边框面板、菜单栏、页面切换与尺寸
├── Tools/main.swift          # 命令行校验工具
├── Resources/Info.plist
├── build.sh
└── docs/
```

## 安全提醒

- `Sources/Secrets.swift` 在 `.gitignore` 里，**不要提交**；编译后密钥会被烤进二进制，`.app` 不要外发。
- 根目录 `index.js` 里有两人明文密钥，目前只是本地未提交改动（`git status` 可见 `M index.js`），而这个仓库是公开的，**千万别 commit / push**。
- TOTP 依赖本机时钟，请保持系统时间准确。
