import SwiftUI

// MARK: - 面板状态

final class PanelState: ObservableObject {
    enum Mode: Equatable {
        case codes
        case settings
    }

    @Published var mode: Mode = .codes
}

// MARK: - 主题

enum Theme {
    /// 苹果系统色盘（深色模式）：systemGreen #30D158 / systemOrange #FF9F0A / systemRed #FF453A
    static let progress = Color(nsColor: .systemGreen)
    static let warning = Color(nsColor: .systemOrange)
    static let danger = Color(nsColor: .systemRed)

    /// 聚焦描边色，与倒计时同色系；想换只改这一行
    static let focusBorder = Color(nsColor: .systemGreen).opacity(0.6)
}

// MARK: - 尺寸

enum Layout {
    static let width: CGFloat = 330
    static let topPadding: CGFloat = 12
    static let headerHeight: CGFloat = 26
    static let headerGap: CGFloat = 6
    static let bottomPadding: CGFloat = 12

    static let rowHeight: CGFloat = 66
    static let settingRowHeight: CGFloat = 64
    static let addRowHeight: CGFloat = 28
    static let footerHeight: CGFloat = 16

    static func height(mode: PanelState.Mode, count: Int) -> CGFloat {
        let n: CGFloat = CGFloat(count)
        let chrome: CGFloat = topPadding + headerHeight + headerGap
        let separators: CGFloat = count > 1 ? CGFloat(count - 1) : 0

        switch mode {
        case .codes:
            if count == 0 { return 112 }
            let rows: CGFloat = n * rowHeight
            return chrome + rows + separators + bottomPadding
        case .settings:
            let rows: CGFloat = count == 0 ? 0 : n * settingRowHeight
            let listSeparators: CGFloat = count == 0 ? 0 : n
            let gap: CGFloat = count == 0 ? 6 : 2
            return chrome + rows + listSeparators + gap + addRowHeight + 6 + footerHeight + bottomPadding
        }
    }
}

// MARK: - 毛玻璃背景

struct VisualEffectView: NSViewRepresentable {
    var material: NSVisualEffectView.Material = .hudWindow

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = .behindWindow
        view.state = .active
        view.appearance = NSAppearance(named: .vibrantDark)
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.blendingMode = .behindWindow
        nsView.state = .active
    }
}

// MARK: - 主视图

struct WidgetView: View {
    @ObservedObject var store: AccountStore
    @ObservedObject var state: PanelState
    let onCollapse: () -> Void

    @State private var copiedID: UUID?

    var body: some View {
        Group {
            switch state.mode {
            case .codes:
                TimelineView(.periodic(from: .now, by: 0.2)) { context in
                    codesPage(now: context.date)
                }
            case .settings:
                settingsPage
            }
        }
        .frame(width: Layout.width,
               height: Layout.height(mode: state.mode, count: store.accounts.count),
               alignment: .top)
        .background(cardBackground.allowsHitTesting(false))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(
                    LinearGradient(colors: [Color.white.opacity(0.18),
                                            Color.white.opacity(0.04)],
                                   startPoint: .top, endPoint: .bottom),
                    lineWidth: 0.8
                )
                .allowsHitTesting(false)
        )
        .onExitCommand {
            if state.mode == .settings { state.mode = .codes }
        }
    }

    private var cardBackground: some View {
        ZStack {
            VisualEffectView()
            LinearGradient(colors: [Color.black.opacity(0.50), Color.black.opacity(0.62)],
                           startPoint: .top, endPoint: .bottom)
        }
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }

    private var separator: some View {
        Rectangle()
            .fill(Color.white.opacity(0.07))
            .frame(height: 1)
            .padding(.horizontal, 14)
    }

    // MARK: 验证码页

    private func codesPage(now: Date) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 10, weight: .semibold))
                Text("2FA")
                    .font(.system(size: 11, weight: .semibold))
                    .tracking(0.4)
                Spacer()
                HeaderButton(symbol: "minus", help: "收起到菜单栏", action: onCollapse)
                HeaderButton(symbol: "gearshape", help: "设置") {
                    state.mode = .settings
                }
            }
            .foregroundStyle(Color.white.opacity(0.42))
            .padding(.horizontal, 14)
            .padding(.top, Layout.topPadding)
            .frame(height: Layout.topPadding + Layout.headerHeight, alignment: .top)

            if store.accounts.isEmpty {
                VStack(spacing: 5) {
                    Text("还没有账号")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.white.opacity(0.5))
                    Text("点右上角齿轮添加")
                        .font(.system(size: 10))
                        .foregroundStyle(.white.opacity(0.28))
                }
                .frame(maxWidth: .infinity)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(store.accounts.enumerated()), id: \.element.id) { index, account in
                        CodeRow(account: account,
                                now: now,
                                copied: copiedID == account.id) {
                            copy(account)
                        }
                        .frame(height: Layout.rowHeight)

                        if index < store.accounts.count - 1 {
                            separator
                        }
                    }
                }
                .padding(.top, Layout.headerGap)
            }

            Spacer(minLength: 0)
        }
    }

    // MARK: 设置页

    private var settingsPage: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 2) {
                HeaderButton(symbol: "chevron.left", help: "返回") {
                    state.mode = .codes
                }
                Text("2FA 设置")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.6))
                    .padding(.leading, 2)

                Spacer()

                HeaderButton(symbol: "plus", help: "添加账号") {
                    withAnimation(.easeInOut(duration: 0.18)) { store.addAccount() }
                }
                HeaderButton(symbol: "checkmark", help: "完成") {
                    state.mode = .codes
                }
            }
            .padding(.horizontal, 12)
            .padding(.top, Layout.topPadding)
            .frame(height: Layout.topPadding + Layout.headerHeight, alignment: .top)

            VStack(spacing: 0) {
                ForEach(Array($store.accounts.enumerated()), id: \.element.id) { _, $account in
                    AccountRow(account: $account) {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            store.remove(account.id)
                        }
                    }
                    .frame(height: Layout.settingRowHeight)

                    separator
                }

                AddAccountRow {
                    withAnimation(.easeInOut(duration: 0.18)) { store.addAccount() }
                }
                .frame(height: Layout.addRowHeight)
            }
            .padding(.top, Layout.headerGap)

            Spacer(minLength: 0)

            Text("密钥可在 GitHub 的 2FA 设置页获取")
                .font(.system(size: 9))
                .foregroundStyle(.white.opacity(0.28))
                .padding(.horizontal, 14)
                .padding(.bottom, Layout.bottomPadding)
                .frame(height: Layout.footerHeight, alignment: .leading)
        }
    }

    // MARK: 复制

    private func copy(_ account: Account) {
        guard account.hasValidSecret else { return }
        let code = TOTP.code(secret: account.normalizedSecret)

        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(code, forType: .string)

        copiedID = account.id
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.1) {
            if copiedID == account.id { copiedID = nil }
        }
    }
}

// MARK: - 验证码行

struct CodeRow: View {
    let account: Account
    let now: Date
    let copied: Bool
    let onTap: () -> Void

    private let period: Double = 30

    @State private var hovering = false

    private var code: String { TOTP.code(secret: account.normalizedSecret, at: now) }
    private var remaining: Double { TOTP.secondsRemaining(period: 30, at: now) }
    private var fraction: Double { remaining / period }
    private var isValid: Bool { account.hasValidSecret }

    private var tint: Color {
        if !isValid { return .white.opacity(0.14) }
        if remaining <= 5 { return Theme.danger }
        if remaining <= 10 { return Theme.warning }
        return Theme.progress
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(account.name.isEmpty ? "未命名" : account.name)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.white.opacity(0.45))
                    .lineLimit(1)

                HStack(spacing: 5) {
                    Text(code.prefix(3))
                    Text(code.suffix(3))
                }
                .font(.system(size: 26, weight: .semibold).monospacedDigit())
                .tracking(1.0)
                .foregroundStyle(.white.opacity(isValid ? 1 : 0.25))
            }

            Spacer(minLength: 4)

            if copied {
                Text("已复制")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Theme.progress)
            } else if isValid {
                ZStack {
                    Circle()
                        .stroke(Color.white.opacity(0.10), lineWidth: 2)
                    Circle()
                        .trim(from: 0, to: fraction)
                        .stroke(tint, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Text("\(Int(remaining.rounded(.up)))")
                        .font(.system(size: 9, weight: .medium).monospacedDigit())
                        .foregroundStyle(.white.opacity(0.5))
                }
                .frame(width: 26, height: 26)
            } else {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 11))
                    .foregroundStyle(.orange.opacity(0.75))
                    .frame(width: 26, height: 26)
            }
        }
        .padding(.horizontal, 14)
        .background(
            Rectangle().fill(Color.white.opacity(hovering ? 0.035 : 0))
        )
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .onTapGesture(perform: onTap)
        .help(isValid ? "点击复制验证码" : "密钥无效，点齿轮检查")
    }
}

// MARK: - 设置行

struct AccountRow: View {
    @Binding var account: Account
    let onDelete: () -> Void

    enum Field { case name, secret }
    @FocusState private var focused: Field?
    @State private var hoveringDelete = false
    @State private var hovering = false

    private func fieldBackground(_ isFocused: Bool) -> some View {
        RoundedRectangle(cornerRadius: 5, style: .continuous)
            .fill(isFocused ? Color.white.opacity(0.06)
                            : (hovering ? Color.white.opacity(0.03) : Color.clear))
            .overlay(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .strokeBorder(isFocused ? Theme.focusBorder : Color.clear, lineWidth: 1)
            )
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 5) {
                TextField("姓名", text: $account.name)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(.white.opacity(focused == .name ? 1 : 0.9))
                    .focused($focused, equals: .name)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                    .background(fieldBackground(focused == .name))
                    .animation(.easeInOut(duration: 0.15), value: focused)

                TextField("Base32 密钥", text: $account.secret)
                    .textFieldStyle(.plain)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.white.opacity(focused == .secret ? 0.85 : 0.48))
                    .focused($focused, equals: .secret)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                    .background(fieldBackground(focused == .secret))
                    .animation(.easeInOut(duration: 0.15), value: focused)
            }

            if !account.hasValidSecret {
                Image(systemName: "exclamationmark.circle.fill")
                    .font(.system(size: 11))
                    .foregroundStyle(Theme.warning.opacity(0.85))
                    .help("密钥无效，请检查是否填错")
            }

            Image(systemName: "xmark.circle.fill")
                .font(.system(size: 12))
                .foregroundStyle(hoveringDelete ? Color.red.opacity(0.85) : Color.white.opacity(0.16))
                .frame(width: 18, height: 18)
                .contentShape(Circle())
                .onHover { hoveringDelete = $0 }
                .onTapGesture(perform: onDelete)
                .help("删除该账号")
        }
        .padding(.horizontal, 14)
        .background(
            Rectangle().fill(Color.white.opacity(hovering ? 0.03 : 0))
        )
        .onHover { hovering = $0 }
        .frame(height: Layout.settingRowHeight)
    }
}

struct AddAccountRow: View {
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: "plus")
                .font(.system(size: 10, weight: .semibold))
            Text("添加账号")
                .font(.system(size: 11.5, weight: .medium))
            Spacer()
        }
        .foregroundStyle(.white.opacity(hovering ? 0.85 : 0.38))
        .padding(.horizontal, 14)
        .frame(height: Layout.addRowHeight)
        .background(
            Rectangle().fill(Color.white.opacity(hovering ? 0.04 : 0))
        )
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .onTapGesture(perform: action)
    }
}

// MARK: - 小控件

struct HeaderButton: View {
    let symbol: String
    let help: String
    let action: () -> Void

    @State private var hovering = false

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(.white.opacity(hovering ? 0.9 : 0.38))
            .frame(width: 26, height: 22)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(Color.white.opacity(hovering ? 0.12 : 0.001))
            )
            .contentShape(Rectangle())
            .onHover { hovering = $0 }
            .onTapGesture(perform: action)
            .help(help)
    }
}
