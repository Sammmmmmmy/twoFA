import WidgetKit
import SwiftUI

// MARK: - 数据

enum SharedStore {
    /// 按优先级从共享位置读取主 App 保存的配置
    static func load() -> [Account] {
        for url in SharedStorage.readURLs() {
            if let data = try? Data(contentsOf: url),
               let list = try? JSONDecoder().decode([Account].self, from: data) {
                return list
            }
        }
        return []
    }
}

struct CodeEntry: TimelineEntry {
    let date: Date
    let accounts: [Account]
}

// MARK: - 时间线

struct TwoFAProvider: TimelineProvider {
    private let period: TimeInterval = 30

    func placeholder(in context: Context) -> CodeEntry {
        CodeEntry(date: Date(), accounts: [
            Account(name: "示例账号", secret: "JBSWY3DPEHPK3PXP")
        ])
    }

    func getSnapshot(in context: Context, completion: @escaping (CodeEntry) -> Void) {
        completion(CodeEntry(date: Date(), accounts: SharedStore.load()))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<CodeEntry>) -> Void) {
        let accounts = SharedStore.load()
        let now = Date()

        // 每秒一个条目：这样环内可以显示纯秒数（和 App 完全一致），
        // 圆环的进度弧也会随之每秒推进。WidgetKit 只在条目切换时重绘。
        let step: TimeInterval = 1
        var entries: [CodeEntry] = []
        for index in 0..<120 {   // 覆盖未来 2 分钟，用完后重新请求
            let date = now.addingTimeInterval(Double(index) * step)
            entries.append(CodeEntry(date: date, accounts: accounts))
        }

        completion(Timeline(entries: entries, policy: .atEnd))
    }
}

// MARK: - 视图

struct TwoFAWidgetEntryView: View {
    @Environment(\.widgetFamily) private var family
    var entry: CodeEntry

    private let period: Double = 30

    private var visibleAccounts: [Account] {
        let limit = family == .systemSmall ? 1 : (family == .systemLarge ? 6 : 2)
        return Array(entry.accounts.prefix(limit))
    }

    var body: some View {
        content
            .containerBackground(for: .widget) {
                ZStack {
                    Color(red: 0.10, green: 0.11, blue: 0.13)
                    LinearGradient(colors: [Color.white.opacity(0.05), Color.clear],
                                   startPoint: .top, endPoint: .bottom)
                }
            }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 4) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 9, weight: .semibold))
                Text("2FA")
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(0.4)
                Spacer()
            }
            .foregroundStyle(Color.white.opacity(0.45))

            if visibleAccounts.isEmpty {
                Spacer()
                Text("先在 App 里添加账号")
                    .font(.system(size: 11))
                    .foregroundStyle(Color.white.opacity(0.45))
                Spacer()
            } else {
                VStack(alignment: .leading, spacing: family == .systemSmall ? 4 : 8) {
                    ForEach(visibleAccounts) { account in
                        accountRow(account)
                    }
                }
                .padding(.top, 8)
                Spacer(minLength: 0)
            }
        }
    }

    @ViewBuilder
    private func accountRow(_ account: Account) -> some View {
        let valid = account.hasValidSecret
        let code = TOTP.code(secret: account.normalizedSecret, at: entry.date)

        if family == .systemSmall {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(account.name)
                        .font(.system(size: 10))
                        .foregroundStyle(Color.white.opacity(0.5))
                        .lineLimit(1)
                    Text(valid ? code : "———")
                        .font(.system(size: 22, weight: .semibold).monospacedDigit())
                        .tracking(1)
                        .foregroundStyle(valid ? Color.white : Color.white.opacity(0.3))
                }
                Spacer(minLength: 2)
                if valid { countdownRing }
            }
        } else {
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(account.name)
                        .font(.system(size: 10))
                        .foregroundStyle(Color.white.opacity(0.5))
                        .lineLimit(1)
                    Text(valid ? code : "———")
                        .font(.system(size: 19, weight: .semibold).monospacedDigit())
                        .tracking(1)
                        .foregroundStyle(valid ? Color.white : Color.white.opacity(0.3))
                }
                Spacer(minLength: 2)
                if valid {
                    countdownRing
                }
            }
        }
    }

    /// 与 App 内完全一致的倒计时环：
    /// 轨道 white 0.10 / 进度弧按剩余比例收缩 / 系统语义色 / 环内实时数字
    private var countdownRing: some View {
        let fraction = Double(remaining(at: entry.date)) / period
        return ZStack {
            Circle()
                .stroke(Color.white.opacity(0.10), lineWidth: 2)
            Circle()
                .trim(from: 0, to: max(0.02, fraction))
                .stroke(ringTint(fraction: fraction),
                        style: StrokeStyle(lineWidth: 2, lineCap: .round))
                .rotationEffect(.degrees(-90))
            Text("\(remaining(at: entry.date))")
                .font(.system(size: 9, weight: .medium).monospacedDigit())
                .foregroundStyle(Color.white.opacity(0.7))
                .minimumScaleFactor(0.7)
        }
        .frame(width: 26, height: 26)
    }

    /// 与 App 相同的颜色规则：>10s 绿、<=10s 橙、<=5s 红
    private func ringTint(fraction: Double) -> Color {
        let left = fraction * period
        if left <= 5 { return .red }
        if left <= 10 { return .orange }
        return .green
    }

    /// 严格大于当前时间的下一个 30 秒边界（正好落在边界上时取下一个窗口）
    private func nextBoundary(after date: Date) -> Date {
        let t = date.timeIntervalSince1970
        return Date(timeIntervalSince1970: (t / period).rounded(.down) * period + period)
    }

    private func remaining(at date: Date) -> Int {
        max(1, Int((period - date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)).rounded(.up)))
    }
}

// MARK: - 组件

struct TwoFAWidget: Widget {
    let kind = "TwoFAWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: TwoFAProvider()) { entry in
            TwoFAWidgetEntryView(entry: entry)
        }
        .configurationDisplayName("2FA 验证码")
        .description("显示两步验证动态码，每 30 秒自动更新")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}

@main
struct TwoFAWidgetBundle: WidgetBundle {
    var body: some Widget {
        TwoFAWidget()
    }
}
