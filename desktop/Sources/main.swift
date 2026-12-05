import Cocoa
import SwiftUI
import Combine
import WidgetKit

// MARK: - 窗口

/// 让应用在非激活状态下，第一次点击就能被控件接收
final class ClickThroughHostingView<Content: View>: NSHostingView<Content> {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}

/// 无边框 NSPanel 默认不能成为 key window，重写后设置页里的输入框才能接收键盘输入
final class KeyablePanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

// MARK: - 应用代理

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let store = AccountStore()
    private let state = PanelState()
    private var panel: NSPanel!
    private var statusItem: NSStatusItem!
    private var cancellables = Set<AnyCancellable>()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        buildPanel()
        buildStatusItem()
        resizePanel(animated: false)
        clampPanelToScreen()
        panel.orderFrontRegardless()

        // 账号数量或页面切换时自动调整窗口高度（顶部边缘固定）
        Publishers.CombineLatest(store.$accounts.map(\.count).removeDuplicates(),
                                 state.$mode.removeDuplicates())
            .dropFirst()
            .receive(on: RunLoop.main)
            .sink { [weak self] _, mode in
                guard let self else { return }
                self.resizePanel(animated: true)
                self.applyModeBehavior(mode)
            }
            .store(in: &cancellables)

        // 账号变化后让桌面小组件立即刷新
        store.$accounts
            .dropFirst()
            .receive(on: RunLoop.main)
            .sink { _ in WidgetCenter.shared.reloadAllTimelines() }
            .store(in: &cancellables)
    }

    // MARK: - 悬浮窗

    private func buildPanel() {
        let root = WidgetView(store: store,
                              state: state,
                              onCollapse: { [weak self] in self?.collapseToMenuBar() })
        let hosting = ClickThroughHostingView(rootView: root)
        hosting.wantsLayer = true
        hosting.layer?.cornerRadius = 20
        hosting.layer?.masksToBounds = true

        let rect = NSRect(x: 0, y: 0, width: Layout.width,
                          height: Layout.height(mode: state.mode, count: store.accounts.count))
        let p = KeyablePanel(contentRect: rect,
                        styleMask: [.borderless, .nonactivatingPanel],
                        backing: .buffered,
                        defer: false)
        p.appearance = NSAppearance(named: .darkAqua)
        p.isFloatingPanel = true
        p.level = .floating
        p.becomesKeyOnlyIfNeeded = true
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary]
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.isMovableByWindowBackground = true
        p.isReleasedWhenClosed = false
        p.hidesOnDeactivate = false
        p.contentView = hosting
        p.setFrameAutosaveName("TwoFAWidget.frame")

        if p.frame.origin == .zero, let screen = NSScreen.main {
            let vf = screen.visibleFrame
            p.setFrameOrigin(NSPoint(x: vf.maxX - rect.width - 24,
                                     y: vf.maxY - rect.height - 24))
        }
        panel = p
    }

    private func resizePanel(animated: Bool) {
        guard panel != nil else { return }
        let height = Layout.height(mode: state.mode, count: store.accounts.count)
        var frame = panel.frame
        guard abs(frame.height - height) > 0.5 else { return }
        let top = frame.maxY
        frame.size.height = height
        frame.origin.y = top - height
        panel.setFrame(frame, display: true, animate: animated)
        clampPanelToScreen()
    }

    /// 保证窗口不会贴边或跑出屏幕
    private func clampPanelToScreen() {
        guard let screen = NSScreen.main else { return }
        let vf = screen.visibleFrame
        let margin: CGFloat = 16
        var f = panel.frame
        f.origin.x = min(f.origin.x, vf.maxX - f.width - margin)
        f.origin.x = max(f.origin.x, vf.minX + margin)
        f.origin.y = min(f.origin.y, vf.maxY - f.height - margin)
        f.origin.y = max(f.origin.y, vf.minY + margin)
        if f != panel.frame {
            panel.setFrame(f, display: true)
        }
    }

    private func collapseToMenuBar() {
        panel.orderOut(nil)
    }

    // MARK: - 页面切换

    /// 进入设置页时窗口需要能接收键盘输入；回到验证码页恢复拖动
    private func applyModeBehavior(_ mode: PanelState.Mode) {
        var mask = panel.styleMask
        switch mode {
        case .settings:
            // 变成可激活窗口，点击输入框时应用被激活、窗口成为 key，才能打字
            mask.remove(.nonactivatingPanel)
            panel.styleMask = mask
            panel.becomesKeyOnlyIfNeeded = false
            NSApp.activate(ignoringOtherApps: true)
            panel.makeKeyAndOrderFront(nil)
        case .codes:
            // 还原为不抢焦点的悬浮窗
            mask.insert(.nonactivatingPanel)
            panel.styleMask = mask
            panel.becomesKeyOnlyIfNeeded = true
            if panel.isVisible { panel.orderFrontRegardless() }
        }
    }

    private func showPanel(mode: PanelState.Mode) {
        ensurePanelVisible()
        state.mode = mode
        applyModeBehavior(mode)
    }

    private func ensurePanelVisible() {
        if !panel.isVisible { panel.orderFrontRegardless() }
    }

    // MARK: - 菜单栏

    private func buildStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = statusItem.button {
            let img = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: "2FA")
            img?.isTemplate = true
            button.image = img
        }

        let menu = NSMenu()
        let show = NSMenuItem(title: "显示 / 隐藏窗口", action: #selector(togglePanel), keyEquivalent: "h")
        show.target = self
        menu.addItem(show)

        let settings = NSMenuItem(title: "设置…", action: #selector(openSettingsFromMenu), keyEquivalent: ",")
        settings.target = self
        menu.addItem(settings)

        let top = NSMenuItem(title: "始终置顶", action: #selector(toggleTopMost), keyEquivalent: "t")
        top.target = self
        top.state = .on
        menu.addItem(top)

        menu.addItem(.separator())
        let quit = NSMenuItem(title: "退出", action: #selector(quit), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)

        statusItem.menu = menu
    }

    @objc private func togglePanel() {
        if panel.isVisible {
            panel.orderOut(nil)
        } else {
            panel.orderFrontRegardless()
            applyModeBehavior(state.mode)
        }
    }

    @objc private func openSettingsFromMenu() {
        showPanel(mode: .settings)
    }

    @objc private func toggleTopMost(_ sender: NSMenuItem) {
        if panel.level == .floating {
            panel.level = .normal
            sender.state = .off
        } else {
            panel.level = .floating
            sender.state = .on
        }
    }

    @objc private func quit() {
        NSApp.terminate(nil)
    }
}

// MARK: - 入口

let app = NSApplication.shared
let appDelegate = AppDelegate()
app.delegate = appDelegate
app.run()
