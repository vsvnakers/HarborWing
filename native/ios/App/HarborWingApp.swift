import NetworkExtension
import SwiftUI

@main struct HarborWingApp: App {
    var body: some Scene {
        WindowGroup { Dashboard().tint(Ink.teal) }
    }
}

// Light and dark tokens from desktop/shell.css.
enum Ink {
    static func hex(_ value: Int) -> Color {
        Color(
            red: Double(value >> 16) / 255, green: Double((value >> 8) & 255) / 255,
            blue: Double(value & 255) / 255)
    }

    static func pair(_ light: Int, _ dark: Int) -> Color {
        Color(
            uiColor: UIColor { traits in
                UIColor(hex(traits.userInterfaceStyle == .dark ? dark : light))
            })
    }

    static let bg = pair(0xf3f6fa, 0x0a111f)
    static let rail = pair(0xf8fafd, 0x0d1626)
    static let paper = pair(0xffffff, 0x111c30)
    static let text = pair(0x0f172a, 0xf1f5f9)
    static let sub = pair(0x64748b, 0x94a3b8)
    static let line = pair(0xe2e8f0, 0x1f2e47)
    static let teal = pair(0x0f766e, 0x2dd4bf)
    static let tint = pair(0xe6f6f4, 0x112e38)
    static let green = pair(0x059669, 0x34d399)
    static let aqua = pair(0x06b6d4, 0x38bdf8)
}

enum Page: String, CaseIterable {
    case home = "概览"
    case nodes = "代理节点"
    case feeds = "订阅管理"
    case traffic = "流量与连接"
    case rules = "分流规则"

    var compactLabel: String {
        switch self {
        case .home: "概览"
        case .nodes: "节点"
        case .feeds: "订阅"
        case .traffic: "流量"
        case .rules: "分流"
        }
    }

    var icon: String {
        switch self {
        case .home: "square.grid.2x2"
        case .nodes: "globe"
        case .feeds: "icloud.and.arrow.down"
        case .traffic: "waveform.path.ecg"
        case .rules: "slider.horizontal.3"
        }
    }
}

private struct Dashboard: View {
    @StateObject private var model = TunnelModel()
    @State private var page = Page.home
    @AppStorage("appearance") private var appearance = 0
    @Environment(\.scenePhase) private var phase

    var body: some View {
        GeometryReader { size in
            let wide = size.size.width >= 860
            HStack(spacing: 0) {
                if wide {
                    VStack(alignment: .leading, spacing: 22) {
                        HStack {
                            logo
                            Text("HarborWing").font(.headline).lineLimit(1).minimumScaleFactor(0.75)
                        }.padding(.horizontal, 8)
                        navigation(sidebar: true)
                        Spacer()
                    }
                    .padding(14).frame(width: 198).background(Ink.rail.ignoresSafeArea())
                    Divider()
                }
                VStack(spacing: 0) {
                    header(wide: wide)
                    switch page {
                    case .home: Overview(model: model, page: $page, wide: wide)
                    case .traffic: Connections(model: model)
                    case .nodes, .feeds, .rules: CatalogView(model: model, page: page)
                    }
                    if !wide {
                        Divider()
                        navigation(sidebar: false)
                            .padding(.horizontal, 6).padding(.vertical, 5)
                            .background(Ink.rail.ignoresSafeArea())
                    }
                }
            }
        }
        .background(Ink.bg.ignoresSafeArea())
        .preferredColorScheme(appearance == 0 ? nil : appearance == 1 ? .light : .dark)
        .task { await model.load() }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
            model.refresh()
        }
        .task(id: phase) {
            guard phase == .active else { return }
            while !Task.isCancelled {
                model.refresh()
                model.updateTraffic()
                do { try await Task.sleep(for: .seconds(2)) } catch { return }
            }
        }
    }

    private static let brandImage =
        Bundle.main.path(forResource: "harbor", ofType: "png")
        .flatMap { UIImage(contentsOfFile: $0) }.map { Image(uiImage: $0) }
        ?? Image(systemName: "paperplane.circle.fill")

    private var logo: some View {
        Self.brandImage.resizable().clipShape(Circle()).frame(width: 32, height: 32)
            .padding(2).overlay(Circle().stroke(Ink.teal, lineWidth: 2))
            .accessibilityLabel("HarborWing")
    }

    private func header(wide: Bool) -> some View {
        HStack(spacing: 10) {
            if !wide { logo }
            Text(page.rawValue).font(.title3.bold()).foregroundStyle(Ink.text).lineLimit(1)
                .minimumScaleFactor(0.75).accessibilityAddTraits(.isHeader)
            let online = model.status == .connected
            HStack(spacing: 5) {
                Circle().frame(width: 6, height: 6)
                Text(online ? "运行中" : model.statusText).font(.caption.weight(.semibold))
            }
            .foregroundStyle(online ? Ink.green : Ink.sub)
            .padding(.horizontal, 9).padding(.vertical, 6)
            .background(online ? Ink.tint : Ink.line, in: Capsule())
            Spacer(minLength: 0)
            Menu {
                Picker("外观", selection: $appearance) {
                    Text("跟随系统").tag(0)
                    Text("浅色").tag(1)
                    Text("深色").tag(2)
                }
            } label: {
                Image(systemName: "circle.lefthalf.filled").foregroundStyle(Ink.sub)
                    .frame(width: 34, height: 34).background(Ink.paper, in: Circle())
                    .overlay(Circle().stroke(Ink.line)).frame(width: 44, height: 44)
            }.accessibilityLabel("外观")
        }.padding(.horizontal, 16).padding(.vertical, 7)
    }

    private func navigation(sidebar: Bool) -> some View {
        let layout = sidebar ? AnyLayout(VStackLayout(spacing: 6)) : AnyLayout(HStackLayout(spacing: 2))
        let item = sidebar ? AnyLayout(HStackLayout(spacing: 12)) : AnyLayout(VStackLayout(spacing: 4))
        return layout {
            ForEach(Page.allCases, id: \.self) { tab in
                let active = tab == page
                Button {
                    page = tab
                } label: {
                    item {
                        Image(systemName: tab.icon).font(.system(size: 18))
                        Text(sidebar ? tab.rawValue : tab.compactLabel)
                            .font(sidebar ? .subheadline : .caption2).lineLimit(1)
                        if sidebar { Spacer() }
                    }
                    .fontWeight(active ? .semibold : .regular)
                    .foregroundStyle(active ? Ink.teal : Ink.sub)
                    .padding(.horizontal, sidebar ? 12 : 0)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(active ? Ink.tint : .clear, in: RoundedRectangle(cornerRadius: 11))
                    .contentShape(Rectangle())
                }.buttonStyle(.plain).accessibilityLabel(tab.rawValue)
                    .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
    }
}
