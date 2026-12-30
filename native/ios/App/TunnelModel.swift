import Foundation
import NetworkExtension

@MainActor final class TunnelModel: ObservableObject {
    struct Event: Identifiable {
        let id = UUID()
        let time = Date()
        let text: String
    }

    @Published private(set) var events: [Event] = []

    // Keep only generic, session-local activity. Never include node addresses or subscription URLs.
    private func note(_ text: String) {
        events.insert(Event(text: text), at: 0)
        if events.count > 3 { events.removeLast() }
    }

    @Published private(set) var catalog = Catalog()
    @Published private(set) var updating: UUID?
    var configured: Bool { catalog.primary != nil }
    var title: String { catalog.group?.name ?? catalog.primary?.label ?? "节点与订阅" }
    var subtitle: String {
        if let group = catalog.group {
            return "\(group.failover ? "故障转移" : "手动选择") · \(catalog.primary?.label ?? "")"
        }
        guard let p = catalog.primary?.profile else { return "配置节点、订阅与策略组" }
        return "\(p.kind.title) · \(p.port)"
    }
    @Published var status = NEVPNStatus.invalid
    @Published private(set) var history = TrafficHistory()
    var traffic: Traffic { history.totals }
    var connectedSince: Date? { manager?.connection.connectedDate }
    @Published var error: String?
    @Published var busy = false
    private var manager: NETunnelProviderManager?
    private var providerID: String { Bundle.main.bundleIdentifier! + ".PacketTunnel" }

    var stopped: Bool { status == .disconnected || status == .invalid }
    var statusText: String {
        switch status {
        case .connecting: return "正在连接"
        case .connected: return "隧道已连接"
        case .disconnecting: return "正在断开"
        case .reasserting: return "正在恢复"
        default: return "未连接"
        }
    }

    func load() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            if let saved = try Vault.read() { catalog = saved }
        } catch { self.error = error.localizedDescription }
        do {
            manager = try await existing()
            refresh()
        } catch { self.error = error.localizedDescription }
    }

    private func existing() async throws -> NETunnelProviderManager? {
        try await NETunnelProviderManager.loadAllFromPreferences().first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == self.providerID
        }
    }

    func change(_ mutate: (inout Catalog) throws -> Void) throws {
        guard stopped, !busy else { throw ProfileError.engine }
        var next = catalog
        try mutate(&next)
        try Vault.save(next)
        if updating != nil {
            note("订阅已更新")
        } else if next.bypass != catalog.bypass {
            note("分流规则已更新")
        } else if next.selected != catalog.selected {
            note("代理选择已更新")
        } else {
            note("配置已保存")
        }
        catalog = next
        error = nil
    }

    func update(location: String, name: String, id: UUID = UUID()) async throws {
        guard updating == nil, stopped, !busy else { throw ProfileError.engine }
        updating = id
        defer { updating = nil }
        let feed = try await Subscription.fetch(location, name: name, id: id)
        try Task.checkCancellation()
        try change { try $0.update(feed) }
    }

    func toggle() async {
        guard !busy else { return }
        error = nil
        if !stopped {
            manager?.connection.stopVPNTunnel()
            refresh()
            return
        }
        busy = true
        defer { busy = false }
        do {
            guard updating == nil, let profile = catalog.primary?.profile else { throw CatalogError.stale }
            _ = try catalog.configuration()
            let m = try await existing() ?? NETunnelProviderManager()
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = providerID
            config.serverAddress = profile.server
            m.protocolConfiguration = config
            m.localizedDescription = "港翼 HarborWing"
            m.isEnabled = true
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            manager = m
            try m.connection.startVPNTunnel()
            refresh()
        } catch { self.error = error.localizedDescription }
    }

    func refresh() {
        let previous = status
        let current = manager?.connection.status ?? .invalid
        guard current != previous else { return }
        status = current
        note(statusText)
        if stopped {
            history = TrafficHistory()
            if previous == .connecting { error = "连接未建立，请检查配置和 VPN 权限。" }
        }
    }

    func probe(_ address: String) async -> String {
        guard let url = URL(string: address), let session = manager?.connection as? NETunnelProviderSession
        else { return "请检查地址和隧道状态" }
        do { return try await Connectivity.probe(url, session: session) } catch Connectivity.ProbeError
            .address
        { return "请使用不含参数或凭据的 HTTPS 地址" } catch { return "检测未完成，请检查隧道状态、节点和网络。" }
    }

    func updateTraffic() {
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else {
            return
        }
        do {
            let requested = ProcessInfo.processInfo.systemUptime
            let started = connectedSince
            try session.sendProviderMessage(Data("metrics".utf8)) { [weak self] data in
                guard let data, let sample = try? JSONDecoder().decode(Traffic.self, from: data) else {
                    return
                }
                Task { @MainActor in
                    guard let self, self.status == .connected, self.connectedSince == started else { return }
                    self.history.record(sample, at: requested)
                }
            }
        } catch { refresh() }
    }
}
