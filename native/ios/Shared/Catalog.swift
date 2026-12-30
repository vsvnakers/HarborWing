import Foundation

enum CatalogError: String, LocalizedError {
    case invalid = "未找到兼容节点。请检查订阅格式、协议或传输方式。"
    case address = "订阅地址必须使用 HTTPS，且不能包含用户信息或片段。"
    case duplicate = "该订阅已添加，请使用刷新。"
    case fetch = "无法更新订阅，原有节点已保留。"
    case limit = "订阅过大。单次下载上限 1 MiB，最多保存 512 个节点。"
    case group = "请为策略组命名并选择 2 到 4 个不同节点。"
    case stale = "选中的节点已失效，请重新选择。"
    var errorDescription: String? { rawValue }
}

struct Node: Identifiable, Codable {
    var id = UUID()
    var label: String
    var profile: Profile
}

struct Feed: Identifiable, Codable {
    var id = UUID()
    var name: String
    var location: String
    var updated = Date()
    var skipped: Int
    var nodes: [Node]
}

struct PolicyGroup: Identifiable, Codable {
    var id = UUID()
    var name = ""
    var members: [UUID] = []
    var failover = true
}

struct Catalog: Codable {
    var manual: [Node] = []
    var feeds: [Feed] = []
    var groups: [PolicyGroup] = []
    var selected: UUID?
    var bypass = ""

    var nodes: [Node] { manual + feeds.flatMap(\.nodes) }
    var group: PolicyGroup? { groups.first { $0.id == selected } }
    var primary: Node? {
        let id = group?.members.first ?? selected
        return nodes.first { $0.id == id }
    }

    static func decode(_ data: Data) throws -> Catalog {
        if let current = try? JSONDecoder().decode(Catalog.self, from: data) { return current }
        var result = Catalog()
        try result.save(JSONDecoder().decode(Profile.self, from: data))
        return result
    }

    mutating func save(_ profile: Profile, editing id: UUID? = nil) throws {
        _ = try profile.configuration()
        bypass = profile.bypass
        var node = Node(label: profile.server, profile: profile)
        node.profile.bypass = ""
        if let id {
            guard let i = manual.firstIndex(where: { $0.id == id }) else { throw CatalogError.stale }
            node.id = id
            manual[i] = node
        } else {
            guard nodes.count < 512 else { throw CatalogError.limit }
            manual.append(node)
        }
        selected = node.id
    }

    mutating func save(_ group: PolicyGroup) throws {
        guard groups.count < 128 || groups.contains(where: { $0.id == group.id }) else {
            throw CatalogError.limit
        }
        let ids = Set(group.members)
        guard !group.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
            group.name.count <= 64, (2...4).contains(ids.count), ids.count == group.members.count,
            ids.isSubset(of: Set(nodes.map(\.id)))
        else { throw CatalogError.group }
        groups.removeAll { $0.id == group.id }
        groups.append(group)
        selected = group.id
    }

    // Keep an existing group only if all members still exist. Never silently
    // transfer a selection to a different server, including after reordering.
    private mutating func reconcile() {
        let ids = Set(nodes.map(\.id))
        groups.removeAll { !Set($0.members).isSubset(of: ids) }
        if primary == nil { selected = nil }
    }

    mutating func remove(_ id: UUID) {
        feeds.removeAll { $0.id == id }
        manual.removeAll { $0.id == id }
        groups.removeAll { $0.id == id }
        reconcile()
    }

    mutating func update(_ feed: Feed) throws {
        guard !feed.nodes.isEmpty else { throw CatalogError.invalid }
        guard !feeds.contains(where: { $0.location == feed.location && $0.id != feed.id }) else {
            throw CatalogError.duplicate
        }
        let previous = feeds.first { $0.id == feed.id }
        let firstImport = nodes.isEmpty
        guard nodes.count - (previous?.nodes.count ?? 0) + feed.nodes.count <= 512 else {
            throw CatalogError.limit
        }
        var next = feed
        var unused = previous?.nodes ?? []
        for i in next.nodes.indices {
            let new = next.nodes[i]
            if let j = unused.firstIndex(where: { $0.profile == new.profile }) {
                next.nodes[i].id = unused.remove(at: j).id
            }
        }
        feeds.removeAll { $0.id == next.id }
        feeds.append(next)
        reconcile()
        if firstImport { selected = next.nodes.first?.id }
    }

    func configuration() throws -> Data {
        guard var profile = primary?.profile else { throw ProfileError.missing }
        profile.bypass = bypass
        var backups: [Profile] = []
        if let group, group.failover {
            for id in group.members.dropFirst() {
                guard let n = nodes.first(where: { $0.id == id }) else { throw CatalogError.stale }
                backups.append(n.profile)
            }
        }
        return try profile.configuration(backups: backups)
    }
}
