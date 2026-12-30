import Foundation

extension BridgeSmoke {
    static func subscriptions() throws {
        let creds = Data("aes-256-gcm:abc:123".utf8).base64EncodedString()
        let vmess: [String: Any] = [
            "id": UUID().uuidString, "net": "tcp", "add": "vm.example",
            "port": "8443", "ps": "node-3", "type": "none", "tls": "",
        ]
        let vm = try JSONSerialization.data(withJSONObject: vmess).base64EncodedString()
        let text = """
            ss://\(creds)@a.example:443#node-1
            socks5://[2001:db8::1]:1080#node-2
            vmess://\(vm)
            ss://\(creds)@a.example:443#duplicate
            ss://\(creds)@a.example:443?plugin=unsupported
            """
        let parsed = try Subscription.parse(Data(text.utf8).base64EncodedData())
        precondition(parsed.nodes.count == 3 && parsed.skipped == 2)
        precondition(parsed.nodes[0].profile.secret == "abc:123")
        precondition(parsed.nodes[1].profile.server == "2001:db8::1")
        let yaml = """
            proxies:
              - { name: "a,b", type: ss, server: node.example, port: 443, password: 'ab:cd', cipher: aes-128-gcm }
              - name: proxy
                type: socks5
                server: socks.example
                port: 1234
              - name: reject
                type: socks5
                server: socks.example
                port: 7777
                tls: true
            rules:
              - MATCH,DIRECT
            """
        let flat = try Subscription.parse(Data(yaml.utf8))
        precondition(flat.nodes.count == 2 && flat.skipped == 1 && flat.nodes[0].label == "a,b")
        let rows: [[String: Any]] = [
            ["type": "socks5", "server": "node.example", "port": 1080],
            ["type": "vmess", "tls": true, "uuid": UUID().uuidString, "server": "tls.example", "port": 443],
            [
                "type": "vmess", "network": "ws", "uuid": UUID().uuidString, "server": "ws.example",
                "port": 443,
            ],
        ]
        let data = try JSONSerialization.data(withJSONObject: ["proxies": rows])
        let json = try Subscription.parse(data)
        precondition(json.nodes.count == 1 && json.skipped == 2)
        for bad in ["http://example.org/", "https://user:pass@example.org/", "file:///tmp/foo"] {
            precondition((try? Subscription.address(bad)) == nil)
        }
        precondition((try? Subscription.parse(Data("error".utf8))) == nil)
        precondition((try? Subscription.parse(Data(count: Subscription.limit + 1))) == nil)

        var catalog = Catalog()
        var feed = Feed(name: "test", location: "https://example.org/sub", skipped: 2, nodes: parsed.nodes)
        try catalog.update(feed)
        let ids = catalog.nodes.map(\.id)
        var group = PolicyGroup(name: "test", members: [ids[1], ids[0]], failover: true)
        try catalog.save(group)
        try exchange(catalog.configuration())
        let active = try JSONSerialization.jsonObject(with: catalog.configuration()) as! [String: Any]
        let proxies = active["proxies"] as! [[String: Any]]
        precondition(proxies.count == 2 && proxies[0]["type"] as? String == "socks5")
        precondition(active["fallback"] as? Bool == true)
        group.failover = false
        try catalog.save(group)
        let manual = try JSONSerialization.jsonObject(with: catalog.configuration()) as! [String: Any]
        precondition((manual["proxies"] as! [Any]).count == 1 && manual["fallback"] as? Bool == false)
        feed.nodes = parsed.nodes.reversed().map { Node(label: $0.label, profile: $0.profile) }
        try catalog.update(feed)
        precondition(catalog.primary?.id == ids[1])
        var invalid = feed
        invalid.nodes = []
        precondition((try? catalog.update(invalid)) == nil && catalog.primary?.id == ids[1])
        let restored = try Catalog.decode(JSONEncoder().encode(catalog))
        precondition(restored.primary?.id == ids[1])
        let migrated = try Catalog.decode(JSONEncoder().encode(parsed.nodes[0].profile))
        precondition(migrated.primary?.profile == parsed.nodes[0].profile)
        catalog.remove(feed.id)
        precondition(catalog.primary == nil && catalog.groups.isEmpty && catalog.selected == nil)
        print("PASS: subscription decoding, rejection, policy isolation, refresh, migration and deletion")
    }
}
