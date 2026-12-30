import Foundation

// Subscription URLs often carry tokens. No redirects, shared cookies, URL cache
// or underlying request errors in the UI.
final class RedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

enum Subscription {
    static let limit = 1_048_576

    static func address(_ text: String) throws -> URL {
        guard text.utf8.count <= 4096, let url = URL(string: text),
            url.scheme?.lowercased() == "https", url.host?.isEmpty == false,
            url.user == nil, url.password == nil, url.fragment == nil
        else { throw CatalogError.address }
        return url
    }

    static func fetch(_ location: String, name: String, id: UUID) async throws -> Feed {
        let url = try address(location)
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        let session = URLSession(configuration: config, delegate: RedirectGuard(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            let (bytes, response) = try await session.bytes(from: url)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                throw CatalogError.fetch
            }
            guard response.expectedContentLength <= Int64(limit) else { throw CatalogError.limit }
            var data = Data()
            for try await byte in bytes {
                guard data.count < limit else { throw CatalogError.limit }
                data.append(byte)
            }
            try Task.checkCancellation()
            let parsed = try parse(data)
            return Feed(
                id: id, name: name.isEmpty ? (url.host ?? "订阅") : String(name.prefix(64)),
                location: location, skipped: parsed.skipped, nodes: parsed.nodes)
        } catch let error as CatalogError { throw error } catch { throw CatalogError.fetch }
    }

    static func parse(_ data: Data) throws -> (nodes: [Node], skipped: Int) {
        guard data.count <= limit else { throw CatalogError.limit }
        guard var raw = String(data: data, encoding: .utf8) else { throw CatalogError.invalid }
        raw = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !raw.contains("://"), !raw.hasPrefix("{"), !raw.hasPrefix("["),
            let unpacked = base64(raw)
        {
            raw = unpacked
        }
        var nodes: [Node] = []
        var skipped = 0
        func accept(_ node: Node?) throws {
            guard let node, node.profile.secret.utf8.count <= 2048,
                (try? node.profile.proxy(index: 0)) != nil
            else {
                skipped += 1
                return
            }
            if nodes.contains(where: { $0.profile == node.profile }) {
                skipped += 1
                return
            }
            guard nodes.count < 512 else { throw CatalogError.limit }
            nodes.append(node)
        }
        if let json = try? JSONSerialization.jsonObject(with: Data(raw.utf8)),
            let rows = (json as? [String: Any])?["proxies"] as? [Any] ?? json as? [Any]
        {
            for row in rows { try accept((row as? [String: Any]).flatMap(mapping)) }
        } else if try !FlatProxyList.read(raw, accept: { try accept($0.flatMap(mapping)) }) {
            for line in raw.split(whereSeparator: \.isNewline) {
                let text = line.trimmingCharacters(in: .whitespaces)
                if text.isEmpty || text.hasPrefix("#") { continue }
                try accept(uri(text))
            }
        }
        guard !nodes.isEmpty else { throw CatalogError.invalid }
        return (nodes, skipped)
    }

    private static func base64(_ text: String) -> String? {
        var value = text.filter { !$0.isWhitespace }.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        value += String(repeating: "=", count: (4 - value.utf8.count % 4) % 4)
        return Data(base64Encoded: value).flatMap { String(data: $0, encoding: .utf8) }
    }

    // Reject unsupported transports rather than quietly stripping TLS or plugins.
    private static func mapping(_ row: [String: Any]) -> Node? {
        func field(_ key: String) -> String {
            guard let v = row[key] else { return "" }
            return String(describing: v)
        }
        let supported: Set<String> = [
            "name", "type", "server", "port", "username", "password", "cipher", "uuid", "network", "net",
            "tls", "plugin", "flow", "alterId", "aid", "udp", "tfo", "mptcp", "skip-cert-verify",
            "v", "ps", "add", "id", "scy", "path", "host", "sni", "alpn", "fp", "remark",
        ]
        guard Set(row.keys).isSubset(of: supported), let kind = ProtocolKind(rawValue: field("type")),
            ["", "tcp"].contains(field("network")), ["", "tcp"].contains(field("net")),
            ["", "false", "0", "none"].contains(field("tls").lowercased()),
            ["", "none"].contains(field("plugin")), field("flow").isEmpty,
            !["false", "0"].contains(field("udp").lowercased())
        else { return nil }
        var p = Profile()
        p.kind = kind
        p.server = field("server")
        p.port = field("port")
        p.username = field("username")
        guard let secret = row[kind == .vmess ? "uuid" : "password"] as? String ?? (kind == .socks ? "" : nil)
        else { return nil }
        p.secret = secret
        if kind == .shadowsocks { p.cipher = field("cipher") }
        if kind == .vmess {
            guard ["", "0"].contains(field("alterId")), ["", "0"].contains(field("aid")),
                ["", "auto", "aes-128-gcm"].contains(field("cipher"))
            else { return nil }
        }
        let name = field("name").trimmingCharacters(in: .whitespacesAndNewlines)
        return Node(label: name.isEmpty ? p.server : String(name.prefix(80)), profile: p)
    }

    private static func uri(_ text: String) -> Node? {
        guard text.utf8.count <= 8192, let delimiter = text.range(of: "://") else { return nil }
        let scheme = String(text[..<delimiter.lowerBound]).lowercased()
        let parts = text[delimiter.upperBound...].split(
            separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = parts.first else { return nil }
        var body = String(first)
        let label = parts.count == 2 ? String(parts[1]).removingPercentEncoding ?? "" : ""
        if scheme == "vmess" {
            guard let value = base64(body),
                var row = try? JSONSerialization.jsonObject(with: Data(value.utf8)) as? [String: Any],
                ["", "none"].contains(row["type"] as? String ?? "")
            else { return nil }
            row["type"] = "vmess"
            row["name"] = row["ps"] ?? label
            row["uuid"] = row["id"]
            row["server"] = row["add"]
            row["cipher"] = row["scy"]
            return mapping(row)
        }
        guard ["ss", "socks", "socks5"].contains(scheme), !body.contains("?") else { return nil }
        if !body.contains("@"), let decoded = base64(body), decoded.contains("@") { body = decoded }
        var auth = ""
        if let at = body.lastIndex(of: "@") {
            guard let decodedAuth = String(body[..<at]).removingPercentEncoding, !decodedAuth.isEmpty else {
                return nil
            }
            auth = decodedAuth
            body = String(body[body.index(after: at)...])
            if !auth.contains(":"), let decoded = base64(auth) { auth = decoded }
        }
        guard let endpoint = URLComponents(string: "https://" + body), let host = endpoint.host,
            let port = endpoint.port,
            endpoint.query == nil, endpoint.fragment == nil, endpoint.user == nil,
            ["", "/"].contains(endpoint.path)
        else { return nil }
        var row: [String: Any] = [
            "name": label, "type": scheme == "ss" ? "ss" : "socks5",
            "server": host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")), "port": port,
        ]
        if !auth.isEmpty {
            let credentials = auth.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard credentials.count == 2 else { return nil }
            row[scheme == "ss" ? "cipher" : "username"] = String(credentials[0])
            row["password"] = String(credentials[1])
        }
        return mapping(row)
    }
}
