import Foundation

enum ProtocolKind: String, CaseIterable, Codable {
    case shadowsocks = "ss"
    case socks = "socks5"
    case vmess
    var title: String {
        switch self {
        case .shadowsocks: return "Shadowsocks"
        case .socks: return "SOCKS5"
        case .vmess: return "VMess"
        }
    }
}

enum ProfileError: String, LocalizedError {
    case invalidHost = "请输入有效的服务器域名或 IP 地址"
    case invalidPort = "端口范围为 1 到 65535"
    case password = "请填写节点密码"
    case uuid = "请填写有效的 UUID"
    case cipher = "不支持此加密方式"
    case rules = "直连域名列表格式有误"
    case missing = "请先配置节点"
    case keychain = "无法访问共享钥匙串，请检查签名和权限"
    case engine = "内核无法载入当前节点配置"
    case disconnected = "内核数据通道已关闭"
    var errorDescription: String? { rawValue }
}

struct Profile: Codable, Equatable {
    static let ciphers = ["aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"]
    static let mtu = 1400
    var kind = ProtocolKind.shadowsocks
    var server = ""
    var port = "8388"
    var username = ""
    var secret = ""
    var cipher = ciphers[0]
    var bypass = ""

    private func domain(_ name: String) -> Bool {
        !name.isEmpty && name.utf8.count <= 253
            && name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
                (1...63).contains(label.count) && label.first != "-" && label.last != "-"
                    && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
            }
    }

    func proxy(index: Int) throws -> [String: Any] {
        var v6 = in6_addr()
        guard domain(server) || inet_pton(AF_INET6, server, &v6) == 1 else { throw ProfileError.invalidHost }
        guard secret.utf8.count <= 2048, bypass.utf8.count <= 65536 else { throw CatalogError.limit }
        guard let p = UInt16(port), p > 0 else { throw ProfileError.invalidPort }
        var node: [String: Any] = [
            "name": "N\(index)", "type": kind.rawValue, "server": server, "port": Int(p), "udp": true,
        ]
        switch kind {
        case .shadowsocks:
            guard Self.ciphers.contains(cipher) else { throw ProfileError.cipher }
            guard !secret.isEmpty else { throw ProfileError.password }
            node["cipher"] = cipher
            node["password"] = secret
        case .socks:
            guard username.isEmpty == secret.isEmpty, username.utf8.count <= 255, secret.utf8.count <= 255
            else { throw ProfileError.password }
            node["username"] = username
            node["password"] = secret
        case .vmess:
            guard let id = UUID(uuidString: secret) else { throw ProfileError.uuid }
            node["uuid"] = id.uuidString.lowercased()
            node["cipher"] = "aes-128-gcm"
            node["network"] = "tcp"
        }
        return node
    }

    func configuration(backups: [Profile] = []) throws -> Data {
        let nodes = try ([self] + backups).enumerated().map { try $0.element.proxy(index: $0.offset) }
        let names = bypass.lowercased().split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(
            String.init)
        guard names.count <= 256, names.allSatisfy(domain) else { throw ProfileError.rules }
        let rules = names.map { "DOMAIN-SUFFIX,\($0),DIRECT" } + ["MATCH,N0"]
        let json: [String: Any] = [
            "proxies": nodes, "rules": rules, "fallback": !backups.isEmpty,
            "tun": ["enable": true, "mtu": Self.mtu, "auto-route": false, "dns-hijack": true],
            "dns": ["enable": true, "enhanced-mode": "fake-ip", "ipv6": false],
        ]
        return try JSONSerialization.data(withJSONObject: json)
    }
}
