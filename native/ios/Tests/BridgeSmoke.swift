// Standalone host test. Uses the same Profile and C header as the extension.
import Foundation

@main struct BridgeSmoke {
    static func main() throws {
        try subscriptions()
        var p = Profile()
        p.server = "127.0.0.1"
        p.secret = "loopback-fixture"
        p.bypass = "example.org, docs.example.com"
        for kind in ProtocolKind.allCases {
            p.kind = kind
            if kind == .socks { p.username = "test" }
            if kind == .vmess { p.secret = UUID().uuidString }
            try exchange(p.configuration())
        }
        p.bypass = "example.org,MATCH,REJECT\n*"
        precondition((try? p.configuration()) == nil)
        precondition(hw_start(nil, 0) == nil)
        print("PASS: Swift -> Rust -> TUN DNS -> Swift for three profiles")
    }

    static func exchange(_ config: Data) throws {
        let core = config.withUnsafeBytes { hw_start($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        guard let core else { throw ProfileError.engine }
        defer { hw_stop(core) }
        var wire: [UInt8] = [
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 172, 19, 0, 2, 172, 19, 0, 1,
            0xc0, 0x01, 0, 53, 0, 0, 0, 0,
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6,
        ]
        wire += "sample".utf8
        wire += [4] + Array("test".utf8) + [0, 0, 1, 0, 1]
        wire[3] = UInt8(wire.count)
        wire[25] = UInt8(wire.count - 20)
        var sum = 0
        for i in stride(from: 0, to: 20, by: 2) { sum += Int(wire[i]) * 256 + Int(wire[i + 1]) }
        while sum > 65535 { sum = (sum & 65535) + (sum >> 16) }
        wire[10] = UInt8(255 - (sum >> 8))
        wire[11] = UInt8(255 - (sum & 255))
        precondition(hw_send(core, wire, wire.count) == 1)
        var out = [UInt8](repeating: 0, count: 65575)
        let n = Int(hw_receive(core, &out, 65575, 1000))
        precondition(n > 44 && out[28] == 0x12 && out[29] == 0x34 && out[30] & 128 != 0)
        precondition(out[n - 4] == 198 && out[n - 3] == 18)
        hw_network_changed(core)
        let size = hw_metrics(core, &out, 65575)
        precondition(size > 0)
        let stats = try JSONSerialization.jsonObject(with: Data(out.prefix(Int(size)))) as? [String: Any]
        precondition(stats?["packetInputDrops"] as? Int == 0)
    }
}
