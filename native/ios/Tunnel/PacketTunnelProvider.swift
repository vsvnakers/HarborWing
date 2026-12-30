import Foundation
import Network
import NetworkExtension

// Only the serial control queue mutates session state. The reader retains the
// handle until its last bounded receive returns, even if stop races that read.
private final class Session {
    let handle: OpaquePointer
    init(_ data: Data) throws {
        guard let value = data.withUnsafeBytes({ hw_start($0.bindMemory(to: UInt8.self).baseAddress, $0.count) })
        else { throw ProfileError.engine }
        handle = value
    }
    deinit { hw_stop(handle) }

    func metrics() -> Data? {
        var buffer = [UInt8](repeating: 0, count: 8192)
        let n = buffer.withUnsafeMutableBufferPointer { hw_metrics(handle, $0.baseAddress, $0.count) }
        return n > 0 ? Data(buffer.prefix(Int(n))) : nil
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let control = DispatchQueue(label: "dev.harborwing.control")
    private let reader = DispatchQueue(label: "dev.harborwing.output", qos: .userInitiated)
    private var session: Session?
    private var monitor: NWPathMonitor?
    private var pending: ((Error?) -> Void)?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        control.async {
            guard self.session == nil else { completionHandler(ProfileError.engine); return }
            do {
                guard let profile = try Vault.read() else { throw ProfileError.missing }
                let engine = try Session(profile.configuration())
                self.session = engine
                self.pending = completionHandler
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "172.19.0.1")
                let ipv4 = NEIPv4Settings(addresses: ["172.19.0.2"], subnetMasks: ["255.255.255.252"])
                ipv4.includedRoutes = [.default()]
                let ipv6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::2"], networkPrefixLengths: [126])
                ipv6.includedRoutes = [.default()]
                settings.ipv4Settings = ipv4
                settings.ipv6Settings = ipv6
                settings.mtu = NSNumber(value: Profile.mtu)
                let dns = NEDNSSettings(servers: ["172.19.0.1"])
                dns.matchDomains = [""]
                settings.dnsSettings = dns
                self.setTunnelNetworkSettings(settings) { [weak engine] error in
                    self.control.async {
                        guard let engine, self.session === engine else { return }
                        let done = self.pending
                        self.pending = nil
                        if let error {
                            self.session = nil
                            done?(error)
                            return
                        }
                        let monitor = NWPathMonitor()
                        monitor.pathUpdateHandler = { [weak engine] _ in
                            if let engine { hw_network_changed(engine.handle) }
                        }
                        self.monitor = monitor
                        monitor.start(queue: self.control)
                        self.readInput(engine)
                        self.readOutput(engine)
                        done?(nil)
                    }
                }
            } catch { completionHandler(error) }
        }
    }

    private func readInput(_ engine: Session) {
        packetFlow.readPackets { [weak self, weak engine] packets, _ in
            guard let self, let engine else { return }
            self.control.async {
                guard self.session === engine else { return }
                for packet in packets {
                    packet.withUnsafeBytes { bytes in
                        _ = hw_send(engine.handle, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
                    }
                }
                self.readInput(engine)
            }
        }
    }

    private func readOutput(_ engine: Session) {
        reader.async {
            var buffer = [UInt8](repeating: 0, count: 65575)
            while true {
                let n = buffer.withUnsafeMutableBufferPointer {
                    hw_receive(engine.handle, $0.baseAddress, $0.count, 250)
                }
                let keepReading = self.control.sync { () -> Bool in
                    guard self.session === engine else { return false }
                    if n == 0 { return true }
                    if n > 0 {
                        let family = buffer[0] >> 4 == 6 ? AF_INET6 : AF_INET
                        if self.packetFlow.writePackets([Data(buffer.prefix(Int(n)))],
                                                       withProtocols: [NSNumber(value: family)]) { return true }
                    }
                    self.monitor?.cancel()
                    self.session = nil
                    self.cancelTunnelWithError(ProfileError.disconnected)
                    return false
                }
                if !keepReading { return }
            }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        control.async {
            completionHandler?(messageData == Data("metrics".utf8) ? self.session?.metrics() : nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        control.async {
            self.monitor?.cancel()
            self.monitor = nil
            self.session = nil
            self.pending?(ProfileError.disconnected)
            self.pending = nil
            self.reader.async { completionHandler() }
        }
    }
}
