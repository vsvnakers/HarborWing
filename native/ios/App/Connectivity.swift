import Foundation
import NetworkExtension

enum Connectivity {
    // Take the samples in the app, so the request uses the system routing table
    // instead of originating inside the Network Extension.
    static func probe(_ url: URL, session: NETunnelProviderSession) async throws -> String {
        guard url.scheme?.lowercased() == "https", url.host?.isEmpty == false,
            url.user == nil, url.password == nil, url.query == nil, url.fragment == nil
        else { throw ProbeError.address }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForResource = 12
        let client = URLSession(configuration: config, delegate: RedirectGuard(), delegateQueue: nil)
        defer { client.invalidateAndCancel() }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        let before = try await sample(session)
        let clock = ContinuousClock()
        let start = clock.now
        let (_, response) = try await client.data(for: request)
        let elapsed = (clock.now - start).components
        guard let http = response as? HTTPURLResponse else { throw ProbeError.failed }
        let after = try await sample(session)
        let ms = elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000
        let delta = after.totalConnections - before.totalConnections
        let evidence = delta > 0 ? "检测期间隧道新增 \(delta) 条连接" : "未观察到隧道新增连接"
        return "HTTP \(http.statusCode) · \(ms) ms\n\(evidence)"
    }

    private static func sample(_ session: NETunnelProviderSession) async throws -> Traffic {
        guard session.status == .connected else { throw ProbeError.failed }
        return try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(Data("metrics".utf8)) { response in
                    guard let response, let metrics = try? JSONDecoder().decode(Traffic.self, from: response)
                    else {
                        continuation.resume(throwing: ProbeError.failed)
                        return
                    }
                    continuation.resume(returning: metrics)
                }
            } catch { continuation.resume(throwing: ProbeError.failed) }
        }
    }

    enum ProbeError: Error { case address, failed }
}
