import Foundation

struct Traffic: Decodable {
    var uploadTotal: Int64 = 0
    var downloadTotal: Int64 = 0
    var totalConnections = 0
    var activeTcp = 0
    var activeUdp = 0
    var packetInputDrops = 0
    var failedDials = 0
    var fallbackRecovered = 0
}

struct TrafficHistory {
    struct Rate {
        let time: TimeInterval
        let download: Double
        let upload: Double
    }

    private(set) var totals = Traffic()
    private(set) var rates: [Rate] = []
    private var previousTime: TimeInterval?

    mutating func record(_ sample: Traffic, at time: TimeInterval) {
        if let previousTime, time <= previousTime { return }
        defer {
            previousTime = time
            totals = sample
        }
        // Don't average across a suspended app or a restarted tunnel.
        guard let previousTime, time - previousTime <= 6,
            sample.downloadTotal >= totals.downloadTotal, sample.uploadTotal >= totals.uploadTotal
        else {
            rates.removeAll()
            return
        }
        let elapsed = time - previousTime
        rates.removeAll { time - $0.time > 60 }
        rates.append(
            Rate(
                time: time,
                download: Double(sample.downloadTotal - totals.downloadTotal) / elapsed,
                upload: Double(sample.uploadTotal - totals.uploadTotal) / elapsed))
    }
}
