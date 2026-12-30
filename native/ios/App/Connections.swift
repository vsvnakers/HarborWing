import NetworkExtension
import SwiftUI

private func amount(_ value: Double) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"]
    var number = value
    var index = 0
    while number >= 1024 && index < units.count - 1 {
        number /= 1024
        index += 1
    }
    return number.formatted(.number.precision(.fractionLength(0...1))) + " " + units[index]
}

struct TrafficPanel: View {
    let history: TrafficHistory

    var body: some View {
        VStack(spacing: 14) {
            HStack {
                Text("实时流量").font(.headline)
                Spacer()
                Text("最近 60 秒").font(.caption).foregroundStyle(Ink.sub)
            }
            HStack {
                rate("下载", "arrow.down", Ink.teal, history.rates.last?.download ?? 0)
                rate("上传", "arrow.up", Ink.aqua, history.rates.last?.upload ?? 0)
            }
            plot.accessibilityHidden(true)
        }.panel()
    }

    private func rate(_ name: String, _ icon: String, _ color: Color, _ speed: Double) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: icon).foregroundStyle(color)
                Text(name).foregroundStyle(Ink.sub)
            }.font(.caption)
            Text(amount(speed) + "/s").font(.title3.bold().monospacedDigit())
                .lineLimit(1).minimumScaleFactor(0.65)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private var plot: some View {
        let rates = history.rates
        let peak = max(1, rates.reduce(0) { max($0, $1.download, $1.upload) })
        return VStack(spacing: 6) {
            Canvas { context, size in
                let w = size.width
                let h = size.height - 4
                for y in [0, h / 2, h] {
                    var line = Path()
                    line.move(to: CGPoint(x: 0, y: y))
                    line.addLine(to: CGPoint(x: w, y: y))
                    context.stroke(
                        line, with: .color(Ink.line), style: StrokeStyle(lineWidth: 1, dash: [4, 4]))
                }
                for key in [\TrafficHistory.Rate.download, \TrafficHistory.Rate.upload] {
                    let color = key == \TrafficHistory.Rate.download ? Ink.teal : Ink.aqua
                    var path = Path()
                    let end = rates.last?.time ?? 0
                    let startX = rates.first.map { w * (1 - (end - $0.time) / 60) } ?? 0
                    path.move(to: CGPoint(x: startX, y: h))
                    for rate in rates {
                        let point = CGPoint(
                            x: w * (1 - (end - rate.time) / 60),
                            y: h * (1 - rate[keyPath: key] / peak))
                        path.addLine(to: point)
                    }
                    if rates.isEmpty { path.addLine(to: CGPoint(x: w, y: h)) }
                    context.stroke(path, with: .color(color), lineWidth: 1.6)
                    path.addLine(to: CGPoint(x: w, y: h))
                    path.closeSubpath()
                    context.fill(
                        path,
                        with: .linearGradient(
                            Gradient(colors: [color.opacity(0.22), color.opacity(0.02)]),
                            startPoint: .zero, endPoint: CGPoint(x: 0, y: h)))
                }
            }.frame(height: 80)
            HStack {
                Text("-60s")
                Spacer()
                Text("-45s")
                Spacer()
                Text("-30s")
                Spacer()
                Text("-15s")
                Spacer()
                Text("现在")
            }.font(.caption2).foregroundStyle(Ink.sub)
        }
    }
}

struct Summary: View {
    @ObservedObject var model: TunnelModel
    var details: (() -> Void)? = nil

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                Text("连接概况").font(.headline)
                Spacer()
                if let details {
                    Button("详情 ↗", action: details).font(.subheadline).foregroundStyle(Ink.teal)
                }
            }
            let sample = model.traffic
            row("活跃连接", "waveform.path.ecg", String(sample.activeTcp + sample.activeUdp))
            Divider()
            row("累计下载", "arrow.down", amount(Double(sample.downloadTotal)))
            Divider()
            row("累计上传", "arrow.up", amount(Double(sample.uploadTotal)))
            Divider()
            row("可选节点", "globe", String(model.catalog.nodes.count))
            if details == nil {
                Divider()
                row(
                    "TCP / UDP 连接", "point.3.connected.trianglepath.dotted",
                    "\(sample.activeTcp) / \(sample.activeUdp)")
                row("备用节点恢复", "arrow.triangle.2.circlepath", String(sample.fallbackRecovered))
                row("拨号失败", "exclamationmark.triangle", String(sample.failedDials))
                row("入站队列丢包", "tray", String(sample.packetInputDrops))
            }
        }.panel()
    }

    private func row(_ name: String, _ icon: String, _ value: String) -> some View {
        HStack {
            Image(systemName: icon).foregroundStyle(Ink.teal)
                .frame(width: 28, height: 28).background(Ink.tint, in: Circle())
            Text(name).foregroundStyle(Ink.sub)
            Spacer()
            Text(value).fontWeight(.semibold).monospacedDigit()
        }.font(.subheadline)
    }
}

struct Connections: View {
    @ObservedObject var model: TunnelModel
    @State private var address = "https://github.com/"
    @State private var report = ""
    @State private var probing = false

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                TrafficPanel(history: model.history)
                if model.status == .connected {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("联网检测").font(.headline)
                        TextField("HTTPS 地址", text: $address).keyboardType(.URL)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .textFieldStyle(.roundedBorder).disabled(probing)
                        Button(probing ? "检测中…" : "发送 HTTPS 请求") {
                            probing = true
                            report = ""
                            Task {
                                report = await model.probe(address)
                                probing = false
                            }
                        }.disabled(probing)
                        if !report.isEmpty { Text(report).monospacedDigit() }
                        Text("仅在点击后向上方地址发送 HEAD 请求。统计包含其他应用流量，不能单独证明出口位置。")
                            .font(.footnote).foregroundStyle(Ink.sub)
                    }.panel().onDisappear { report = "" }
                }
                Summary(model: model)
            }.padding(.horizontal, 16).padding(.vertical, 5).frame(maxWidth: 720)
        }.foregroundStyle(Ink.text)
    }
}
