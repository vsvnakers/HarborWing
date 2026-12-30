import NetworkExtension
import SwiftUI

extension View {
    func panel() -> some View {
        self.padding(17).frame(maxWidth: .infinity, alignment: .leading)
            .background(Ink.paper, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(Ink.line))
            .shadow(color: Color.black.opacity(0.035), radius: 7, y: 3)
    }
}

struct Overview: View {
    @ObservedObject var model: TunnelModel
    @Binding var page: Page
    let wide: Bool

    var body: some View {
        let layout = wide ? AnyLayout(HStackLayout(spacing: 16)) : AnyLayout(VStackLayout(spacing: 14))
        ScrollView {
            VStack(spacing: 14) {
                layout {
                    hero
                    if wide { quick.frame(width: 268) }
                }
                if let error = model.error {
                    Label(error, systemImage: "exclamationmark.triangle").font(.callout)
                        .foregroundStyle(.red).panel()
                }
                if !wide { quick }
                layout {
                    TrafficPanel(history: model.history)
                    Summary(model: model) { page = .traffic }.frame(width: wide ? 268 : nil)
                }
                VStack(alignment: .leading, spacing: 12) {
                    Text("最近活动").font(.headline)
                    if model.events.isEmpty {
                        Text("本次运行暂无活动").font(.subheadline).foregroundStyle(Ink.sub)
                    }
                    ForEach(model.events) { event in
                        HStack(spacing: 10) {
                            Text(event.time, format: .dateTime.hour().minute().second())
                                .monospacedDigit().foregroundStyle(Ink.sub)
                            Text("信息").foregroundStyle(Ink.teal)
                                .padding(.horizontal, 8).padding(.vertical, 4).background(
                                    Ink.tint, in: Capsule())
                            Text(event.text).font(.subheadline)
                        }.font(.caption)
                    }
                }.panel()
                #if targetEnvironment(macCatalyst)
                    Text("本地预览 · 不会启动 VPN，退出应用后清空配置。").font(.footnote).foregroundStyle(Ink.sub)
                #endif
            }
            .padding(.horizontal, 16).padding(.top, 4).padding(.bottom, 18)
            .frame(maxWidth: 1140)
        }
        .foregroundStyle(Ink.text)
    }

    private var locked: Bool { model.busy || model.updating != nil || model.status == .disconnecting }
    private var online: Bool { model.status == .connected }

    private func toggle() {
        if model.stopped && !model.configured { page = .nodes } else { Task { await model.toggle() } }
    }

    private var hero: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 6) {
                    Circle().fill(online ? Ink.hex(0x34d399) : Ink.sub).frame(width: 7, height: 7)
                    Text(online ? "转发已开启" : model.stopped ? "转发已关闭" : model.statusText)
                    if online, let date = model.connectedSince {
                        Text(date, style: .timer).monospacedDigit().fixedSize()
                    } else {
                        Text("· Rust")
                    }
                }
                .font(.caption.weight(.medium)).lineLimit(1).minimumScaleFactor(0.7)
                .padding(.horizontal, 10).padding(.vertical, 6)
                .background(online ? .white.opacity(0.12) : Ink.sub.opacity(0.1), in: Capsule())
                VStack(alignment: .leading, spacing: 5) {
                    Text(model.configured ? model.title : "选择代理节点")
                        .font(.title3.bold()).lineLimit(2).minimumScaleFactor(0.8)
                    Text(model.configured ? model.subtitle : "HarborWing Core · TUN")
                        .font(.caption).lineLimit(2).opacity(0.82)
                }
                HStack(spacing: 7) {
                    shortcut(.nodes, model.configured ? "切换" : "节点", "arrow.left.arrow.right")
                    if online {
                        shortcut(.traffic, "检测", "waveform.path.ecg")
                    } else {
                        shortcut(.feeds, "订阅", "icloud.and.arrow.down")
                    }
                }
            }
            Spacer(minLength: 0)
            Button(action: toggle) {
                VStack(spacing: 5) {
                    if locked || model.status == .connecting {
                        ProgressView()
                    } else {
                        Image(systemName: "power").font(.system(size: 24, weight: .medium))
                    }
                    Text(model.stopped ? (model.configured ? "启动" : "配置") : "断开")
                        .font(.caption2.bold())
                }
                .foregroundStyle(online ? Ink.hex(0x047857) : Ink.sub)
                .frame(width: 76, height: 76)
                .background(online ? .white : Ink.paper, in: Circle())
                .overlay(Circle().stroke(online ? Ink.hex(0x34d399) : Ink.line, lineWidth: 2))
                .padding(6).background((online ? Ink.green : Ink.sub).opacity(0.16), in: Circle())
                .shadow(color: .black.opacity(0.09), radius: 6, y: 3)
            }.buttonStyle(.plain).disabled(locked)
        }
        .padding(18).frame(maxWidth: .infinity, minHeight: wide ? 196 : 172)
        .foregroundStyle(online ? .white : Ink.text)
        .background(WaveBackdrop(online: online))
        .clipShape(RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(online ? Ink.green.opacity(0.25) : Ink.line))
    }

    private func shortcut(_ destination: Page, _ name: String, _ icon: String) -> some View {
        Button {
            page = destination
        } label: {
            HStack(spacing: 4) {
                Image(systemName: icon)
                Text(name)
            }.font(.caption.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.8)
                .padding(.horizontal, 8).frame(minHeight: 34)
                .background(
                    online ? Color.white.opacity(0.12) : Ink.paper.opacity(0.8),
                    in: RoundedRectangle(cornerRadius: 9)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 9).stroke(online ? Color.white.opacity(0.25) : Ink.line)
                )
                .frame(minHeight: 44).contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    private var quick: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("快速设置").font(.headline)
            Toggle(isOn: Binding(get: { !model.stopped }, set: { _ in toggle() })) {
                Label("TUN 模式", systemImage: "shield.lefthalf.filled")
            }.tint(Ink.green).disabled(locked || (!model.configured && model.stopped))
                .frame(minHeight: 40)
            Divider()
            if let group = model.catalog.group {
                Toggle(
                    isOn: Binding(
                        get: { group.failover },
                        set: { value in
                            var updated = group
                            updated.failover = value
                            do { try model.change { try $0.save(updated) } } catch {
                                model.error = error.localizedDescription
                            }
                        })
                ) {
                    Label("故障转移", systemImage: "cellularbars")
                }.disabled(!model.stopped || locked).tint(Ink.green).frame(minHeight: 44)
            } else {
                Button {
                    page = .nodes
                } label: {
                    HStack {
                        Label("分流策略组", systemImage: "square.stack.3d.up")
                        Spacer()
                        Text("选择").foregroundStyle(Ink.teal)
                        Image(systemName: "chevron.right").font(.caption).foregroundStyle(Ink.sub)
                    }.frame(minHeight: 44).contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
        }.font(.subheadline).frame(minHeight: wide ? 162 : nil).panel()
    }
}

private struct WaveBackdrop: View {
    let online: Bool

    var body: some View {
        LinearGradient(
            colors: online
                ? [Ink.pair(0x0a2239, 0x07192b), Ink.pair(0x0d4f5c, 0x0c3847), Ink.pair(0x0f766e, 0x0d5c55)]
                : [Ink.pair(0xf1f5f9, 0x131d31), Ink.pair(0xe2e8f0, 0x1a2740)],
            startPoint: .topLeading, endPoint: .bottomTrailing
        )
        .overlay {
            Canvas { context, size in
                // Match the desktop SVG's 600 × 220 viewBox.
                context.scaleBy(x: size.width / 600, y: size.height / 220)
                for index in 0..<18 {
                    let i = CGFloat(index)
                    var wave = Path()
                    wave.move(to: CGPoint(x: -10, y: 225 + i * 5))
                    wave.addCurve(
                        to: CGPoint(x: 380, y: 136 + i * 4),
                        control1: CGPoint(x: 150, y: 148 + i * 3),
                        control2: CGPoint(x: 240, y: 300 - i * 6))
                    wave.addCurve(
                        to: CGPoint(x: 630, y: 48 + i * 5),
                        control1: CGPoint(x: 520, y: -28 + i * 14),
                        control2: CGPoint(x: 555, y: 30 - i * 5))
                    context.stroke(wave, with: .color((online ? Color.white : Ink.sub).opacity(0.12)))
                }
            }
        }.allowsHitTesting(false)
    }
}
