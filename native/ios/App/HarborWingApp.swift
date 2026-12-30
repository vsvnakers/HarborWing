import NetworkExtension
import SwiftUI

@main struct HarborWingApp: App {
    var body: some Scene {
        WindowGroup { Dashboard().tint(.teal) }
    }
}

private struct Dashboard: View {
    @StateObject private var model = TunnelModel()
    @State private var editing = false
    @State private var address = "https://github.com/"
    @State private var report = ""
    @State private var probing = false
    @Environment(\.scenePhase) private var phase

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    HStack(spacing: 10) {
                        Image("harbor").resizable().frame(width: 40, height: 40)
                        Text("港翼").font(.title2.bold())
                        Spacer()
                        Text("HarborWing Core").font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                    }
                    VStack(spacing: 20) {
                        Button {
                            if model.configured || !model.stopped {
                                Task { await model.toggle() }
                            } else {
                                editing = true
                            }
                        } label: {
                            ZStack {
                                Circle().stroke(.white.opacity(0.16), lineWidth: 1).padding(-13)
                                Circle().fill(.white.opacity(0.09))
                                Circle().stroke(model.stopped ? .white.opacity(0.45) : .mint, lineWidth: 3)
                                if model.busy || model.status == .connecting || model.status == .disconnecting
                                {
                                    ProgressView().tint(.white).scaleEffect(1.6)
                                } else {
                                    Image(systemName: (model.configured || !model.stopped) ? "power" : "plus")
                                        .font(.system(size: 45, weight: .medium))
                                }
                            }.frame(width: 115, height: 115).padding(14)
                        }
                        .disabled(model.busy || model.updating != nil || model.status == .disconnecting)
                        .accessibilityLabel(action)
                        VStack(spacing: 6) {
                            Text((model.configured || !model.stopped) ? model.statusText : "选择节点或策略组").font(
                                .title2.bold())
                            Text((model.configured || !model.stopped) ? action : "配置服务器后即可连接")
                                .foregroundStyle(.white.opacity(0.8))
                        }
                        Divider().overlay(.white.opacity(0.25))
                        HStack {
                            traffic("上传", "arrow.up.right", model.traffic.uploadTotal)
                            traffic("下载", "arrow.down.left", model.traffic.downloadTotal)
                        }
                    }
                    .foregroundStyle(.white).padding(26).padding(.top, 10)
                    .background(
                        LinearGradient(
                            colors: [
                                Color(red: 0.04, green: 0.17, blue: 0.25),
                                Color(red: 0.025, green: 0.39, blue: 0.40),
                            ], startPoint: .topLeading, endPoint: .bottomTrailing),
                        in: RoundedRectangle(cornerRadius: 30, style: .continuous))
                    if let error = model.error {
                        Label(error, systemImage: "exclamationmark.triangle").font(.callout).foregroundStyle(
                            .red)
                    }
                    Button {
                        editing = true
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "server.rack").font(.title2).foregroundStyle(.teal)
                            VStack(alignment: .leading, spacing: 5) {
                                Text(model.title).font(.headline).lineLimit(1)
                                Text(model.subtitle)
                                    .font(.footnote).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: model.stopped ? "chevron.right" : "lock").foregroundStyle(
                                .secondary)
                        }.padding(18).background(.background, in: RoundedRectangle(cornerRadius: 20))
                    }.buttonStyle(.plain).disabled(!model.stopped || model.busy)
                    if !model.stopped {
                        VStack(spacing: 14) {
                            LabeledContent(
                                "TCP / UDP 连接",
                                value: "\(model.traffic.activeTcp) / \(model.traffic.activeUdp)")
                            LabeledContent("备用节点恢复", value: String(model.traffic.fallbackRecovered))
                            LabeledContent("拨号失败", value: String(model.traffic.failedDials))
                            LabeledContent("入站队列丢包", value: String(model.traffic.packetInputDrops))
                        }.monospacedDigit().padding(20).background(
                            .background, in: RoundedRectangle(cornerRadius: 20))
                    }
                    if model.status == .connected {
                        DisclosureGroup("联网检测") {
                            VStack(alignment: .leading, spacing: 10) {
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
                                    .font(.footnote).foregroundStyle(.secondary)
                            }.padding(.top, 10)
                        }.padding(18).background(.background, in: RoundedRectangle(cornerRadius: 20))
                            .onDisappear { report = "" }
                    }
                    Text("启用后，系统交给隧道的流量会通过所选节点转发，直连列表中的域名除外。")
                        .font(.footnote).foregroundStyle(.secondary)
                }.frame(maxWidth: 540).padding(20).frame(maxWidth: .infinity)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .sheet(isPresented: $editing) { CatalogView(model: model) }
            .task { await model.load() }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
                model.refresh()
            }
            .task(id: phase) {
                guard phase == .active else { return }
                while !Task.isCancelled {
                    model.refresh()
                    model.updateTraffic()
                    do { try await Task.sleep(for: .seconds(2)) } catch { return }
                }
            }
        }
    }

    private var action: String {
        if !model.configured && model.stopped { return "添加节点" }
        return model.stopped ? "轻触连接" : "轻触断开"
    }

    private func traffic(_ title: String, _ icon: String, _ value: Int64) -> some View {
        VStack(spacing: 6) {
            Label(title, systemImage: icon).font(.caption).foregroundStyle(.mint)
            Text(ByteCountFormatter.string(fromByteCount: value, countStyle: .file)).font(
                .headline.monospacedDigit())
        }.frame(maxWidth: .infinity)
    }
}

struct ProfileEditor: View {
    var editingID: UUID? = nil
    @ObservedObject var model: TunnelModel
    @State var draft: Profile
    @State private var error: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("服务器") {
                    Picker("协议", selection: $draft.kind) {
                        ForEach(ProtocolKind.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.onChange(of: draft.kind) { _, _ in
                        draft.secret = ""
                        draft.username = ""
                    }
                    TextField("域名或 IP 地址", text: $draft.server).keyboardType(.URL)
                    TextField("端口", text: $draft.port).keyboardType(.numberPad)
                }
                Section {
                    if draft.kind == .shadowsocks {
                        Picker("加密方式", selection: $draft.cipher) {
                            ForEach(Profile.ciphers, id: \.self) { Text($0).tag($0) }
                        }
                    }
                    if draft.kind == .socks { TextField("用户名（可选）", text: $draft.username) }
                    SecureField(draft.kind == .vmess ? "UUID" : "密码", text: $draft.secret)
                        .privacySensitive()
                } header: {
                    Text("认证")
                } footer: {
                    Text(
                        draft.kind == .vmess
                            ? "支持 VMess AEAD / TCP，无 TLS。"
                            : draft.kind == .socks ? "SOCKS5 本身不加密，仅在可信网络使用。" : "节点信息保存在本机钥匙串。")
                }
                Section {
                    TextField("example.org", text: $draft.bypass, axis: .vertical).lineLimit(2...5)
                } header: {
                    Text("直连域名（可选）")
                } footer: {
                    Text("用逗号或换行分隔。域名及其子域名将绕过代理。")
                }
                if let error { Text(error).foregroundStyle(.red) }
            }.textInputAutocapitalization(.never).autocorrectionDisabled()
                .navigationTitle("节点与分流").navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("保存") {
                            do {
                                try model.change { try $0.save(draft, editing: editingID) }
                                dismiss()
                            } catch { self.error = error.localizedDescription }
                        }
                    }
                }
        }
    }
}
