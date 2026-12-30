import SwiftUI

struct CatalogView: View {
    @ObservedObject var model: TunnelModel
    @Environment(\.dismiss) private var dismiss
    @State private var message: String?
    @State private var removeID: UUID?
    @State private var addManual = false
    @State private var edit: Node?
    @State private var group: PolicyGroup?
    @State private var addFeed = false
    @State private var bypass = ""
    @State private var search = ""

    private var nodes: [Node] { model.catalog.nodes }

    var body: some View {
        NavigationStack {
            List {
                if let message { Section { Text(message).font(.callout).foregroundStyle(.secondary) } }
                Section("订阅") {
                    ForEach(model.catalog.feeds) { feed in
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(feed.name).font(.headline)
                                Text("\(feed.nodes.count) 个节点 · 跳过 \(feed.skipped) 条")
                                Text(feed.updated, format: .dateTime.month().day().hour().minute())
                            }.font(.caption)
                            Spacer()
                            if model.updating == feed.id {
                                ProgressView()
                            } else {
                                Button {
                                    refresh(feed)
                                } label: {
                                    Image(systemName: "arrow.clockwise")
                                }.buttonStyle(.borderless).accessibilityLabel("刷新订阅")
                            }
                        }.swipeActions { delete(feed.id) }
                    }
                    Button {
                        addFeed = true
                    } label: {
                        Label("添加订阅", systemImage: "plus.circle")
                    }
                }
                Section("策略组") {
                    ForEach(model.catalog.groups) { item in
                        HStack {
                            choose(
                                item.id, item.name,
                                "\(item.failover ? "故障转移" : "手动选择") · \(item.members.count) 个节点")
                            Button {
                                group = item
                            } label: {
                                Image(systemName: "slider.horizontal.3")
                            }
                            .buttonStyle(.borderless).accessibilityLabel("编辑策略组")
                        }.swipeActions { delete(item.id) }
                    }
                    Button {
                        group = PolicyGroup()
                    } label: {
                        Label("创建策略组", systemImage: "rectangle.3.group")
                    }.disabled(nodes.count < 2)
                }
                Section("节点 · \(nodes.count)") {
                    Button {
                        addManual = true
                    } label: {
                        Label("手动添加节点", systemImage: "plus.circle")
                    }
                    ForEach(model.catalog.manual.filter(matches)) { item in
                        HStack {
                            choose(item.id, item.label, item.profile.kind.title)
                            Button {
                                edit = item
                            } label: {
                                Image(systemName: "pencil")
                            }
                            .buttonStyle(.borderless).accessibilityLabel("编辑节点")
                        }.swipeActions { delete(item.id) }
                    }
                    ForEach(model.catalog.feeds) { feed in
                        ForEach(feed.nodes.filter(matches)) { item in
                            choose(item.id, item.label, "\(item.profile.kind.title) · \(feed.name)")
                        }
                    }
                }
                Section("所有节点的直连域名") {
                    TextField("example.org，多个域名用英文逗号分隔", text: $bypass, axis: .vertical)
                        .lineLimit(2...5).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("保存分流") { commit { $0.bypass = bypass } }.disabled(!model.configured)
                }
            }
            .disabled(model.updating != nil || !model.stopped)
            .searchable(text: $search, prompt: "搜索节点")
            .navigationTitle("节点与订阅")
            .toolbar { Button("完成") { dismiss() }.disabled(model.updating != nil) }
            .onAppear { bypass = model.catalog.bypass }
            .onChange(of: model.catalog.bypass) { _, value in bypass = value }
            .interactiveDismissDisabled(model.updating != nil)
            .confirmationDialog(
                "删除后，引用这些节点的策略组也会移除。",
                isPresented: Binding(
                    get: { removeID != nil }, set: { if !$0 { removeID = nil } }), titleVisibility: .visible,
                presenting: removeID
            ) { id in
                Button("删除", role: .destructive) { commit { $0.remove(id) } }
            }
            .sheet(isPresented: $addFeed) { FeedEditor(model: model) }
            .sheet(isPresented: $addManual) {
                ProfileEditor(model: model, draft: Profile(bypass: model.catalog.bypass))
            }
            .sheet(item: $edit) { item in
                ProfileEditor(editingID: item.id, model: model, draft: draft(item))
            }
            .sheet(item: $group) { item in GroupEditor(model: model, draft: item) }
        }
    }

    private func draft(_ item: Node) -> Profile {
        var p = item.profile
        p.bypass = model.catalog.bypass
        return p
    }

    private func matches(_ node: Node) -> Bool {
        search.isEmpty || node.label.localizedCaseInsensitiveContains(search)
            || node.profile.server.localizedCaseInsensitiveContains(search)
    }

    private func choose(_ id: UUID, _ name: String, _ detail: String) -> some View {
        Button {
            commit { $0.selected = id }
        } label: {
            HStack {
                Image(systemName: model.catalog.selected == id ? "checkmark.circle.fill" : "circle")
                VStack(alignment: .leading, spacing: 3) {
                    Text(name).lineLimit(1).foregroundStyle(.primary)
                    Text(detail).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }.contentShape(Rectangle())
        }.buttonStyle(.borderless)
    }

    private func delete(_ id: UUID) -> some View {
        Button("删除", role: .destructive) { removeID = id }
    }

    private func commit(_ apply: (inout Catalog) throws -> Void) {
        do {
            try model.change(apply)
            message = nil
        } catch { message = error.localizedDescription }
    }

    private func refresh(_ feed: Feed) {
        Task {
            do {
                let count = model.catalog.groups.count
                let selected = model.catalog.selected
                try await model.update(location: feed.location, name: feed.name, id: feed.id)
                if selected != nil && model.catalog.selected == nil {
                    message = "所选节点或策略组已失效，请重新选择。"
                    return
                }
                message = count == model.catalog.groups.count ? "已刷新订阅" : "部分成员已失效，相关策略组已移除，请检查当前选择。"
            } catch { message = error.localizedDescription }
        }
    }
}

private struct FeedEditor: View {
    @ObservedObject var model: TunnelModel
    @Environment(\.dismiss) private var dismiss
    @State private var location = ""
    @State private var name = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("名称（可选）", text: $name)
                    SecureField("HTTPS 订阅地址", text: $location).keyboardType(.URL)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                } footer: {
                    Text("支持节点链接、Base64、JSON 和扁平 YAML 节点列表。仅导入兼容节点，不导入远程规则。请使用可信订阅。")
                }
                if let error { Text(error).foregroundStyle(.red) }
                Button {
                    Task {
                        do {
                            try await model.update(
                                location: location.trimmingCharacters(in: .whitespacesAndNewlines),
                                name: name.trimmingCharacters(in: .whitespacesAndNewlines))
                            dismiss()
                        } catch { self.error = error.localizedDescription }
                    }
                } label: {
                    if model.updating != nil { ProgressView() } else { Text("下载并导入") }
                }.disabled(location.isEmpty || model.updating != nil)
            }.navigationTitle("添加订阅").interactiveDismissDisabled(model.updating != nil)
                .toolbar { Button("取消") { dismiss() }.disabled(model.updating != nil) }
        }
    }
}

private struct GroupEditor: View {
    @ObservedObject var model: TunnelModel
    @Environment(\.dismiss) private var dismiss
    @State var draft: PolicyGroup
    @State private var error: String?
    var body: some View {
        NavigationStack {
            Form {
                TextField("策略组名称", text: $draft.name)
                Picker("策略", selection: $draft.failover) {
                    Text("手动选择").tag(false)
                    Text("故障转移").tag(true)
                }.pickerStyle(.segmented)
                if let error { Text(error).foregroundStyle(.red) }
                Section {
                    ForEach(model.catalog.nodes) { node in
                        let index = draft.members.firstIndex(of: node.id)
                        Button {
                            if let index {
                                draft.members.remove(at: index)
                            } else {
                                draft.members.append(node.id)
                            }
                        } label: {
                            HStack {
                                Text(node.label)
                                Spacer()
                                if let index { Text(index == 0 ? "首选" : "第 \(index+1) 位") }
                            }
                        }.disabled(index == nil && draft.members.count >= 4)
                    }
                } header: {
                    Text("按顺序选取 2 到 4 个节点")
                } footer: {
                    Text(draft.failover ? "TCP 建连失败时依次尝试组内其他节点。UDP 使用首选节点。" : "仅使用首选节点。取消选取后再点选可以调整顺序。")
                }
            }.navigationTitle("策略组")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("保存并使用") {
                            do {
                                try model.change { try $0.save(draft) }
                                dismiss()
                            } catch { self.error = error.localizedDescription }
                        }
                    }
                }
        }
    }
}
