import Foundation

/// Deliberately limited to flat scalar mappings under a top-level proxies list.
/// Unknown nested options invalidate the whole item, never just the option.
enum FlatProxyList {
    static func read(_ raw: String, accept: ([String: Any]?) throws -> Void) throws -> Bool {
        let lines = raw.split(whereSeparator: \.isNewline)
        guard
            let header = lines.firstIndex(where: {
                $0.split(separator: "#", maxSplits: 1).first?.trimmingCharacters(in: .whitespaces)
                    == "proxies:"
                    && $0.first == "p"
            })
        else { return false }
        var item: [String] = []
        var indentation: Int?
        for line in lines.dropFirst(header + 1) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let indent = line.prefix(while: { $0 == " " }).count
            if trimmed.hasPrefix("- ") && (indentation == nil || indent == indentation) {
                if !item.isEmpty { try accept(decode(item)) }
                item = [String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces)]
                indentation = indent
            } else if indent == 0 {
                break
            } else if let start = indentation, indent > start {
                item.append(trimmed)
            } else {
                throw CatalogError.invalid
            }
        }
        if !item.isEmpty { try accept(decode(item)) }
        return true
    }

    private static func decode(_ lines: [String]) -> [String: Any]? {
        guard let first = lines.first, first.utf8.count <= 8192, lines.count <= 48 else { return nil }
        var fields = lines
        if first.hasPrefix("{") {
            guard first.hasSuffix("}"), lines.count == 1 else { return nil }
            var quote: Character?
            fields = [""]
            for c in first.dropFirst().dropLast() {
                if quote == nil && c == "," {
                    fields.append("")
                    continue
                }
                if c == "\"" || c == "'" {
                    if quote == c { quote = nil } else if quote == nil { quote = c }
                }
                fields[fields.count - 1].append(c)
            }
            guard quote == nil else { return nil }
        }
        var row: [String: Any] = [:]
        for field in fields {
            guard let index = field.firstIndex(of: ":") else { return nil }
            let key = field[..<index].trimmingCharacters(in: .whitespaces)
            let scalar = field[field.index(after: index)...].trimmingCharacters(in: .whitespaces)
            guard row[key] == nil, !key.isEmpty, !scalar.isEmpty,
                key.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" })
            else { return nil }
            if scalar.hasPrefix("\"") {
                guard let text = try? JSONDecoder().decode(String.self, from: Data(scalar.utf8)) else {
                    return nil
                }
                row[key] = text
            } else if scalar.hasPrefix("'") {
                guard scalar.count >= 2, scalar.hasSuffix("'") else { return nil }
                row[key] = String(scalar.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'")
            } else {
                guard let initial = scalar.first, !"&*!|>@%".contains(initial),
                    !scalar.contains(where: { "{}[]".contains($0) }), !scalar.contains(" #"),
                    !scalar.contains(": ")
                else { return nil }
                row[key] = scalar
            }
        }
        return row
    }
}
