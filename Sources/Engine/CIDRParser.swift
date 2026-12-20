import Foundation

enum CIDRParser {
    /// Parses lines containing IPv4 addresses or CIDR blocks (e.g. 104.16.0.0/24).
    /// Large CIDRs are uniformly sampled up to `maxPerCIDR` to keep memory low on iOS.
    static func parse(text: String, maxPerCIDR: Int = 256, totalCap: Int = 4096) -> [String] {
        var result: [String] = []
        var seen = Set<String>()

        let separators = CharacterSet.newlines.union(CharacterSet(charactersIn: ",;"))
        let rawTokens = text.components(separatedBy: separators)

        for raw in rawTokens {
            if result.count >= totalCap { break }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix("//") {
                continue
            }

            let cleanToken = trimmed.split(separator: "#").first.map(String.init)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? trimmed

            if cleanToken.contains("/") {
                let expanded = expandCIDR(cleanToken, limit: min(maxPerCIDR, totalCap - result.count))
                for ip in expanded {
                    if result.count >= totalCap { break }
                    if seen.insert(ip).inserted {
                        result.append(ip)
                    }
                }
            } else if ipv4ToUInt32(cleanToken) != nil {
                if seen.insert(cleanToken).inserted {
                    result.append(cleanToken)
                }
            }
        }

        return result
    }

    private static func expandCIDR(_ cidr: String, limit: Int) -> [String] {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let baseIP = ipv4ToUInt32(String(parts[0])),
              let prefix = Int(parts[1]),
              prefix >= 8, prefix <= 32,
              limit > 0 else {
            return []
        }

        if prefix == 32 {
            return [uint32ToIPv4(baseIP)]
        }

        let hostBits = 32 - prefix
        let mask: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << hostBits)
        let network = baseIP & mask
        let count: UInt64 = 1 << UInt64(hostBits)

        let startOffset: UInt64 = (prefix <= 30) ? 1 : 0
        let endOffset: UInt64 = (prefix <= 30) ? (count - 1) : count
        let usable = endOffset > startOffset ? (endOffset - startOffset) : 0
        guard usable > 0 else { return [] }

        if usable <= UInt64(limit) {
            var ips: [String] = []
            ips.reserveCapacity(Int(usable))
            for offset in startOffset..<endOffset {
                ips.append(uint32ToIPv4(network &+ UInt32(offset)))
            }
            return ips
        } else {
            var sampled = Set<UInt32>()
            sampled.reserveCapacity(limit)
            var attempts = 0
            let maxAttempts = limit * 4
            while sampled.count < limit && attempts < maxAttempts {
                attempts += 1
                let randomOffset = UInt64.random(in: startOffset..<endOffset)
                sampled.insert(network &+ UInt32(randomOffset))
            }
            return sampled.sorted().map(uint32ToIPv4)
        }
    }

    static func ipv4ToUInt32(_ ip: String) -> UInt32? {
        let octets = ip.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in octets {
            guard let byte = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(byte)
        }
        return value
    }

    static func uint32ToIPv4(_ value: UInt32) -> String {
        let a = (value >> 24) & 0xFF
        let b = (value >> 16) & 0xFF
        let c = (value >> 8) & 0xFF
        let d = value & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }
}
