import Foundation
import Darwin
import os

final class CancellationFlag: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: false)

    var isCancelled: Bool {
        lock.withLock { $0 }
    }

    func cancel() {
        lock.withLock { $0 = true }
    }
}

struct NetworkScanner: Sendable {
    private static let socketQueue = DispatchQueue(
        label: "com.netpulse.scanner.sockets",
        qos: .userInitiated,
        attributes: .concurrent
    )

    func probeAsync(ip: String, config: ScanConfig, cancelFlag: CancellationFlag) async -> ScanResult {
        await withCheckedContinuation { continuation in
            Self.socketQueue.async {
                if cancelFlag.isCancelled {
                    continuation.resume(returning: ScanResult(ip: ip))
                    return
                }
                let res = self.probeSync(ip: ip, config: config, cancelFlag: cancelFlag)
                continuation.resume(returning: res)
            }
        }
    }

    func fullDiagnosticAsync(ip: String, domain: String, timeoutMs: Int) async -> ScanResult {
        let flag = CancellationFlag()
        return await withCheckedContinuation { continuation in
            Self.socketQueue.async {
                let dns = self.probeDNS(ip: ip, domain: domain, recordType: 1, useEDNS: false, timeoutMs: timeoutMs, cancelFlag: flag)
                let longDns = self.probeLongDNSTunnel(ip: ip, baseDomain: domain, timeoutMs: timeoutMs, cancelFlag: flag)
                let icmp = self.pingICMP(ip: ip, timeoutMs: timeoutMs, cancelFlag: flag)
                let tcp = self.probeTCP(ip: ip, port: 443, timeoutMs: timeoutMs, cancelFlag: flag)
                continuation.resume(returning: ScanResult(
                    ip: ip,
                    dnsMs: dns,
                    icmpMs: icmp,
                    tcp443Ms: tcp,
                    longDnsMs: longDns
                ))
            }
        }
    }

    private func probeSync(ip: String, config: ScanConfig, cancelFlag: CancellationFlag) -> ScanResult {
        var dnsMs: Int?
        var icmpMs: Int?
        var tcp443Ms: Int?
        var longDnsMs: Int?

        switch config.mode {
        case .dnsResolver:
            dnsMs = probeDNS(
                ip: ip,
                domain: config.testDomain,
                recordType: 1,
                useEDNS: false,
                timeoutMs: config.timeoutMs,
                cancelFlag: cancelFlag
            )
            if dnsMs != nil && config.checkLongDNS && !cancelFlag.isCancelled {
                longDnsMs = probeLongDNSTunnel(
                    ip: ip,
                    baseDomain: config.testDomain,
                    timeoutMs: config.timeoutMs,
                    cancelFlag: cancelFlag
                )
            }

        case .icmpPing:
            icmpMs = pingICMP(ip: ip, timeoutMs: config.timeoutMs, cancelFlag: cancelFlag)

        case .dnsAndIcmp:
            dnsMs = probeDNS(
                ip: ip,
                domain: config.testDomain,
                recordType: 1,
                useEDNS: false,
                timeoutMs: config.timeoutMs,
                cancelFlag: cancelFlag
            )
            if !cancelFlag.isCancelled {
                icmpMs = pingICMP(ip: ip, timeoutMs: config.timeoutMs, cancelFlag: cancelFlag)
            }
            if dnsMs != nil && config.checkLongDNS && !cancelFlag.isCancelled {
                longDnsMs = probeLongDNSTunnel(
                    ip: ip,
                    baseDomain: config.testDomain,
                    timeoutMs: config.timeoutMs,
                    cancelFlag: cancelFlag
                )
            }

        case .tcp443:
            tcp443Ms = probeTCP(ip: ip, port: 443, timeoutMs: config.timeoutMs, cancelFlag: cancelFlag)
        }

        return ScanResult(
            ip: ip,
            dnsMs: dnsMs,
            icmpMs: icmpMs,
            tcp443Ms: tcp443Ms,
            longDnsMs: longDnsMs
        )
    }

    // MARK: - 1. Native iOS Non-Root ICMP Ping (SOCK_DGRAM + IPPROTO_ICMP)

    func pingICMP(ip: String, timeoutMs: Int, cancelFlag: CancellationFlag) -> Int? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        setNonBlocking(fd)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard Darwin.inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }

        let seq = UInt16.random(in: 1...65000)
        var packet: [UInt8] = [
            8, 0,                           // Echo Request (Type 8, Code 0)
            0, 0,                           // Checksum placeholder
            0x4E, 0x50,                     // Identifier ("NP")
            UInt8(seq >> 8), UInt8(seq & 0xFF),
            0x4E, 0x65, 0x74, 0x50, 0x75, 0x6C, 0x73, 0x65 // Payload "NetPulse"
        ]
        let sum = internetChecksum(packet)
        packet[2] = UInt8(sum >> 8)
        packet[3] = UInt8(sum & 0xFF)

        let start = CFAbsoluteTimeGetCurrent()
        let sent = sendPacket(fd: fd, packet: packet, addr: &addr)
        guard sent == packet.count else { return nil }

        guard waitForEvent(fd: fd, events: Int16(POLLIN), timeoutMs: timeoutMs, cancelFlag: cancelFlag) else {
            return nil
        }

        var recvBuf = [UInt8](repeating: 0, count: 1024)
        let received = recvPacket(fd: fd, buffer: &recvBuf)
        let elapsedMs = max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000.0))

        // Darwin SOCK_DGRAM ICMP typically prepends the IPv4 header
        if received >= 28 && (recvBuf[0] >> 4) == 4 {
            let ipHeaderLen = Int(recvBuf[0] & 0x0F) * 4
            if received >= ipHeaderLen + 8 && recvBuf[ipHeaderLen] == 0 {
                return elapsedMs
            }
        } else if received >= 8 && recvBuf[0] == 0 {
            return elapsedMs
        }

        return nil
    }

    // MARK: - 2. DNS Resolver Probe (UDP Port 53)

    func probeDNS(
        ip: String,
        domain: String,
        recordType: UInt16,
        useEDNS: Bool,
        timeoutMs: Int,
        cancelFlag: CancellationFlag
    ) -> Int? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        setNonBlocking(fd)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(53).bigEndian
        guard Darwin.inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }

        let txID = UInt16.random(in: 1...65535)
        let query = buildDNSQuery(txID: txID, domain: domain, recordType: recordType, includeEDNS: useEDNS)

        let start = CFAbsoluteTimeGetCurrent()
        let sent = sendPacket(fd: fd, packet: query, addr: &addr)
        guard sent == query.count else { return nil }

        guard waitForEvent(fd: fd, events: Int16(POLLIN), timeoutMs: timeoutMs, cancelFlag: cancelFlag) else {
            return nil
        }

        var recvBuf = [UInt8](repeating: 0, count: 1500)
        let received = recvPacket(fd: fd, buffer: &recvBuf)
        let elapsedMs = max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000.0))

        guard received >= 12 else { return nil }
        let matchedTxID = recvBuf[0] == UInt8(txID >> 8) && recvBuf[1] == UInt8(txID & 0xFF)
        let isResponse = (recvBuf[2] & 0x80) != 0
        let rcode = recvBuf[3] & 0x0F

        // Accept NOERROR (0) for standard A query; NOERROR (0) or NXDOMAIN (3) for long-label TXT probes
        let validRcode = (recordType == 1 && !useEDNS) ? (rcode == 0) : (rcode == 0 || rcode == 3)
        guard matchedTxID && isResponse && validRcode else { return nil }

        return elapsedMs
    }

    /// Tests whether the resolver forwards long-QNAME TXT queries with EDNS0
    /// without silently dropping the packet (critical for MasterDnsVPN / Slipstream / dnstt).
    func probeLongDNSTunnel(ip: String, baseDomain: String, timeoutMs: Int, cancelFlag: CancellationFlag) -> Int? {
        let cleanBase = baseDomain.trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        let domain = cleanBase.isEmpty ? "example.com" : cleanBase
        let label1 = randomHexLabel(length: 48)
        let label2 = randomHexLabel(length: 48)
        let longQueryDomain = "\(label1).\(label2).\(domain)"
        return probeDNS(
            ip: ip,
            domain: longQueryDomain,
            recordType: 16, // TXT
            useEDNS: true,
            timeoutMs: timeoutMs,
            cancelFlag: cancelFlag
        )
    }

    // MARK: - 3. Non-Blocking TCP Handshake Probe (Port 443 Clean IP Scanner)

    func probeTCP(ip: String, port: UInt16, timeoutMs: Int, cancelFlag: CancellationFlag) -> Int? {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        setNonBlocking(fd)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(port).bigEndian
        guard Darwin.inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }

        let start = CFAbsoluteTimeGetCurrent()
        let connectRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        if connectRes == 0 {
            return max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000.0))
        }

        guard Darwin.errno == EINPROGRESS else { return nil }

        guard waitForEvent(fd: fd, events: Int16(POLLOUT), timeoutMs: timeoutMs, cancelFlag: cancelFlag) else {
            return nil
        }

        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0, soError == 0 else {
            return nil
        }

        return max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000.0))
    }

    // MARK: - Socket Helpers

    private func setNonBlocking(_ fd: Int32) {
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }

    private func sendPacket(fd: Int32, packet: [UInt8], addr: inout sockaddr_in) -> Int {
        packet.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return -1 }
            return withUnsafePointer(to: &addr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.sendto(fd, base, packet.count, 0, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private func recvPacket(fd: Int32, buffer: inout [UInt8]) -> Int {
        buffer.withUnsafeMutableBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return -1 }
            return Darwin.recv(fd, base, rawBuf.count, 0)
        }
    }

    private func waitForEvent(fd: Int32, events: Int16, timeoutMs: Int, cancelFlag: CancellationFlag) -> Bool {
        var remaining = timeoutMs
        while remaining > 0 {
            if cancelFlag.isCancelled { return false }
            let slice = min(remaining, 150)
            var pfd = pollfd(fd: fd, events: events, revents: 0)
            let res = Darwin.poll(&pfd, 1, Int32(slice))
            if res > 0 {
                return (pfd.revents & events) != 0
            } else if res < 0 {
                if Darwin.errno == EINTR { continue }
                return false
            }
            remaining -= slice
        }
        return false
    }

    private func buildDNSQuery(txID: UInt16, domain: String, recordType: UInt16, includeEDNS: Bool) -> [UInt8] {
        let arCount: UInt8 = includeEDNS ? 1 : 0
        var bytes: [UInt8] = [
            UInt8(txID >> 8), UInt8(txID & 0xFF),
            0x01, 0x00,             // Standard query, Recursion Desired
            0x00, 0x01,             // QDCOUNT = 1
            0x00, 0x00,             // ANCOUNT = 0
            0x00, 0x00,             // NSCOUNT = 0
            0x00, arCount           // ARCOUNT = 0 or 1 (EDNS0 OPT)
        ]

        for label in domain.split(separator: ".") {
            let utf8 = Array(label.utf8)
            guard !utf8.isEmpty, utf8.count <= 63 else { continue }
            bytes.append(UInt8(utf8.count))
            bytes.append(contentsOf: utf8)
        }
        bytes.append(0x00)
        bytes.append(UInt8(recordType >> 8))
        bytes.append(UInt8(recordType & 0xFF))
        bytes.append(contentsOf: [0x00, 0x01]) // Class IN

        if includeEDNS {
            // OPT pseudo-record: Name=0, Type=41 (0x0029), UDP payload=1232 (0x04D0)
            bytes.append(contentsOf: [
                0x00,
                0x00, 0x29,
                0x04, 0xD0,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00
            ])
        }

        return bytes
    }

    private func randomHexLabel(length: Int) -> String {
        let chars: [Character] = Array("0123456789abcdef")
        var out = ""
        out.reserveCapacity(length)
        for _ in 0..<length {
            out.append(chars[Int.random(in: 0..<chars.count)])
        }
        return out
    }

    private func internetChecksum(_ data: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var idx = 0
        while idx + 1 < data.count {
            sum += (UInt32(data[idx]) << 8) | UInt32(data[idx + 1])
            idx += 2
        }
        if idx < data.count {
            sum += UInt32(data[idx]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}
