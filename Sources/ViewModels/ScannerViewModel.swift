import Foundation
import SwiftUI
import UIKit

@MainActor
final class ScannerViewModel: ObservableObject {
    @Published var inputText: String = CIDRPreset.defaults[0].entries
    @Published var scanMode: ScanMode = .dnsResolver
    @Published var testDomain: String = "example.com"
    @Published var checkLongDNS: Bool = true
    @Published var timeoutMs: Double = 1500
    @Published var maxConcurrency: Double = 32
    @Published var maxIPsPerCIDR: Int = 256

    @Published var isScanning: Bool = false
    @Published var scannedCount: Int = 0
    @Published var totalCount: Int = 0
    @Published var results: [ScanResult] = []
    @Published var onlyTunnelReady: Bool = false
    @Published var toastMessage: String?

    private let scanner = NetworkScanner()
    private var scanTask: Task<Void, Never>?
    private var cancelFlag: CancellationFlag?

    var filteredResults: [ScanResult] {
        let base: [ScanResult]
        if onlyTunnelReady && (scanMode == .dnsResolver || scanMode == .dnsAndIcmp) {
            base = results.filter { $0.tunnelReady }
        } else {
            base = results
        }
        let mode = scanMode
        return base.sorted { $0.primaryLatency(for: mode) < $1.primaryLatency(for: mode) }
    }

    var progress: Double {
        guard totalCount > 0 else { return 0 }
        return Double(scannedCount) / Double(totalCount)
    }

    func applyPreset(_ preset: CIDRPreset) {
        inputText = preset.entries
        scanMode = preset.recommendedMode
        showToast("لیست «\(preset.name)» بارگذاری شد")
    }

    func startScan() {
        stopScan()

        let ips = CIDRParser.parse(text: inputText, maxPerCIDR: maxIPsPerCIDR)
        guard !ips.isEmpty else {
            showToast("هیچ آی‌پی یا رنج CIDR معتبری پیدا نشد")
            return
        }

        let trimmedDomain = testDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        let config = ScanConfig(
            mode: scanMode,
            testDomain: trimmedDomain.isEmpty ? "example.com" : trimmedDomain,
            checkLongDNS: checkLongDNS,
            timeoutMs: Int(timeoutMs)
        )
        let concurrencyLimit = max(1, min(64, Int(maxConcurrency)))

        results = []
        scannedCount = 0
        totalCount = ips.count
        isScanning = true

        let flag = CancellationFlag()
        self.cancelFlag = flag
        let engine = self.scanner

        scanTask = Task { [weak self] in
            await withTaskGroup(of: ScanResult.self) { group in
                var nextIndex = 0

                let initialBatch = min(concurrencyLimit, ips.count)
                for _ in 0..<initialBatch {
                    let ip = ips[nextIndex]
                    nextIndex += 1
                    group.addTask {
                        await engine.probeAsync(ip: ip, config: config, cancelFlag: flag)
                    }
                }

                for await res in group {
                    guard let self else { break }
                    self.scannedCount += 1
                    if res.isHealthy {
                        self.results.append(res)
                    }

                    if !flag.isCancelled && nextIndex < ips.count {
                        let ip = ips[nextIndex]
                        nextIndex += 1
                        group.addTask {
                            await engine.probeAsync(ip: ip, config: config, cancelFlag: flag)
                        }
                    }
                }
            }

            guard let self else { return }
            self.isScanning = false
            self.cancelFlag = nil
            let generator = UINotificationFeedbackGenerator()
            generator.notificationOccurred(.success)
            self.showToast("اسکن پایان یافت: \(self.results.count) آی‌پی سالم")
        }
    }

    func stopScan() {
        cancelFlag?.cancel()
        scanTask?.cancel()
        scanTask = nil
        cancelFlag = nil
        isScanning = false
    }

    func copyIP(_ ip: String) {
        UIPasteboard.general.string = ip
        let generator = UIImpactFeedbackGenerator(style: .light)
        generator.impactOccurred()
        showToast("کپی شد: \(ip)")
    }

    func copyAllHealthyIPs(limit: Int? = nil) {
        let list = filteredResults.map(\.ip)
        let sliced = limit.map { Array(list.prefix($0)) } ?? list
        guard !sliced.isEmpty else {
            showToast("موردی برای کپی وجود ندارد")
            return
        }
        UIPasteboard.general.string = sliced.joined(separator: "\n")
        let generator = UIImpactFeedbackGenerator(style: .medium)
        generator.impactOccurred()
        showToast("\(sliced.count) آی‌پی در کلیپ‌بورد کپی شد")
    }

    func exportPlainList() -> String {
        filteredResults.map(\.ip).joined(separator: "\n")
    }

    func exportCSV() -> String {
        var lines = ["IP,DNS_ms,LongDNS_Tunnel_ms,ICMP_ms,TCP443_ms"]
        for item in filteredResults {
            let d = item.dnsMs.map(String.init) ?? ""
            let l = item.longDnsMs.map(String.init) ?? ""
            let i = item.icmpMs.map(String.init) ?? ""
            let t = item.tcp443Ms.map(String.init) ?? ""
            lines.append("\(item.ip),\(d),\(l),\(i),\(t)")
        }
        return lines.joined(separator: "\n")
    }

    func showToast(_ message: String) {
        withAnimation(.easeInOut(duration: 0.2)) {
            toastMessage = message
        }
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_200_000_000)
            guard let self, self.toastMessage == message else { return }
            withAnimation(.easeInOut(duration: 0.2)) {
                self.toastMessage = nil
            }
        }
    }
}
