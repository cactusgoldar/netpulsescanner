import SwiftUI

struct SingleProbeView: View {
    @State private var targetIP: String = "1.1.1.1"
    @State private var domain: String = "example.com"
    @State private var isTesting: Bool = false
    @State private var result: ScanResult?

    private let scanner = NetworkScanner()

    var body: some View {
        NavigationStack {
            Form {
                Section("مشخصات هدف") {
                    HStack {
                        Text("آی‌پی (IPv4):")
                        TextField("1.1.1.1", text: $targetIP)
                            .font(.system(.body, design: .monospaced))
                            .environment(\.layoutDirection, .leftToRight)
                            .keyboardType(.numbersAndPunctuation)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    }

                    HStack {
                        Text("دامنه تست DNS:")
                        TextField("example.com", text: $domain)
                            .font(.system(.body, design: .monospaced))
                            .environment(\.layoutDirection, .leftToRight)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    }

                    Button {
                        runTest()
                    } label: {
                        HStack {
                            Spacer()
                            if isTesting {
                                ProgressView()
                                    .tint(.black)
                            } else {
                                Image(systemName: "waveform.path.ecg")
                                Text("اجرای تست کامل (۴ لایه)")
                                    .fontWeight(.bold)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 6)
                        .foregroundColor(.black)
                        .background(Color.accentColor, in: RoundedRectangle(cornerRadius: 10))
                    }
                    .buttonStyle(.plain)
                    .disabled(isTesting || CIDRParser.ipv4ToUInt32(targetIP.trimmingCharacters(in: .whitespaces)) == nil)
                }

                if let res = result {
                    Section("نتیجه عیب‌یابی برای \(res.ip)") {
                        DiagnosticRow(title: "پاسخ DNS عادی (UDP:53 / A)", latency: res.dnsMs)
                        DiagnosticRow(title: "تست پکت بلند تونل (EDNS0 / TXT)", latency: res.longDnsMs)
                        DiagnosticRow(title: "پینگ مستقیم (ICMP Echo)", latency: res.icmpMs)
                        DiagnosticRow(title: "اتصال هندشیک (TCP:443)", latency: res.tcp443Ms)
                    }
                }
            }
            .navigationTitle("تست تکی عمیق")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func runTest() {
        let cleanIP = targetIP.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        isTesting = true
        result = nil
        Task {
            let res = await scanner.fullDiagnosticAsync(
                ip: cleanIP,
                domain: cleanDomain.isEmpty ? "example.com" : cleanDomain,
                timeoutMs: 2500
            )
            await MainActor.run {
                self.result = res
                self.isTesting = false
            }
        }
    }
}

private struct DiagnosticRow: View {
    let title: String
    let latency: Int?

    var body: some View {
        HStack {
            Text(title)
                .font(.subheadline)
            Spacer()
            if let ms = latency {
                Text("\(ms) ms")
                    .font(.system(.subheadline, design: .monospaced).weight(.bold))
                    .foregroundColor(.green)
                    .environment(\.layoutDirection, .leftToRight)
            } else {
                Text("ناموفق / مسدود")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.red)
            }
        }
    }
}
