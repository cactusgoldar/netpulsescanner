import SwiftUI

struct ScannerTabView: View {
    @ObservedObject var viewModel: ScannerViewModel
    @State private var showAdvancedSettings = false
    @FocusState private var isInputFocused: Bool

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("حالت اسکن", selection: $viewModel.scanMode) {
                        ForEach(ScanMode.allCases) { mode in
                            Text(mode.shortLabel).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .disabled(viewModel.isScanning)

                    Text(viewModel.scanMode.descriptionText)
                        .font(.caption)
                        .foregroundColor(.secondary)
                } header: {
                    Text("حالت اسکن")
                }

                Section {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(CIDRPreset.defaults) { preset in
                                Button {
                                    viewModel.applyPreset(preset)
                                } label: {
                                    Label(preset.name, systemImage: preset.icon)
                                        .font(.caption.weight(.semibold))
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .background(Color.accentColor.opacity(0.15), in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .disabled(viewModel.isScanning)
                            }
                        }
                        .padding(.vertical, 2)
                    }

                    TextEditor(text: $viewModel.inputText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 110, maxHeight: 150)
                        .environment(\.layoutDirection, .leftToRight)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .focused($isInputFocused)
                        .disabled(viewModel.isScanning)

                    DisclosureGroup("تنظیمات پیشرفته", isExpanded: $showAdvancedSettings) {
                        VStack(alignment: .leading, spacing: 12) {
                            if viewModel.scanMode == .dnsResolver || viewModel.scanMode == .dnsAndIcmp {
                                HStack {
                                    Text("دامنه تست:")
                                        .font(.caption)
                                    TextField("example.com", text: $viewModel.testDomain)
                                        .font(.system(.caption, design: .monospaced))
                                        .textFieldStyle(.roundedBorder)
                                        .environment(\.layoutDirection, .leftToRight)
                                        .autocorrectionDisabled()
                                        .textInputAutocapitalization(.never)
                                }

                                Toggle(isOn: $viewModel.checkLongDNS) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("تست طول پکت تونل (Long QNAME + TXT)")
                                            .font(.caption.weight(.medium))
                                        Text("بررسی عدم حذف پکت‌های بلند برای MasterDnsVPN و dnstt")
                                            .font(.caption2)
                                            .foregroundColor(.secondary)
                                    }
                                }
                            }

                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("تایم‌اوت هر تست:")
                                    Spacer()
                                    Text("\(Int(viewModel.timeoutMs)) ms")
                                        .monospacedDigit()
                                        .foregroundColor(.accentColor)
                                }
                                .font(.caption)
                                Slider(value: $viewModel.timeoutMs, in: 500...4000, step: 250)
                            }

                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("تعداد تست هم‌زمان:")
                                    Spacer()
                                    Text("\(Int(viewModel.maxConcurrency))")
                                        .monospacedDigit()
                                        .foregroundColor(.accentColor)
                                }
                                .font(.caption)
                                Slider(value: $viewModel.maxConcurrency, in: 8...64, step: 8)
                            }

                            Stepper(value: $viewModel.maxIPsPerCIDR, in: 32...1024, step: 64) {
                                Text("سقف نمونه از هر CIDR: \(viewModel.maxIPsPerCIDR)")
                                    .font(.caption)
                            }
                        }
                        .padding(.vertical, 6)
                        .disabled(viewModel.isScanning)
                    }
                } header: {
                    Text("لیست IP یا رنج CIDR")
                }

                Section {
                    Button {
                        isInputFocused = false
                        if viewModel.isScanning {
                            viewModel.stopScan()
                        } else {
                            viewModel.startScan()
                        }
                    } label: {
                        HStack {
                            Spacer()
                            Image(systemName: viewModel.isScanning ? "stop.fill" : "play.fill")
                            Text(viewModel.isScanning ? "توقف اسکن" : "شروع اسکن")
                                .fontWeight(.bold)
                            Spacer()
                        }
                        .padding(.vertical, 6)
                        .foregroundColor(.black)
                        .background(viewModel.isScanning ? Color.red : Color.accentColor, in: RoundedRectangle(cornerRadius: 10))
                    }
                    .buttonStyle(.plain)

                    if viewModel.isScanning || viewModel.totalCount > 0 {
                        VStack(alignment: .leading, spacing: 6) {
                            ProgressView(value: viewModel.progress)
                                .tint(.accentColor)

                            HStack {
                                Text("بررسی‌شده: \(viewModel.scannedCount) از \(viewModel.totalCount)")
                                Spacer()
                                Text("سالم: \(viewModel.results.count)")
                                    .foregroundColor(.green)
                                    .fontWeight(.semibold)
                            }
                            .font(.caption)
                            .monospacedDigit()
                        }
                    }
                }

                Section {
                    if viewModel.scanMode == .dnsResolver || viewModel.scanMode == .dnsAndIcmp {
                        Toggle("فقط رزلورهای مناسب تونل (پکت بلند OK)", isOn: $viewModel.onlyTunnelReady)
                            .font(.caption)
                    }

                    if viewModel.filteredResults.isEmpty {
                        Text(viewModel.isScanning ? "در حال جستجوی آی‌پی‌های سالم..." : "نتیجه‌ای ثبت نشده است. اسکن را شروع کنید.")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                            .frame(maxWidth: .infinity, alignment: .center)
                            .padding(.vertical, 16)
                    } else {
                        ForEach(viewModel.filteredResults) { item in
                            ResultRowView(result: item)
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    viewModel.copyIP(item.ip)
                                }
                        }
                    }
                } header: {
                    HStack {
                        Text("نتایج مرتب‌شده (کمترین پینگ)")
                        Spacer()
                        if !viewModel.filteredResults.isEmpty {
                            Text("ضربه = کپی")
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("NetPulse Scanner")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarLeading) {
                    if isInputFocused {
                        Button("بستن کیبورد") {
                            isInputFocused = false
                        }
                    }
                }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    if !viewModel.filteredResults.isEmpty {
                        Menu {
                            Button {
                                viewModel.copyAllHealthyIPs(limit: 10)
                            } label: {
                                Label("کپی ۱۰ آی‌پی برتر", systemImage: "doc.on.doc")
                            }

                            Button {
                                viewModel.copyAllHealthyIPs()
                            } label: {
                                Label("کپی همه آی‌پی‌های سالم", systemImage: "list.clipboard")
                            }

                            ShareLink(
                                item: viewModel.exportPlainList(),
                                subject: Text("NetPulse Healthy IPs")
                            ) {
                                Label("اشتراک‌گذاری لیست IP", systemImage: "square.and.arrow.up")
                            }

                            ShareLink(
                                item: viewModel.exportCSV(),
                                subject: Text("NetPulse Scan Report CSV")
                            ) {
                                Label("خروجی گزارش CSV", systemImage: "tablecells")
                            }
                        } label: {
                            Image(systemName: "square.and.arrow.up")
                        }
                    }
                }
            }
        }
    }
}

private struct ResultRowView: View {
    let result: ScanResult

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(result.ip)
                    .font(.system(.body, design: .monospaced).weight(.semibold))
                    .environment(\.layoutDirection, .leftToRight)

                Spacer()

                if result.tunnelReady {
                    Label("تونل OK", systemImage: "checkmark.shield.fill")
                        .font(.caption2.weight(.bold))
                        .foregroundColor(.green)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Color.green.opacity(0.15), in: Capsule())
                }
            }

            HStack(spacing: 8) {
                if let dns = result.dnsMs {
                    LatencyBadge(label: "DNS", ms: dns, color: .cyan)
                }
                if let longDns = result.longDnsMs {
                    LatencyBadge(label: "TXT-Long", ms: longDns, color: .green)
                }
                if let icmp = result.icmpMs {
                    LatencyBadge(label: "ICMP", ms: icmp, color: .orange)
                }
                if let tcp = result.tcp443Ms {
                    LatencyBadge(label: "TCP:443", ms: tcp, color: .purple)
                }
            }
        }
        .padding(.vertical, 4)
    }
}

private struct LatencyBadge: View {
    let label: String
    let ms: Int
    let color: Color

    var body: some View {
        Text("\(label): \(ms)ms")
            .font(.system(.caption2, design: .monospaced).weight(.medium))
            .environment(\.layoutDirection, .leftToRight)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.18), in: RoundedRectangle(cornerRadius: 6))
            .foregroundColor(color)
    }
}
