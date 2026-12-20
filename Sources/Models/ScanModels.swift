import Foundation

enum ScanMode: String, CaseIterable, Identifiable, Sendable {
    case dnsResolver = "DNS"
    case icmpPing = "ICMP"
    case dnsAndIcmp = "DNS+ICMP"
    case tcp443 = "TCP:443"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .dnsResolver: return "رزلور DNS (پورت ۵۳)"
        case .icmpPing: return "پینگ ICMP"
        case .dnsAndIcmp: return "ترکیبی (DNS + ICMP)"
        case .tcp443: return "آی‌پی تمیز (TCP 443)"
        }
    }

    var shortLabel: String {
        switch self {
        case .dnsResolver: return "DNS:53"
        case .icmpPing: return "ICMP"
        case .dnsAndIcmp: return "DNS+ICMP"
        case .tcp443: return "TCP:443"
        }
    }

    var descriptionText: String {
        switch self {
        case .dnsResolver:
            return "تست مستقیم UDP پورت ۵۳ بدون نیاز به پینگ؛ مناسب در زمان مسدود بودن ICMP."
        case .icmpPing:
            return "تست پینگ بومی ICMP بدون نیاز به جیلبریک برای بررسی دسترسی‌پذیری مستقیم IP."
        case .dnsAndIcmp:
            return "بررسی هم‌زمان پاسخ رزلور DNS و پینگ ICMP برای تفکیک IPهای سالم."
        case .tcp443:
            return "تست هندشیک TCP روی پورت ۴۴۳ برای یافتن آی‌پی تمیز کلودفلر (VLESS/XHTTP)."
        }
    }
}

struct ScanConfig: Sendable {
    let mode: ScanMode
    let testDomain: String
    let checkLongDNS: Bool
    let timeoutMs: Int
}

struct ScanResult: Identifiable, Hashable, Sendable {
    let id: String
    let ip: String
    let dnsMs: Int?
    let icmpMs: Int?
    let tcp443Ms: Int?
    let longDnsMs: Int?

    init(
        ip: String,
        dnsMs: Int? = nil,
        icmpMs: Int? = nil,
        tcp443Ms: Int? = nil,
        longDnsMs: Int? = nil
    ) {
        self.id = ip
        self.ip = ip
        self.dnsMs = dnsMs
        self.icmpMs = icmpMs
        self.tcp443Ms = tcp443Ms
        self.longDnsMs = longDnsMs
    }

    var isHealthy: Bool {
        dnsMs != nil || icmpMs != nil || tcp443Ms != nil
    }

    var tunnelReady: Bool {
        longDnsMs != nil
    }

    func primaryLatency(for mode: ScanMode) -> Int {
        switch mode {
        case .dnsResolver:
            return dnsMs ?? Int.max
        case .icmpPing:
            return icmpMs ?? Int.max
        case .dnsAndIcmp:
            return dnsMs ?? icmpMs ?? Int.max
        case .tcp443:
            return tcp443Ms ?? Int.max
        }
    }
}

struct CIDRPreset: Identifiable {
    let id = UUID()
    let name: String
    let icon: String
    let recommendedMode: ScanMode
    let entries: String

    static let defaults: [CIDRPreset] = [
        CIDRPreset(
            name: "رزلورهای عمومی",
            icon: "network",
            recommendedMode: .dnsResolver,
            entries: """
            # رزلورهای بین‌المللی و منطقه‌ای رایج
            1.1.1.1
            1.0.0.1
            8.8.8.8
            8.8.4.4
            9.9.9.9
            149.112.112.112
            4.2.2.1
            4.2.2.2
            4.2.2.4
            208.67.222.222
            208.67.220.220
            94.140.14.14
            94.140.15.15
            77.88.8.8
            76.76.2.0
            185.51.200.2
            178.22.122.100
            10.202.10.202
            10.202.10.102
            78.157.42.100
            78.157.42.101
            """
        ),
        CIDRPreset(
            name: "نمونه رنج DNS",
            icon: "list.bullet.rectangle",
            recommendedMode: .dnsResolver,
            entries: """
            # نمونه اسکن رنج CIDR (می‌توانید رنج دلخواه جایگزین کنید)
            1.1.1.0/28
            8.8.8.0/28
            4.2.2.0/28
            94.140.14.0/28
            """
        ),
        CIDRPreset(
            name: "رنج‌های کلودفلر",
            icon: "cloud",
            recommendedMode: .tcp443,
            entries: """
            # رنج‌های نمونه کلودفلر برای تست آی‌پی تمیز روی پورت ۴۴۳
            104.16.0.0/24
            104.17.0.0/24
            172.64.0.0/24
            162.159.192.0/24
            188.114.96.0/24
            """
        )
    ]
}
