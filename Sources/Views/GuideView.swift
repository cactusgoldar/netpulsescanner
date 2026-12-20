import SwiftUI

struct GuideView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("کدام حالت اسکن را انتخاب کنم؟") {
                    GuideCard(
                        icon: "network",
                        color: .cyan,
                        title: "رزلور DNS (پورت ۵۳)",
                        bodyText: "در زمان قطعی شدید که پینگ ICMP بسته است، بهترین حالت برای یافتن رزلورهای سالم جهت استفاده در MasterDnsVPN، Slipstream و dnstt است."
                    )
                    GuideCard(
                        icon: "checkmark.shield.fill",
                        color: .green,
                        title: "برچسب «تونل OK» چیست؟",
                        bodyText: "بسیاری از اپراتورها پکت‌های بلند DNS را حذف می‌کنند. این تست یک کوئری طولانی TXT با EDNS0 می‌فرستد تا مطمئن شود رزلور برای تونل DNS کاربردی است."
                    )
                    GuideCard(
                        icon: "antenna.radiowaves.left.and.right",
                        color: .orange,
                        title: "پینگ ICMP بومی",
                        bodyText: "با سوکت استاندارد SOCK_DGRAM بدون نیاز به جیلبریک کار می‌کند. برای سنجش پایداری مستقیم IPها و سرورها مناسب است."
                    )
                    GuideCard(
                        icon: "cloud",
                        color: .purple,
                        title: "آی‌پی تمیز (TCP 443)",
                        bodyText: "برای یافتن آی‌پی‌های تمیز کلودفلر جهت جایگزینی در فیلد Address کانفیگ‌های VLESS + XHTTP + TLS."
                    )
                }

                Section("نکته مهم برای رنج‌های بزرگ") {
                    Text("اگر رنج‌های بزرگ مثل /16 یا /20 وارد کنید، اپلیکیشن به‌صورت خودکار و تصادفی به اندازه سقف تنظیم‌شده در «تنظیمات پیشرفته» نمونه‌برداری می‌کند تا حافظه آیفون اشغال نشود.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("راهنمای استفاده")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

private struct GuideCard: View {
    let icon: String
    let color: Color
    let title: String
    let bodyText: String

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundColor(color)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.subheadline.weight(.bold))
                Text(bodyText)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}
