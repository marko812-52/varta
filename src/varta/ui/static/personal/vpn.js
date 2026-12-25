(() => {
  "use strict";
  window.VartaTools.vpn = (root, ui) => {
    const {el, api, lang} = ui;
    const t = (uk, en) => lang === "en" ? en : uk;
    const link = (label, href) => el("a", {
      href, target:"_blank", rel:"noopener noreferrer", referrerPolicy:"no-referrer",
    }, label + " ↗");
    const panel = el("div", {className:"stack"});
    root.append(panel);
    let dispose;
    if (typeof api === "function") {
      dispose = window.VartaTools.networkStatus(panel, ui);
    } else {
      panel.append(el("p", {className:"panel"}, t(
        "Для порівняння маршрутів, DNS і VPN відкрийте цей розділ у Varta на ПК з Windows. Браузер не має доступу до системної діагностики.",
        "Open this tool in Varta on a Windows PC to compare routes, DNS and VPN status. The browser cannot access Windows diagnostics.")));
    }
    root.append(el("section", {className:"panel stack"},
      el("h3", {}, t("Як перевірити VPN до та після підключення", "How to check a VPN before and after connecting")),
      el("ol", {},
        el("li", {}, t("Зафіксуйте початковий стан мережі на ПК. Залиште цей розділ відкритим.",
          "Check the initial network state on your PC. Keep this tool open.")),
        el("li", {}, t("Відкрийте свій VPN-клієнт, підключіться й перевірте в ньому назву сервера та стан з’єднання.",
          "Connect in your VPN app. Check the server name and connection status there.")),
        el("li", {}, t("Повторіть перевірку у Varta. Порівняйте маршрути IPv4 та IPv6 і кількість активних тунелів.",
          "Run the check again in Varta. Compare the IPv4 and IPv6 routes and the number of active tunnels.")),
        el("li", {}, t("Щоб від’єднатися, натисніть Disconnect або кнопку живлення у клієнті. Відновіть змінені вами параметри та перевірте мережу ще раз.",
          "Use Disconnect or the power button in your VPN app. Restore any settings you changed and check the network again."))),
      el("p", {className:"note"}, t(
        "Якщо після відключення зник доступ до мережі, перевірте режим блокування трафіку (Kill Switch) у клієнті. На робочому ПК зверніться до адміністратора. Varta не змінює маршрути або DNS.",
        "If you lose network access after disconnecting, check the kill switch in your VPN app. On a work PC, contact your administrator. Varta does not change routes or DNS settings.")),
      el("details", {},
        el("summary", {}, t("Офіційні клієнти Windows з безплатним тарифом", "Official Windows VPN apps with free plans")),
        el("p", {}, link(t("Proton VPN для Windows", "Proton VPN for Windows"), "https://protonvpn.com/free-vpn/windows"), " · ",
          link(t("Вибір сервера й обмеження", "Server selection and limits"), "https://protonvpn.com/support/change-server-free-plan")),
        el("p", {}, link(t("Windscribe для Windows", "Windscribe for Windows"), "https://windscribe.com/download?os=windows&platform=desktop"), " · ",
          link(t("Країни й ліміти трафіку", "Countries and data limits"), "https://windscribe.com/features/use-for-free")),
        el("p", {className:"note"}, t(
          "Посилання відкривають зовнішні сайти. Встановлення й авторизація відбуваються у провайдера. Умови можуть змінюватись.",
          "These links open external sites. Install the app and sign in through the provider. Plan terms may change."))),
      el("p", {className:"note"}, t(
        "Стан тунелю не доводить, що весь трафік іде через VPN. VPN не гарантує анонімності та не блокує всі шахрайські сайти.",
        "An active tunnel does not prove that all traffic uses the VPN. A VPN cannot guarantee anonymity or block every scam site."))));
    return dispose;
  };
})();
