# AI Observatory

AI Observatory zobrazuje souhrnné statistiky v českém webovém rozhraní. Aktuální verze **2.0 M04** je určená pro zkoušku na dvou izolovaných počítačích. Na Debianu běží server s PostgreSQL a na Windows samostatný klient. Balíčky jsou nepodepsané a určené pro laboratoř.

| Verze | Obsah |
| --- | --- |
| [v2_0](v2_0/) | Aktivní vývoj v Rustu. Správa zařízení, registrace přes TLS, místní náhled a trvalá fronta SQLite. |
| [v1_0](v1_0/) | Původní větev projektu. Obsahuje starší platformu, rozšíření prohlížeče, dokumentaci a testy. |

## M04 ke stažení

Začněte [českým návodem pro Debian 13 a Windows](v2_0/downloads/M04-Instalace-Debian-13.md). Pro běžnou instalaci stačí první dva balíčky. Před spuštěním porovnejte jejich [kontrolní součty SHA-256](v2_0/downloads/SHA256SUMS).

| Soubor | Použití |
| --- | --- |
| [Server pro Debian 13 amd64 · DEB](https://github.com/AKuraksa/ai_obervatory/raw/refs/heads/main/v2_0/downloads/ai-observatory-server_2.0.0~m04-1_amd64.deb) | Verze `2.0.0~m04-1` s instalačním průvodcem a jednotkami systemd. APT musí mít dostupné systémové závislosti včetně PostgreSQL 17. |
| [Klient pro Windows x64 · ZIP](https://github.com/AKuraksa/ai_obervatory/raw/refs/heads/main/v2_0/downloads/ao-client-windows-x64.zip) | Rozbalte do vlastní složky. Ke spuštění klienta stačí Windows a ověřený soubor `trust.json` ze serveru. |
| [Zdrojový archiv pro Debian · TAR.GZ](https://github.com/AKuraksa/ai_obervatory/raw/refs/heads/main/v2_0/downloads/AI-Observatory-M04-Debian13-amd64.tar.gz) | Volitelný archiv se zdroji, závislostmi Cargo pro sestavení serveru, návodem a hotovým DEB. |

## První připojení

1. Na čistém Debianu ověřte IP adresu a volné porty. Nainstalujte DEB podle návodu a jednou spusťte `sudo ao-setup <IPv4-serveru>` s vlastní adresou. Nastavte heslo správce.
2. Z konzole serveru ověřte otisky veřejných souborů `admin-ca.crt` a `trust.json`. První slouží správci pro HTTPS, druhý patří vedle `ao-client.exe`. Soukromé klíče zůstanou na serveru.
3. V administraci otevřete **Zařízení → Vytvořit jednorázový kód**. Spusťte klienta, zadejte ověřený otisk a kód. Před schválením porovnejte celý otisk stanice v obou oknech.
4. V klientovi zvolte **4** pro ověření spojení bez sběru. **1** zobrazí místní náhled, **2** potvrdí odeslání neprázdné dávky a **3** náhled zahodí.

Výchozí porty jsou **443** pro administraci, **9443** pro hlášení a **9444** pro registraci. Soukromý cluster PostgreSQL používá místní unixový socket.

## Co znamenají výsledky

Klient rozlišuje instalaci a běh aplikací Cursor, Ollama, ChatGPT Desktop a Codex Desktop. Samotný nález nedokládá použití AI. Inventář stanic je oddělený od statistik. Každá zveřejněná denní skupina vyžaduje alespoň pět různých klíčů a uzávěrku devátý den po sledovaném dni. **S jedinou stanicí zůstanou grafy prázdné** i po potvrzení příjmu.

Instalace přes APT a systemd, skutečná detekce ve Windows a přenos mezi dvěma virtuálními stroji zatím čekají na ověření. Podrobnosti jsou v [dokumentaci M04](v2_0/README.md).

Projekt používá [licenci Apache 2.0](LICENSE). Závislosti mají [vlastní licenční podmínky](v2_0/THIRD_PARTY_NOTICES.md).
