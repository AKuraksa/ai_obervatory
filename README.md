# AI Observatory 3.0 (prototyp)

Zjišťuje, **jaké AI nástroje se ve firmě používají, kým, jak často a s jakými oprávněními**. Hlavním cílem je odhalit nebezpečné nastavení AI agentů, třeba když uživatel povolí agentovi spouštět příkazy bez ptaní, připojí MCP server se shellem nebo agent začne skenovat síť.

- **Agent pro Windows** (`ao-agent.exe`, 2,4 MB, ~10 MB RAM) běží jako služba pod SYSTEM. Nasazuje se přes GPO a data pouze odesílá. Od serveru nepřijímá žádné příkazy ani nastavení.
- **Server pro Debian** (`ao-server`, jedna statická binárka) obsahuje HTTP/HTTPS API, databázi SQLite a českou webovou nástěnku.

> Nová instalace serveru používá **HTTPS**. Agent ověřuje certifikát podle otisku `--pin`. Pro starší agenty lze výslovně povolit druhý port HTTP v izolované testovací síti. Přenáší token, případný klíč stanice a hlášení nešifrovaně. Nové agenty nastavte rovnou na HTTPS.

## Co agent zjišťuje

| Oblast | Jak | Příklad výsledku |
|---|---|---|
| Nainstalované AI aplikace | registry Uninstall (stroj i uživatelé), balíčky AppX, známé složky ve všech profilech | ChatGPT, Claude Desktop, Codex, Copilot, Cursor, Windsurf, Kiro, Ollama, LM Studio… |
| AI agenti v příkazové řádce | npm, `~/.local/bin`, konfigurační složky | Claude Code, Codex CLI, Gemini CLI, Copilot CLI, opencode, Aider |
| Rozšíření editorů | `.vscode`, `.cursor`, `.windsurf`… | Copilot, Cline, Roo Code, Continue, Claude Code, Codex, Gemini, Amazon Q… |
| Lokální modely | `~/.ollama/models` | `llama3:8b`, `qwen2.5-coder:7b` |
| Intenzita používání | počet relací za 7 dní podle souborů s historií (obsah se nečte), doba běhu aplikací podle uživatele | „Claude Code: 14 relací, naposledy včera“ |
| **Riziková nastavení** | čtení konfigurací (viz níže) | `defaultMode=bypassPermissions`, `sandbox_mode=danger-full-access` |
| **Změny nastavení hned** | upozornění Windows na změnu souborů s nastavením a firemních politik (HKLM). Po ~2 s klidu agent znovu naskenuje, a když se změní nálezy nebo MCP servery, pošle hlášení hned, nejvýš jedno mimořádné za 30 s | zapnutý `bypassPermissions` je na nástěnce do pár sekund, jeho vypnutí také |
| **MCP servery** | konfigurace Claude Desktop/Code, Codex, Gemini, VS Code, Cursor, Windsurf, Cline, Roo, LM Studio | `nmap-mcp` se štítkem *network-scan*, `filesystem` na `C:\` |
| **Příkazy spuštěné AI agentem** | ETW jádra (start každého procesu včetně příkazového řádku, i u procesů běžících milisekundy), záložně snímky procesů | `codex.exe > codex-command-runner.exe > pwsh.exe > arp.exe` |
| Webové AI | DNS dotazy známých prohlížečů a mezipaměť DNS stanice (vzorek každých 5 min) | chatgpt.com, claude.ai, gemini.google.com… |
| Kdo | přihlášení uživatelé (relace), vlastník profilu | `FIRMA\novak` na `PC-UCETNI-03` |
| Oddělení (OU) | stav skupinových politik v registru stanice, bez dotazů do AD | stanice `Firma/Praha/IT`, uživatel `Firma/Účetnictví` |

### Riziková nastavení, která agent hlásí

- **Claude Code:** `bypassPermissions`, potvrzený `--dangerously-skip-permissions`, povolený libovolný `Bash(*)`/`PowerShell` nebo síťové příkazy (`nmap`, `ssh`, `curl`…), přístup k celému disku, auto-povolení MCP z repozitářů, hooky, přesměrovaný API endpoint. Prochází i nastavení jednotlivých projektů.
- **Codex:** `danger-full-access`, `approval_policy=never`, síť v sandboxu (i v profilech).
- **Gemini CLI:** režim YOLO, `autoAccept`.
- **VS Code / Cursor / Windsurf:** `chat.tools.autoApprove`, automaticky schválené příkazy terminálu (včetně zástupného `/.*/`), YOLO režim Cursoru.
- **MCP servery:** štítky *shell, network-scan, remote, filesystem(-broad), database, directory, infra, email, browser* a automatické schvalování nástrojů (Cline, Roo…).
- **Ollama** otevřená do sítě (`OLLAMA_HOST=0.0.0.0`).
- **Spuštění agenta s nebezpečným přepínačem** (`--dangerously-skip-permissions`, `--yolo`, `--full-auto`…).
- **Příkazy agentů:** skenování sítě, průzkum AD (`nltest`, `Get-ADComputer`…), vzdálené spouštění (`psexec`, `Enter-PSSession`), přístup k heslům, vypínání ochrany, kódované PowerShell příkazy, stahování.

U editorů (VS Code, Cursor) se zaznamenávají jen rizikové příkazy, protože jejich terminál používá i sám uživatel. U samostatných agentů (Claude Code, Codex…) se ukládají všechny příkazy spuštěné přes shell agenta. Vlastní pomocné procesy aplikací (runtime, MCP servery, kontroly verzí) se ukládají jen tehdy, když jsou rizikové.

Ze souborů se neposílají žádné hodnoty proměnných prostředí. Tokeny a hesla v argumentech MCP serverů i v zachycených příkazových řádcích se maskují (`***`): přepínače jako `--token`, dvojice `API_KEY=…`, hlavička `Authorization: Bearer …`, dlouhé klíče a přihlašovací údaje v URL.

## Instalace

Příkazy spouštějte z kořene rozbaleného repozitáře. Při prvním sestavení potřebujete internet. Pokud chcete sestavit obě instalační sady na jednom počítači, spusťte ve Windows `.\build.ps1 All` a přeneste příslušný balíček z `release/` na cílový počítač.

### 1. Server (Debian 12/13 amd64)

Na Debianu se systemd spusťte jako uživatel s přístupem k `sudo` nebo jako root. Skript připraví balíčky přes APT a nástroje Rustu, stáhne závislosti a sestaví server.

```bash
bash build.sh install
sudo systemctl status ai-observatory
sudo cat /etc/ai-observatory/server.env
```

Při první instalaci lze zvolit port, například `bash build.sh install 8090`. Pro instalaci z hotového balíčku přeneste na server `release/ai-observatory-server-debian.tar.gz` a ve složce s archivem spusťte:

```bash
tar xzf ai-observatory-server-debian.tar.gz
sudo bash debian/install.sh
```

Skript vytvoří systémového uživatele a službu `ai-observatory`. V `/etc/ai-observatory/server.env` najdete přihlášení do nástěnky (`AO_ADMIN_USER`, `AO_ADMIN_PASSWORD`) a token pro agenty (`AO_TOKEN`). Nástěnku otevřete na `https://SERVER:8080/`. Nahraďte `SERVER` názvem nebo IP adresou serveru. Instalátor nemění firewall. Port zpřístupněte jen v testovací síti.

Opakovaná instalace zachová konfiguraci i SQLite databázi v `/var/lib/ai-observatory/ao.db`. Adresu a port určuje `AO_LISTEN`, databázi `AO_DB` a dobu uchování historie `AO_RETENTION_DAYS` (výchozí hodnota 180 dní). Po změně nastavení použijte `sudo systemctl restart ai-observatory`. Logy zobrazíte příkazem `sudo journalctl -u ai-observatory -f`. Server odinstalujete pomocí `sudo bash deploy/debian/uninstall.sh` ze zdrojů nebo `sudo bash debian/uninstall.sh` z balíčku. Volba `--purge` smaže i konfiguraci a databázi.

#### Přihlášení, role a audit

Při prvním spuštění nad databází bez účtů vytvoří server správce z `AO_ADMIN_USER` (výchozí `admin`) a `AO_ADMIN_PASSWORD`. Platí to i po aktualizaci ze sdíleného hesla. Pro vzdálený přístup k nástěnce zapněte HTTPS podle následující části. V prohlížeči otevřete `/login` a po přihlášení zvolte **Změnit heslo**. Pak můžete původní heslo ze `server.env` odstranit. Změna proměnných při dalším startu existující účty ani hesla nepřepíše.

| Role | Oprávnění |
|---|---|
| Čtenář (`reader`) | Prohlížení dat, export CSV, změna vlastního hesla a odhlášení |
| Správce (`admin`) | Navíc nastavení, správa účtů, stav upozornění, audit, import z AD, změny stavu rizik, stažení agenta, mazání stanic, rušení vazby klíče a test upozornění |

V **Nastavení** na záložce **Účty** (`/accounts`) založte každému vlastní účet. Po vytvoření nebo resetu musí uživatel dočasné heslo nahradit vlastním a znovu se přihlásit. Nové heslo má alespoň 12 znaků a nejvýše 1 024 bajtů. Změna role, blokace, odblokování i změna hesla ukončí všechny relace daného účtu. Posledního aktivního správce nelze zablokovat ani převést na čtenáře. Pro případ ztráty hesla mějte druhého správce.

Relace vyprší po **8 hodinách nečinnosti** (`AO_SESSION_IDLE_SECONDS=28800`, lze změnit i v **Nastavení → Zabezpečení**). Tlačítko **Odhlásit se** ji zruší okamžitě. Cookie má příznaky `HttpOnly`, `Secure` a `SameSite=Strict`. Server ukládá jen otisk ID relace a pro hesla používá PBKDF2-HMAC-SHA256 s náhodnou solí a 600 000 iteracemi. Po chybě se odezva prodlouží. Po pěti chybách ze stejné IP za poslední minutu server další pokusy dočasně odmítá (HTTP 429).

**Skripty** mohou po nastavení `AO_BASIC_AUTH=1` poslat hlavičku Basic rovnou s požadavkem přes HTTPS. Výchozí stav je vypnuto. Bez této volby server hlavičku Basic ignoruje, takže přihlášení zapamatované prohlížečem ze starší verze nástěnky nebrání přihlášení formulářem. Platí stejná hesla, role a omezení pokusů. Dočasné heslo nejprve změňte v prohlížeči. Přepínač `AO_NO_AUTH=1` slouží pouze k místním testům na `127.0.0.1`. Správa účtů, audit, test upozornění a rušení vazby jsou v tomto režimu nedostupné. Přihlašování agentů se nemění.

**Přihlášení přes HTTP (jen vývoj a ladění).** Bez HTTPS se k nástěnce lze přihlásit jen přímo ze serveru (`127.0.0.1`). Na serveru bez grafického prostředí, nebo než zapnete HTTPS, lze přihlášení z jiných počítačů výslovně povolit v `server.env` volbou `AO_ALLOW_HTTP_LOGIN=1` a restartem služby. Heslo i přihlašovací cookie pak jdou po síti čitelně. Server to při startu vypíše do logu a přihlašovací stránka zobrazí upozornění. Ve výchozím stavu je volba vypnutá. Jakmile běží HTTPS, nemá účinek. Po zapnutí HTTPS ji odstraňte.

V **Auditu** (`/audit`) lze filtrovat podle účtu, IP, kódu akce nebo cíle. Uvidíte přihlášení včetně neúspěšných pokusů, odhlášení, otevření detailů stanic a uživatelů, exporty, zásahy správce a změny účtů. Neznámé přihlašovací jméno se neukládá. Záznamy starší než `AO_RETENTION_DAYS` (výchozí hodnota 180 dní, lze změnit i v **Nastavení → Data**) se mažou při startu a poté každou hodinu.

#### Nastavení v nástěnce

Správce nastaví přihlášení přes AD, upozornění, odhlášení po nečinnosti a retenci na stránce **Nastavení** (`/settings`), bez úprav `server.env` a bez restartu. Stránka je jen pro roli správce a v režimu `AO_NO_AUTH=1` je nedostupná. Týká se jen serveru: agenti z nástěnky nedostávají nic, jejich nastavení přichází dál jen z GPO a registru.

- **Hodnota v `server.env` má vždy přednost.** Pole je pak na stránce zamčené s poznámkou „nastaveno v server.env“. Přihlášení AD a každý kanál upozornění se berou celé z jednoho zdroje: jakmile `server.env` obsahuje kteroukoli proměnnou `AO_LDAP_*` (u kanálu jeho proměnné), hodnoty z nástěnky se pro tuto skupinu nepoužijí. Ostatní volby se zamykají jednotlivě. Stávající instalace s nastavením v `server.env` se tedy nezmění. Když nastavení z nástěnky server rozbije, vrátíte ho zápisem do `server.env` a restartem.
- **Uložení** projde stejnou kontrolou jako `server.env`. Neplatná skupina se neuloží vůbec a stránka ukáže chybu. Změna přihlášení AD ukončí relace všech účtů AD, místní účty zůstanou přihlášené. Změna kanálů frontu čekajících zpráv nemaže.
- **Neplatná hodnota uložená v databázi** start serveru nezastaví (na rozdíl od `server.env`). Dotčená funkce se vypne, chyba je v logu, na stránce Nastavení a u odkazu v nabídce je vykřičník.
- **Tajné hodnoty** (heslo servisního účtu, token bota, adresy webhooků) jdou jen zapsat. Na stránce se ukáže `••••` a pole **Změnit**, do HTML, auditu ani logu se hodnota nedostane.
- **Pozor: v databázi jsou tajné hodnoty uložené čitelně.** Kdo má kopii nebo zálohu `ao.db`, má i je. Databáze má být čitelná jen pro službu: instalátor zakládá `/var/lib/ai-observatory` s vlastníkem `ai-observatory` a právy `750`, tato práva nerozšiřujte. Zálohy chraňte stejně jako `server.env`. Kdo chce tajemství mimo databázi, nechá je v `server.env`.
- **Audit** zapíše `settings.change` se změněnými klíči, u běžných hodnot starou i novou hodnotu, u tajných jen „změněno“. Do auditu jdou i testy připojení, přihlášení, náhled členů a test kanálu, nikdy s heslem.

#### Přihlášení účtem Active Directory přes LDAPS

Volitelně lze vedle místních účtů použít jednu doménu AD. Nastavte ji v nástěnce (**Nastavení → Přihlášení**), nebo v `server.env` (má přednost). Bez adresy serveru LDAPS zůstává přihlášení pouze místní. Server se připojí k řadiči přímo jako přihlašovaný uživatel. Nepotřebuje servisní účet ani členství Debianu v doméně. Uživatel musí mít právo vyhledat vlastní účet a ověřit členství ve skupinách. Ponechte si funkčního místního správce pro případ výpadku AD.

V nástěnce vyplňte formulář a před uložením použijte **Otestovat připojení** a **Otestovat přihlášení**. Test proběhne s hodnotami z formuláře, nic neuloží a nevytvoří relaci. Test přihlášení ukáže, ve které skupině účet je, a výslednou roli. Certifikát CA se v nástěnce vkládá jako text PEM. V `server.env` upravte příklad podle své domény. `AO_LDAP_DOMAIN` obsahuje název NetBIOS a příponu UPN oddělené čárkou. Pro obě skupiny použijte úplná DN. Základ vyhledávání musí zahrnovat uživatelské účty v této doméně.

```ini
AO_LDAP_URL=ldaps://dc01.firma.example:636
AO_LDAP_DOMAIN=FIRMA,firma.example
AO_LDAP_BASE_DN=DC=firma,DC=example
AO_LDAP_ADMIN_GROUP=CN=AO-Admins,OU=Groups,DC=firma,DC=example
AO_LDAP_READER_GROUP=CN=AO-Readers,OU=Groups,DC=firma,DC=example
AO_LDAP_CA=/etc/ai-observatory/firma-ca.pem
AO_LDAP_MAX_SESSION=28800
# Volitelný servisní účet, jen pro čtení
# AO_LDAP_BIND_DN=CN=svc-ao,OU=Service,DC=firma,DC=example
# AO_LDAP_BIND_PASSWORD=...
```

**Servisní účet je volitelný.** Přihlášení uživatelů zůstává přímým ověřením jejich vlastním heslem. Servisní účet (DN nebo UPN, stačí běžný účet s právem čtení) server použije jen ke třem věcem: test připojení navíc ověří přihlášení servisního účtu a existenci základu hledání i obou skupin, **Náhled členů skupin** vypíše až 200 účtů z každé skupiny (jen čtení, nic se neimportuje), a každých 15 minut server ověří, zda přihlášené účty AD mají ještě členství a nejsou zakázané. Účtu, který členství ztratil nebo byl v AD zakázán, server ukončí relace a zablokuje ho do dalšího úspěšného přihlášení. Změnu role (čtenář ↔ správce) uplatní a relace také ukončí. Chyba servisního účtu nebo výpadek řadiče nikoho neodhlásí. Bez servisního účtu ověří test jen spojení, TLS a certifikát a ztráta členství se projeví až při dalším přihlášení (nejpozději po `AO_LDAP_MAX_SESSION`). Pokud servisní účet nesmí číst uživatelské účty v základu hledání, kontrola by je vyhodnotila jako bez členství: ověřte proto výsledek náhledu členů.

**Ověření TLS na Debianu.** Soubor s firemní CA ve formátu PEM musí být čitelný pro službu. Zkontrolujte důvěryhodnost řetězce i shodu názvu serveru. Pouhé zobrazení certifikátu úspěšné ověření nepotvrzuje. Přepínač [`-verify_return_error` v OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/) ukončí spojení při chybě ověření.

```bash
dc=dc01.firma.example
openssl s_client -connect "$dc:636" -servername "$dc" -verify_hostname "$dc" \
  -verify_return_error -CAfile /etc/ai-observatory/firma-ca.pem -brief </dev/null
```

Při úspěchu čekejte `Verification: OK`. Alternativně nahraďte `AO_LDAP_CA` proměnnou `AO_LDAP_PIN` s otiskem SHA-256 koncového certifikátu řadiče (64 hexadecimálních číslic, případně s dvojtečkami). Otisk získejte důvěryhodnou cestou od správce AD. U jeho kopie certifikátu v PEM jej vypíšete příkazem `openssl x509 -in dc01.pem -noout -fingerprint -sha256`. Při ověřování otiskem rozhoduje přesná shoda certifikátu a prokázání držení klíče, jméno a doba platnosti se samostatně nekontrolují. Při obnově certifikátu vyměňte i otisk.

Povoleno je jen `ldaps://` (výchozí port 636). Při neplatné konfiguraci v `server.env`, včetně nastavení obou způsobů ověření najednou, server odmítne start. Po změně `server.env` restartujte službu příkazem `sudo systemctl restart ai-observatory`. Změna v nástěnce platí ihned. Přihlášení otestujte přes HTTPS na `/login` a zkontrolujte roli v nabídce a účet v auditu.

- Přihlaste se jako `novak`, `FIRMA\novak` nebo `novak@firma.example`. Jméno před zavináčem musí odpovídat `sAMAccountName`. Přesná shoda s místním účtem má přednost. Při shodě krátkých jmen použijte pro AD tvar s doménou. Server po neúspěchu místního přihlášení heslo do AD nepošle.
- Server odmítne prázdné heslo a přes TLS provede simple bind s UPN. Ověří [identitu přihlášeného uživatele](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/faf0b8c6-8c59-439f-ac62-dc4c078ed715) a vyhledá účet podle `sAMAccountName` s [kontrolou vnořeného členství](https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax) přes `memberOf` a pravidlo `1.2.840.113556.1.4.1941`. Správce má přednost před čtenářem. Bez potvrzeného členství přístup nevznikne. Na celé ověření má server 5 sekund.
- Heslo AD se neukládá. V auditu se zobrazí například `FIRMA\novak (AD)`. Místní správce nemůže změnit heslo ani roli doménového účtu. Tyto účty se spravují v AD. V nástěnce uvidíte výsledek posledního ověření.
- Role se zjišťuje při každém přihlášení. Zjištěná změna role nebo ztráta členství ukončí dosavadní relace účtu. Nezávisle na aktivitě vyprší relace AD nejpozději po `AO_LDAP_MAX_SESSION` sekundách (výchozí hodnota 8 hodin). Platí i kratší limit nečinnosti. Restart serveru i uložení nastavení AD v nástěnce ukončí relace AD, místní relace zachová. Se servisním účtem se členství kontroluje i průběžně (viz výše).
- Neúspěšná přihlášení sdílejí limit místních účtů podle IP. Odmítnutí kvůli limitu se do auditu zapíše nejvýše jednou za minutu z každé IP. Při nedostupnosti řadiče nebo chybě ověření jeho certifikátu zůstávají místní účty dostupné.

#### HTTPS a přechod ze starších verzí

Pro instalaci z balíčku potřebujete OpenSSL. Při prvním spuštění instalátor vygeneruje certifikát s vlastním podpisem na 3 650 dní. Do SAN zahrne jméno serveru, dostupné plné jméno, IP adresy a místní smyčku. Zobrazí SHA-256 otisk certifikátu pro `--pin`. Před přihlášením ověřte v prohlížeči otisk proti výpisu na serveru. Aktualizace původní dvojici souborů zachová. Klíč musí být čitelný pro službu, chraňte ho stejně jako konfiguraci.

Při aktualizaci starší instalace HTTP zůstane původní konfigurace aktivní. Instalátor připraví dvojici souborů. Pro přechod ponechte starým agentům původní port a přesuňte nástěnku na HTTPS. Například v `/etc/ai-observatory/server.env` nastavte

```ini
AO_LISTEN=0.0.0.0:8443
AO_TLS_CERT=/etc/ai-observatory/server.crt
AO_TLS_KEY=/etc/ai-observatory/server.key
AO_LISTEN_HTTP=0.0.0.0:8080
```

Po restartu služby je nástěnka v tomto příkladu na `https://SERVER:8443/`. Pokud používáte `AO_DASHBOARD_URL`, změňte i tu. Port HTTP zpřístupňuje jen hlášení a `/health`. V seznamu stanic a v detailu ukazuje štítek **nešifrováno** poslední hlášení přijaté přes HTTP. Po převodu stanic odstraňte `AO_LISTEN_HTTP` a restartujte službu.

Server přijímá řetězec certifikátů PEM s certifikátem serveru na prvním místě a odpovídající nešifrovaný privátní klíč PEM. Samotné `AO_LISTEN` bez obou cest zachovává režim HTTP. Neúplná konfigurace, nečitelná dvojice nebo neshoda klíče zastaví start. Po výměně certifikátu aktualizujte otisk na stanicích. V nástěnce jej najdete u stažení agenta na stránce **Stanice**.

#### Volitelná upozornění ze serveru

Bez nastaveného kanálu server nic neposílá. Kanály a volby nastavte v nástěnce (**Nastavení → Upozornění**), nebo v `/etc/ai-observatory/server.env` (má přednost). Zapnout lze libovolnou kombinaci kanálů. **Zprávy pro Telegram, Slack, Discord a Teams procházejí cloudem zvolené služby.** Adresy webhooků a token bota chraňte jako hesla. V nástěnce má každý kanál tlačítko **Odeslat zkušební zprávu**, které odešle zprávu hned s hodnotami z formuláře, ještě před uložením. Uložený kanál začne doručovat do několika sekund, bez restartu.

```ini
# AO_TELEGRAM_BOT_TOKEN=123456:EXAMPLE
# AO_TELEGRAM_CHAT_ID=-1001234567890
# AO_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/EXAMPLE
# AO_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/EXAMPLE
# AO_TEAMS_WEBHOOK_URL=https://example.invalid/teams
# AO_WEBHOOK_URL=https://example.invalid/webhook
AO_NOTIFY_DETAIL=hosts
AO_NOTIFY_BATCH=60
AO_NOTIFY_STOP_DELAY=600
AO_WEBHOOK_MIN=high
# AO_NOTIFY_OFFLINE_HOURS=8
# AO_DAILY_DIGEST=08:00
# AO_DASHBOARD_URL=https://SERVER:8080
```

Odkomentujte jen vybrané řádky a nahraďte příklady skutečnými hodnotami.

| Kanál | Nastavení |
|---|---|
| Telegram | U [@BotFather](https://core.telegram.org/bots/tutorial) vytvořte bota příkazem `/newbot` a token uložte do `AO_TELEGRAM_BOT_TOKEN`. Pošlete botovi `/start` nebo jej přidejte do skupiny a pošlete v ní příkaz adresovaný botovi. Pro nového bota bez vstupního webhooku zavolejte [getUpdates](https://core.telegram.org/bots/api#getupdates) na `https://api.telegram.org/bot<TOKEN>/getUpdates`. Z příslušné zprávy zkopírujte `result[].message.chat.id` včetně případného mínusu do `AO_TELEGRAM_CHAT_ID`. URL s tokenem neukládejte do historie. |
| Slack | V aplikaci Slack aktivujte [Incoming Webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/), zvolte **Add New Webhook to Workspace**, vyberte kanál a adresu vložte do `AO_SLACK_WEBHOOK_URL`. |
| Discord | V nastavení serveru otevřete [Integrace a webhooky](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks), vytvořte webhook pro vybraný kanál a zkopírujte jeho URL do `AO_DISCORD_WEBHOOK_URL`. |
| Teams | V [Teams Workflows](https://learn.microsoft.com/en-us/connectors/teams/#when-a-teams-webhook-request-is-received) vytvořte tok, který přijme POST bez dalšího přihlašování a zveřejní Adaptive Card. Adresu uložte do `AO_TEAMS_WEBHOOK_URL`. |
| Obecný JSON | Do `AO_WEBHOOK_URL` zadejte adresu příjemce pro POST typu `findings`, `digest`, `station_key` nebo `test`. Pro WhatsApp použijte vlastní bránu, která spravuje přístup k WhatsApp Business API a šablony zpráv. Server tyto účty a šablony nespravuje. |

Po změně `server.env` spusťte `sudo systemctl restart ai-observatory`. V nástěnce otevřete **Nastavení → Stav upozornění** (`/notifications`, jen správce) a stiskněte **Odeslat zkušební zprávu**. Po obnovení stránky uvidíte pro každý kanál počet zpráv ve frontě, poslední doručení, poslední chybu a celkový počet zahozených zpráv. Test vyžaduje přihlášení a odešle na všechny zapnuté kanály zprávu bez údajů o stanicích a uživatelích.

- **Agent zastaven** se na nástěnce a v historii objeví ihned. S upozorněním `station.stop` (vysoká závažnost) server počká standardně 10 minut. Prodlevu nastavíte v sekundách přes `AO_NOTIFY_STOP_DELAY`. Pokud před jejím uplynutím přijde start, obnovení, běžné hlášení nebo vypnutí počítače, server upozornění zruší. Krátký restart služby při aktualizaci tak zprávu nevyvolá. Opakované hlášení o zastavení ani restart serveru neposouvají původní termín. Po uplynutí prodlevy se upozornění zařadí do běžného slučování podle `AO_NOTIFY_BATCH`. Hodnota `AO_NOTIFY_STOP_DELAY=0` ho do slučování zařadí hned.
- **Nedostupná stanice** může vyvolat jedno upozornění za výpadek. Například pro upozornění po více než osmi hodinách ve stavu **Nedostupná** nastavte `AO_NOTIFY_OFFLINE_HOURS=8` a `AO_WEBHOOK_MIN=medium` nebo nižší. Tato událost má střední závažnost (`station.missing`). Počet hodin je celé číslo, výchozí `0` upozornění na nedostupnost vypíná.
- **Slučování zpráv** nastavíte v sekundách přes `AO_NOTIFY_BATCH`. První nový nebo znovu otevřený nález či upozornění na stav stanice spustí v každém kanálu okno dlouhé standardně 60 sekund. Další události okno neprodlužují. Po jeho konci odejde společná zpráva. Hodnota `0` vypíná slučování mezi hlášeními. Rozpracované okno přežije restart včetně původního času uzavření.
- **Závažnost** vybírá `AO_WEBHOOK_MIN` s možnostmi `info`, `low`, `medium` a výchozí `high`. Žádoucí nastavení, politiky prohlížečů a zmírněné nálezy se vynechávají. Zpráva ukazuje počet stanic a počty nálezů podle závažnosti. Druhy rizik řadí podle počtu různých stanic. U každého uvádí název z katalogu (u neznámého kód) a nejvyšší zjištěnou závažnost.
- **Podrobnosti** určuje `AO_NOTIFY_DETAIL` pro všechny kanály. Volba `counts` vynechá jména stanic a uživatelů. Odkaz vede na Stanice, pokud zpráva obsahuje změnu dostupnosti, jinak u nálezů na Rizika. Výchozí `hosts` přidá až deset stanic a počet dalších. Při jediné stanici vede odkaz přímo na její detail. `users` přidá i uživatele uvedených stanic. Nikdy se neposílají obsahy nastavení, detaily nálezů, příkazy ani poznámky. Adresu nástěnky lze změnit přes `AO_DASHBOARD_URL`, jinak vychází z `AO_LISTEN` a při naslouchání na všech rozhraních ze jména serveru v systemd.
- **Denní souhrn** zapíná `AO_DAILY_DIGEST` ve tvaru `HH:MM` podle místního času serveru. Obsahuje přehled druhů rizik a součty od minulého souhrnu (poprvé za 24 h) bez jmen stanic a uživatelů. Zahrnuje nové, znovu otevřené, vyřešené a krátkodobé nálezy od nízké závažnosti a počty stanic bez hlášení déle než 24 hodin i počítačů z AD, které se dosud neohlásily.
- **Doručování** zachovává v každém kanálu pořadí zpráv. Zdržení jednoho kanálu neblokuje ostatní. Telegram dostane nejvýše jednu zprávu za 3 sekundy, ostatní nejvýše jednu za sekundu. To platí i pro části dlouhých zpráv. Při změně adresy kanálu se čekající zprávy doručí na novou adresu. Zpřísnění úrovně podrobností platí i pro zprávy ve frontě.
- **Při výpadku** se po neúspěšném pokusu čeká postupně 5 sekund, 30 sekund, 2 minuty, 10 minut, 30 minut a dále vždy hodinu. Časový limit požadavku je 5 sekund. U HTTP 429 se čekání prodlouží podle [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3) nebo [parameters.retry_after](https://core.telegram.org/bots/api#responseparameters) Telegramu. Po třetí trvalé chybě HTTP 4xx (kromě 408 a 429) server zprávu zahodí, zvýší počítadlo a pokračuje další zprávou. Po 24 hodinách od zařazení (u skupiny od první události) zpráva propadne a server ji započítá mezi zahozené.
- **Přechod z verze databáze 9** zachová čekající zprávy i jejich termíny opakování. Starší zprávy neobsahují kódy rizik, proto se názvy zobrazí až u nově zařazených zpráv.
- **Přechod z verze databáze 8** vyžaduje u Teams přesun adresy do `AO_TEAMS_WEBHOOK_URL`. Proměnná `AO_WEBHOOK_URL` nyní vždy znamená obecný JSON. Starší zprávy bez určeného kanálu mohou obsahovat uživatele, proto se při migraci 9 ponechají do konce retence bez odeslání.

### 2. Zkouška na jedné stanici (Windows 10/11 x64)

Na stránce **Stanice** stáhněte agenta a instalační skript do stejné složky. V PowerShellu jako správce použijte adresu serveru a ověřený otisk. Skript si vyžádá token. Pro přechodné nastavení výše platí příkaz

```powershell
.\Install-AOAgent.ps1 -Server https://SERVER:8443 -Pin OTISK_SHA256
```

Pro čerstvou instalaci změňte v příkazu port na `8080`. Pokud máte balíček `release/ai-observatory-agent-windows.zip`, rozbalte ho a spusťte stejný příkaz v jeho složce. Kompilátor nepotřebujete. Ze zdrojů nejdřív spusťte `.\build.ps1 Agent` a přejděte do `release/windows`. Zkratka `.\build.ps1 Install` zatím podporuje jen HTTP.

Stav služby ověříte příkazem `& "$env:ProgramFiles\AIObservatory\ao-agent.exe" status`. Ve složce s binárkou můžete po konfiguraci služby použít také

```powershell
.\ao-agent.exe scan    # vypíše souhrn hlášení včetně OU bez odeslání (--json celé hlášení)
.\ao-agent.exe send    # jednorázově odešle hlášení podle nastavení v registru
.\ao-agent.exe status  # diagnostika: služba, verze, poslední odeslání a chyba, ETW, spojení se serverem
.\ao-agent.exe watch   # živě ukazuje příkazy spouštěné AI agenty
```

### 3. Nasazení přes AD (GPO)

1. Zkopírujte obsah `release/windows/` do `\\DOMENA\NETLOGON\AIObservatory\`. Zápis povolte jen správcům.
2. V předvolbách počítače nastavte pod `HKLM\SOFTWARE\AIObservatory` hodnoty `ServerUrl` a `Token` typu REG_SZ, případně `IntervalMinutes` typu REG_DWORD a pro `https://` server `ServerCertSha256` typu REG_SZ (otisk certifikátu, viz níže). Podklíč `Station` nenastavujte, ten si agent vytvoří sám.
3. Na testovací OU přidejte `Install-AOAgent.ps1` bez parametru `-Server` do *Konfigurace počítače → Zásady → Nastavení systému Windows → Skripty → Po spuštění → PowerShell*. Skript hledá binárku vedle sebe, poté v uvedené složce NETLOGON. Jinou složku lze zvolit parametrem `-Share`.
4. Po restartu ověřte službu **AI Observatory Agent** a log v `C:\ProgramData\AIObservatory\`.

Skript si při prvním běhu zaregistruje naplánovanou úlohu **\AI Observatory\Update** (SYSTEM, při startu a každou hodinu), která ho znovu spouští ze sdílené složky. Novou verzi proto nasadíte jen výměnou `ao-agent.exe` ve sdílené složce. Stanice si ji vezmou do hodiny, bez restartu a bez odinstalace. Při shodné binárce se nic nestane. Pro odinstalaci nahraďte instalační skript souborem `Uninstall-AOAgent.ps1`, který odstraní i úlohu, konfiguraci a logy.

Agent hlásí každých 15 minut, poprvé do přibližně 5 sekund po startu služby. Každé hlášení nese stav stanice (`start` po startu agenta, `stop` při zastavení služby, `shutdown` při vypnutí nebo restartu Windows, `resume` po probuzení ze spánku nebo skoku systémových hodin, např. po obnově snapshotu VM), nastavený interval a čas startu Windows. Hlášení o zastavení se posílá nejvýš 2 s a zastavení služby neprodlouží. Při aktualizaci přes `ao-agent install` (i naplánovanou úlohou GPO) se `stop` neposílá, nová verze hned pošle `start`. Opakuje inventář posledního skenu, takže ho bez potíží přijme i server, který stav ještě nezná. `ao-agent status` ukáže poslední odeslaný stav. Neodeslané události ukládá do `spool.json` s limitem 1 MiB. Server podle `report_id` rozpozná opakované doručení stejné dávky.

### Zabezpečení spojení (TLS a klíč stanice)

**Klíč stanice.** Při instalaci (nebo když chybí) agent vygeneruje náhodný 256bitový klíč a uloží ho do `HKLM\SOFTWARE\AIObservatory\Station` (hodnota `Key`). Podklíč má vlastní oprávnění jen pro SYSTEM a Administrators, běžný uživatel ho nepřečte (na rozdíl od `Token`). Klíč odchází s každým hlášením v hlavičce `X-AO-Station-Key`. Agent ho nikdy nevypisuje do logu ani do `status`, ukazuje jen otisk, např. `klíč stanice:  nastaven, otisk 3f2a 9c1b 77d0 e412`. Server nejdřív ověří sdílený token. Při prvním přijatém hlášení s klíčem uloží ke jménu stanice jen otisk SHA-256 klíče a čas vazby. Zkrácený otisk v detailu porovnejte s výpisem `ao-agent status`. Při prvním kontaktu rozhoduje první přijatý klíč, proto před nasazením chraňte přístup k serveru a sdílenému tokenu.

- **Starý agent** může posílat bez klíče, dokud stanice nemá vazbu. V seznamu stanic i detailu má štítek „bez klíče“. Po přechodu všech stanic nastavte v `server.env` volbu `AO_REQUIRE_STATION_KEY=1` a restartujte službu. Pak i první hlášení bez klíče skončí chybou 403.
- **Návrat ke starší verzi agenta** (např. starší `ao-agent.exe` ve sdílené složce GPO) posílá hlášení bez klíče. U svázané stanice ho server odmítne, je proto potřeba nejdřív zrušit vazbu.
- **Odmítnuté hlášení** u svázané stanice s jiným nebo chybějícím klíčem vrátí 403. Stav stanice ani události se nezmění. V detailu uvidíte počet a posledních pět pokusů s časem, IP a případným zkráceným otiskem. Platí retence `AO_RETENTION_DAYS`. Server zaznamená každý pokus. První odmítnutí za stanici oznámí hned. Další pokusy shrne nejvýš jednou za hodinu pro každý kanál. Po deseti odmítnutích tak přijde první upozornění a po hodině souhrn zbývajících devíti, i když už další pokus nepřijde. Počítadlo přežije restart. Upozornění `station_key` obsahuje počet pokusů (`count`) bez IP a otisku, v režimu `counts` i bez jména. Neplatný formát klíče vrací 400, neplatný sdílený token 401.
- **Zrušení vazby** vyžaduje přihlášení. V detailu stanice rozbalte **Zrušit vazbu klíče**, napište jméno stanice a potvrďte. Historie zůstane zachovaná. Další přijaté hlášení s klíčem vytvoří novou vazbu. Úplné smazání stanice odstraní i vazbu a odmítnuté pokusy.
- **Opakovaná instalace** (GPO skript při každém startu, hodinová úloha, `ao-agent install` přes starou verzi) klíč nemění.
- **Odinstalace** (`ao-agent uninstall` i s `--purge`, `Uninstall-AOAgent.ps1`) klíč smaže. Po nové instalaci má stanice nový klíč, proto je potřeba na serveru zrušit její starou vazbu, jinak server hlášení odmítne. Totéž platí po reinstalaci Windows nebo obnovení stanice z image.
- Neplatnou hodnotu `Key` (ruční úprava) agent nahradí novým klíčem. I pak je potřeba vazbu zrušit.
- `ao-agent send` spuštěný bez práv správce klíč nepřečte a hlášení odejde jako od agenta bez klíče.
- Klíč odchází jen na server uvedený v `ServerUrl` v registru. Při `ao-agent send --server …` nebo proměnné `AO_SERVER` s jinou adresou (např. zkušební server) se klíč neposílá a `send` to vypíše.

**TLS s ověřením otisku.** Pro `https://` adresu uložte SHA-256 otisk certifikátu serveru do `ServerCertSha256`. Agent pak věří **jen tomuto certifikátu**. Certifikační autority, jméno serveru ani doba platnosti nehrají roli, stačí tedy certifikát podepsaný sám sebou. Spojení s jiným certifikátem agent odmítne ještě před odesláním tokenu a `status` ukáže `OTISK NESOUHLASÍ` i s otiskem, který server předložil. Při výměně certifikátu na serveru proto nejdřív rozešlete nový otisk.

```powershell
# Otisk z certifikátu (PowerShell), na Debianu: openssl x509 -in cert.pem -noout -fingerprint -sha256
(New-Object Security.Cryptography.X509Certificates.X509Certificate2 .\server.crt).GetCertHashString('SHA256')
# Jedna stanice (jako správce), oddělovače : jsou povolené
.\ao-agent.exe install --server https://SERVER:8443 --token TOKEN --pin 3F2A9C1B...
# Nebo instalační skript (ručně i v GPO)
.\Install-AOAgent.ps1 -Server https://SERVER:8443 -Pin 3F2A9C1B...
```

- Bez otisku se chování nemění. `http://` funguje jako dřív, `status` u něj ukáže `šifrování: NEŠIFROVANÉ SPOJENÍ` a ve výsledku upozornění „nešifrované spojení“ (výsledek zůstává v pořádku).
- `https://` bez otisku ověřuje certifikát podle veřejných certifikačních autorit přibalených v agentovi. Firemní CA ani úložiště certifikátů Windows se nepoužívají, pro interní server proto otisk nastavte.
- Otisk spolu s adresou `http://` agent odmítne jako chybu nastavení, aby se ověření potichu nevypnulo. Totéž platí pro neplatný otisk a pro `ServerCertSha256` jiného typu než REG_SZ (např. REG_BINARY z předvoleb GPO): agent nic neodešle a `status` ukáže chybu nastavení. `--no-pin` otisk odstraní.
- Výměnu klíčů v TLS zatím agent nedělá post-kvantově (knihovna *ring* to neumí). Zaznamenaný provoz by tedy v budoucnu mohl rozšifrovat kvantový počítač. U dat agenta (inventář a nastavení, token a klíč lze vyměnit) to považujeme za malé riziko.

## Aktualizace (bez přeinstalace)

Postup je vždy stejný: opravit, commitnout, na serveru stáhnout a sestavit. Data, hesla, token i port zůstávají.

```bash
# Debian: stáhne změny z gitu, sestaví server i agenta pro Windows, vymění binárky a restartuje službu
bash build.sh update
```

V nástěnce otevřete **Stanice → Stáhnout agenta**. Najdete tam číslo sestavení, `ao-agent.exe` a skripty pro instalaci i odinstalaci přes GPO.

Odkaz **Jiná verze agenta** na Přehledu a ve Stanicích otevře počítače, které se ohlásily za posledních 30 dní a uvedly odlišnou verzi nebo ji neuvedly. Porovnává se celý řetězec verze včetně buildu. Rozdíl sám o sobě neurčuje stáří. Pro starší hlášení změňte období ve filtru a klikněte na **Filtrovat**.

- **Testovací stanice:** stáhněte `ao-agent.exe` z nástěnky a jako správce spusťte `.\ao-agent.exe install`. Služba se zastaví, exe se vymění a služba se znovu spustí. Konfigurace zůstane v registru.
- **Stanice přes GPO:** nahrajte nový `ao-agent.exe` do `\\DOMENA\NETLOGON\AIObservatory\`. Naplánovaná úloha ho do hodiny nasadí.

Verze má tvar `3.0.0-alpha.1+<commit>.<čas UTC>` (s příponou `-dirty` u necommitnutých změn). Uvidíte ji v nástěnce u každé stanice, v patičce nástěnky (server), v `ao-agent status` a na `https://SERVER:8080/health` při nové instalaci.

Časem v buildu je čas commitu, ne čas sestavení, takže dvě sestavení stejného commitu mají stejnou verzi i stejné bajty (viz [Ověření binárek](#ověření-binárek-otisky-sbom-podpis)).

Databáze se při spuštění nového serveru sama převede na nové schéma (číslované migrace). Starší server novější databázi odmítne otevřít, místo aby ji poškodil.

## Nástěnka

Nabídka je rozdělená do skupin. **Monitoring:** Přehled, Stanice, Pokrytí, Webové AI. **Inventář:** Uživatelé, Nástroje, MCP servery. **Rizika:** Rizika, Příkazy agentů, Katalog rizik. Správce navíc vidí skupinu **Správa** s Auditem a Nastavením. Nastavení má záložky Přihlášení, Účty, Upozornění, Stav upozornění, Zabezpečení a Data. Ve Stanicích je export do CSV (pro Excel, oddělovač `;`).

**Vzhled:** nástěnka má světlý a tmavý režim. Výchozí volba **podle systému** se řídí nastavením Windows nebo prohlížeče, přepínač se třemi ikonami (monitor = podle systému, slunce = světlý, měsíc = tmavý, název se ukáže po najetí myší) v horní liště vpravo (vedle účtu a odhlášení) a na přihlašovací stránce uloží volbu do cookie `ao_theme` v tomto prohlížeči na rok. Tlačítkem vlevo v horní liště lze levý panel sbalit na ikony (název stránky se ukáže po najetí myší), volba se uloží do cookie `ao_rail`. Obojí funguje bez JavaScriptu. Tisk je vždy světlý, bez nabídky a horní lišty. Barvy textu splňují kontrast WCAG 2.2 AA (4,5 : 1), okraje polí, fokus a sloupce grafů 3 : 1 (další řady časového grafu mají legendu a popisky hodnot), kontroluje to automatický test nad stylopisem. Přechody barev se vypnou, když systém žádá omezení animací. Režim vysokého kontrastu Windows má doplněná pravidla, ve skutečném prohlížeči zatím není ověřen.

V tabulkách i upozorněních se stanice řadí přirozeně (LAB2 před LAB10). Všechny formuláře POST v nástěnce odmítají cizí původ podle hlaviček `Sec-Fetch-Site` a `Origin`, pokud je klient posílá.

Na **Přehledu** najdete hned pod souhrnnými počty riziková nastavení a poslední příkazy s názvy stanic. Kliknutím na počet vysokých rizik, vysoce rizikových příkazů nebo zmírněných nálezů otevřete odpovídající seznam. Tabulky na Přehledu ukazují vždy pět řádků na stránku. Dlouhý příkaz lze rozbalit. Výchozí filtry jsou sbalené, po změně zůstanou viditelné.

Menší grafy jsou vidět přímo pod tabulkami. Sloupce odpovídají právě zobrazeným nástrojům a službám. Při jediném denním souhrnu se zobrazí počty, po druhém přibude časový graf za posledních 90 dní.

- **Filtry na všech stránkách:** období, OU stanice včetně podřízených oddělení, nástroj, závažnost a hledání ve stanici, uživateli i příkazu. Sloupce lze řadit, dlouhé tabulky se stránkují a odkaz s filtry jde poslat dál. Příkazy agentů ve výchozím stavu ukazují střední a vyšší závažnost, opakované příkazy se slučují s počtem.
- **Online X / Y** na Přehledu počítá stanice, jejichž poslední hlášení je mladší než dva intervaly hlášení plus 5 minut. Bez uvedeného intervalu server počítá s 15 minutami, tedy s limitem 35 minut. Hlášení o vypnutí nebo zastavení služby má přednost a platí do dalšího hlášení. Po dosažení limitu bez rozloučení je stanice **Nedostupná**. Samotné ticho nedokládá vypnutí počítače.
- Kliknutím na počet u **Online**, **Vypnuto**, **Agent zastaven** nebo **Nedostupná** otevřete odpovídající seznam **Stanice**. Stav lze filtrovat a u každé stanice vidíte, od kdy platí. V detailu je čas spuštění Windows, pokud jej agent oznámil, a historie změn za 7 dní. Časy změn vycházejí z příjmu na serveru. Výpadek se počítá od vypršení limitu, server ho kontroluje každou minutu. U staršího agenta lze určit jen dostupnost podle hlášení.
- V seznamu **Stanice** je u každého počítače jen počet různých AI nástrojů. Jejich názvy najdete po kliknutí na název počítače v jeho inventáři.
- Do počtů stanic a uživatelů s AI vstupují instalace AI nástrojů včetně rozšíření. Samotný VS Code je jen hostitel. V inventáři stanice zůstává, do adopce se nezapočítává. Totéž platí pro samostatné záznamy modelů.
- Graf **Vývoj adopce AI za 90 dní** zohledňuje nástroj a OU stanice. K instalacím přidává i nástroje se zaznamenanou dobou běhu v daný den, a to u odhadů i měřených dnů. Každou stanici a uživatele započítá jen jednou. Dnešek se aktualizuje při startu serveru a potom každou hodinu. Souhrny se uchovávají podle `AO_RETENTION_DAYS`, výchozí hodnota je 180 dní.
- Chybějící dny server odhaduje z prvního výskytu dochovaných instalací, doby běhu a časů nálezů podle současné OU. Odinstalované nástroje bez záznamu o běhu a někdejší zařazení do oddělení nelze zpětně určit. Uzavřené denní souhrny neobsahují jména a po smazání stanice se nepřepočítávají.
- V **Rizicích** otevřete nález kliknutím na název. Detail ukáže vysvětlení, postup nápravy a případnou ukázku nastavení. Riziko lze přijmout s poznámkou nebo vrátit mezi nové. Jakmile nový nález v hlášení stanice chybí, server ho označí jako vyřešený a uloží čas tohoto hlášení. Při návratu se znovu otevře. Přijetí zůstane v platnosti i po dočasném zmizení.
- Rizika a detaily stanic i uživatelů ukazují za aktivními nálezy šedě i vyřešené, od nejnovějšího zmizení. Období se u nich počítá podle zmizení, bez omezení je to posledních 30 dní. Volba **Jen aktivní** je skryje. CSV doplňuje čas zmizení a počet sekund od posledního otevření. Při přechodu z verze databáze 6 mohou být doby starších nálezů jen odhadem podle prvního a posledního dochovaného výskytu.
- Na Přehledu odkaz na krátkodobá rizika ukáže jednotlivé výskyty kratší než 24 hodin ukončené v posledních 7 dnech, včetně opakovaných.
- Přehled počítá vysoká rizika jen u nových aktivních nálezů. Rizika zmírněná firemní politikou ukazuje zvlášť. V seznamu a detailu nálezu najdete původní závažnost a zdroj politiky. Po odstranění politiky rozhoduje nové hlášení agenta. Přijaté, zmírněné a vyřešené nálezy najdete filtrem stavu v Rizicích. Pro žádoucí nastavení zvolte **Vše včetně info**. **Katalog rizik** vysvětluje také štítky příkazů a MCP.
- **AI v prohlížečích** na Přehledu odděluje DNS dotazy na webové služby od politik vestavěných funkcí. U každé zjištěné dvojice služby a prohlížeče uvádí počet různých stanic a poslední den výskytu. Webové AI a detail stanice ukazují rozpis po stanicích. V souhrnu za službu se každá stanice počítá jednou i při více prohlížečích. CSV zachová původní řádek za stanici, den a doménu a přidá sloupec `browsers`.
- **Politiky vestavěných funkcí AI** na Přehledu vycházejí z posledního hlášení počítače. Sledují [ikonu Copilotu na liště Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/microsoft365copilotchaticonenabled), Gemini v Chrome, [Leo v Brave](https://github.com/brave/brave-core/blob/master/components/policy/resources/templates/policy_definitions/BraveSoftware/BraveAIChatEnabled.yaml) a [chatbot v postranním panelu Firefoxu](https://mozilla.github.io/policy-templates/#aicontrols) (také [starší politiku GenerativeAI](https://mozilla.github.io/policy-templates/#generativeai)). Bez zákazu zahrnuje i nenastavenou politiku. U Firefoxu může uživatel neuzamčenou volbu změnit. Skrytí ikony ani vypnutí funkce samo o sobě neblokuje web služby. Filtr OU zahrnuje podřízená oddělení. Uživatelské politiky (HKCU) najdete v detailu stanice a uživatele. Politiky nevstupují do počtů rizik.
- **Firefox** na Windows podle [pravidel Mozilly pro GPO](https://github.com/mozilla-firefox/firefox/blob/release/toolkit/components/enterprisepolicies/WindowsGPOParser.sys.mjs) upřednostňuje celou stejnojmennou politiku počítače před uživatelskou. V rámci jedné politiky má chat vlastní výjimku. U `AIControls` má `SidebarChatbot` přednost před `Default` a přebírá jeho `Locked`, pokud nemá vlastní. U `GenerativeAI` má `Chatbot` přednost před `Enabled`. [Aktuální Firefox](https://github.com/mozilla-firefox/firefox/blob/release/browser/components/enterprisepolicies/Policies.sys.mjs) při přítomnosti `AIControls` ignoruje `GenerativeAI`. Agent odhaduje stav z registru podle těchto pravidel. U starších verzí nebo neplatných nastavení ověřte výsledek v `about:policies`.
- **Pokrytí:** stanice, které nehlásí déle než 24 hodin nebo 7 dní. Po nahrání exportu počítačů z AD (CSV, příkaz je přímo na stránce) ukáže procento pokrytí a seznam počítačů bez agenta.
- **Verze agenta** lze porovnat na Přehledu a ve Stanicích. Instalační soubory najdete ve Stanicích.
- Na 300 stanicích a 360 000 záznamech příkazů se stránky načítají zhruba za 0,01–0,5 s a vykreslování nebrzdí příjem hlášení (syntetická data).

Pro smazání historie otevřete detail stanice a dole vyberte **Smazat data stanice…**. Na potvrzovací stránce opište název stanice. Smazání je nevratné. Agent zůstane nainstalovaný a při dalším hlášení vznikne nový záznam.

## Ověření binárek (otisky, SBOM, podpis)

Správce může ověřit, že `ao-agent.exe` na stanicích vznikl z určitého commitu. `.\build.ps1 All` i `bash build.sh` zapíšou vedle balíčků:

- `release/SHA256SUMS`: SHA-256 všech výstupů ve tvaru `sha256sum` (`windows/ao-agent.exe`, `debian/ao-server`, oba archivy, skripty, SBOM),
- `release/sbom.json`: seznam všech knihoven (SBOM) ve formátu CycloneDX 1.5.

**Otisky.** Na Debianu `cd release && sha256sum -c SHA256SUMS`, ve Windows `Get-FileHash .\release\windows\ao-agent.exe` (PowerShell vypíše velká písmena, hodnota je stejná). Na stanici vypíše `ao-agent.exe status` cestu programu a jeho SHA-256:

```
AI Observatory agent 3.0.0-alpha.1+724b3c8.20261229T1622
  program:       C:\Program Files\AIObservatory\ao-agent.exe
  SHA-256:       <64 hex znaků, malými písmeny>
```

Hodnota musí odpovídat řádku `windows/ao-agent.exe` v `SHA256SUMS` daného sestavení. Nástěnka otisk zatím neukazuje, hlášení ho neobsahuje.

**Reprodukovatelné sestavení.** Stejný commit sestavený stejnou verzí Rustu dá bajtově shodné `ao-agent.exe` a `ao-server`, v jakékoli složce a pod jakýmkoli účtem. Čas ve verzi, v hlavičce PE (`SOURCE_DATE_EPOCH`) i v archivech je čas commitu. Cesty ke zdrojům a ke složce cargo se v binárce nahradí pevnými `/build` a `/cargo` (`--remap-path-prefix`), takže binárka neobsahuje ani jméno uživatele, který ji sestavil. Postup ověření:

```powershell
git checkout 724b3c8                     # commit z verze agenta (část za „+“ před tečkou)
$env:AO_RUST_TOOLCHAIN = '1.101.0'       # verze rustc ze sbom.json (metadata.tools)
.\build.ps1 All                          # pak porovnejte release\SHA256SUMS
.\build.ps1 Reproduce                    # nebo: sestaví commit podruhé v jiné složce a porovná všechny soubory
```

Na Debianu totéž dělá `bash build.sh reproduce` a verzi Rustu volí stejná proměnná `AO_RUST_TOOLCHAIN`. Zig a cargo-zigbuild má `build.ps1` pevně dané (verze a SHA-256). Na Debianu se verze `musl-tools` a `gcc-mingw-w64-x86-64` zapíšou do SBOM.

Sestavení ve Windows a na Debianu se **liší** a lišit budou. Windows překládá a linkuje přes Zig (clang, lld), Debian přes gcc, musl-gcc, mingw a GNU ld. Jiný linker a jiný překladač C (pro *ring*) dávají jiné bajty i ze stejného kódu. V binárce jsou navíc cesty ke zdrojům z hlášení o pádu programu s oddělovači dané platformy (`agent\src\main.rs` a `agent/src/main.rs`), přemapování mění jen jejich začátek. Shoda proto platí v rámci jedné platformy. Porovnávejte sestavení z Windows s Windows a z Debianu s Debianem. Ve Windows je shoda ověřená (viz *Stav ověření*), na Debianu zatím ne.

**SBOM.** `release/sbom.json` obsahuje každý balíček z `Cargo.lock` s verzí, licencí (z manifestu balíčku přes `cargo metadata`), SHA-256 staženého balíčku `.crate` (stejná hodnota jako `checksum` v `Cargo.lock`), odkazem ke stažení a stromem závislostí. Uvádí i verzi rustc a dalších nástrojů, které sestavení vytvořily. Vytváří ho malý program `buildtools/`, který se na stanice nedostane. Přehled licencí:

```powershell
(Get-Content .\release\sbom.json -Raw | ConvertFrom-Json).components |
    Select-Object name, version, @{n='licence'; e={ $_.licenses[0].expression }} | Format-Table
```

Shodu s crates.io ověříte stažením balíčku z `externalReferences` a porovnáním jeho SHA-256 s `hashes`.

**Podpis (volitelný).** Bez certifikátu se nic nepodepisuje a sestavení proběhne beze změny. S certifikátem pro podpis kódu (`.pfx` s klíčem) ho `build.ps1` podepíše:

```powershell
$env:AO_SIGN_PFX = 'D:\podpis\firma-code-signing.pfx'
$env:AO_SIGN_PASSWORD = Read-Host 'Heslo k PFX'         # jen proměnná prostředí, nikdy parametr
$env:AO_SIGN_TIMESTAMP_URL = 'http://timestamp.digicert.com'   # volitelně: podpis platí i po vypršení certifikátu
.\build.ps1 All
Get-AuthenticodeSignature .\release\windows\ao-agent.exe | Format-List Status, SignerCertificate
```

Použije se `signtool.exe` nebo `osslsigncode`, pokud jsou v PATH (nebo v `AO_SIGNTOOL`), jinak vestavěný `Set-AuthenticodeSignature`. Pozor, `signtool` a `osslsigncode` dostanou heslo jako argument, na sdíleném počítači ho tak uvidí jiní správci v seznamu procesů. Podpis změní soubor, proto `release/windows/` obsahuje navíc `ao-agent-unsigned.exe`. Ten se nenasazuje a slouží k porovnání se sestavením ze zdrojů. Oba soubory jsou v `SHA256SUMS`. `status` na stanici ukáže otisk podepsaného souboru.

Instalační skript umí nepodepsanou binárku odmítnout. Kontrola proběhne na místní kopii, kterou pak skript spustí:

```powershell
# Jen binárka podepsaná tímto certifikátem (otisk SHA-1, při výměně certifikátu více otisků oddělených čárkou)
.\Install-AOAgent.ps1 -SignerThumbprint 0123456789ABCDEF0123456789ABCDEF01234567
# Jakýkoli platný podpis, kterému Windows důvěřuje
.\Install-AOAgent.ps1 -RequireSignature
```

Parametr předejte i ve skriptu po spuštění v GPO. Skript ho uloží do naplánované úlohy aktualizace, takže kontrolou projde i každá další verze ze sdílené složky. Certifikátu musí stanice důvěřovat: veřejná certifikační autorita, firemní CA, nebo vlastní certifikát rozeslaný přes GPO do *Důvěryhodní vydavatelé* a *Důvěryhodné kořenové certifikační autority*. Podpis certifikátem, kterému stanice nedůvěřuje, skript odmítne i se správným otiskem. Otisk certifikátu zjistíte příkazem `(Get-AuthenticodeSignature .\ao-agent.exe).SignerCertificate.Thumbprint`.

## Omezení, o kterých je dobré vědět

- **Detekuje, neblokuje.** K blokování slouží firemní politiky nástrojů (např. `C:\Program Files\ClaudeCode\managed-settings.json` pro Claude Code; agent ukazuje, kde je nasazená), AppLocker a firewall.
- **Webové AI** pokrývají jen domény z [katalogu agenta](agent/src/catalog.rs). Dotaz DNS může vzniknout na pozadí a nedokládá návštěvu, přihlášení ani použití AI. Agent pod SYSTEM přiřazuje dotazy ETW DNS-Client podle názvu přímo dotazujícího se procesu ze [seznamu prohlížečů](proto/src/lib.rs). Zahrnuje Edge, Chrome, Firefox, Brave, Operu, Vivaldi, Arc, Chromium, Waterfox, LibreWolf, Zen, Comet, DuckDuckGo a Internet Explorer. Prohlížeče se stejným názvem procesu nelze takto rozlišit. Dotazy mimo systémový resolver mohou chybět. Agent neposílá libovolné názvy procesů, historii ani adresy stránek.
- **Neurčeno** znamená, že pro stanici, doménu a den chybí přiřazení k prohlížeči. Platí i pro starší hlášení a samotné vzorky mezipaměti bez ETW. Při funkčním ETW agent vynechá domény, na které se podle dostupných dotazů ptaly jen AI aplikace nebo jejich hostitelé. Počet vzorků měří výskyty v mezipaměti, takže i zachycený dotaz může mít nula vzorků. Pro rozlišení prohlížečů aktualizujte nejdřív server a poté agenty.
- **Meze přiřazení DNS.** [PID v hlavičce ETW](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_header) patří procesu, který událost vytvořil. Pokud je to služba Windows nebo agent už krátce běžící proces nerozpozná, zůstane jen případný vzorek cache. Bez něj se služba nemusí objevit vůbec. Ve Webových AI může jedna stanice u stejné služby mít více řádků podle prohlížeče a navíc „neurčeno“ za jiné dny nebo domény.
- **DNS přes HTTPS (DoH).** Když prohlížeč vyřídí dotaz sám, Windows ho nemusí zaznamenat. Při chybě může podle režimu přejít na systémový resolver. Aktuální režim zjistíte v politikách [Chrome](https://chromeenterprise.google/policies/dns-over-https-mode/), [Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/dnsoverhttpsmode) a [Firefoxu](https://mozilla.github.io/enterprise-admin-reference/reference/policies/dnsoverhttps/). Agent nastavení DNS nemění.
- **Bez práv SYSTEM/admin** (např. při ručním `scan`) agent vidí jen profil aktuálního uživatele a místo ETW používá snímky procesů po 2 s, které nezachytí velmi krátké příkazy.
- **Oddělení/OU** ve Stanicích patří počítači, v Uživatelích se bere z nejnovějšího záznamu účtu napříč stanicemi. Celé DN najdete po najetí na OU a v CSV ve Stanicích. Export OU uživatelů zahrnuje i dřívější účty ze stavu GPO. Přítomnost účtu nedokládá používání AI.
- **Okamžité hlášení změn** sleduje složky s nastavením v profilech a firemní politiky v `C:\Program Files`, `C:\ProgramData` a `HKLM\SOFTWARE\Policies`. Nastavení, které existovalo kratší dobu než ~2 s, se může minout. Při mnoha změnách po sobě se spojí do jednoho hlášení za 30 s a mezistavy se nemusí odeslat. Nastavení v projektových složkách (`.claude` v projektu), politiky uživatele (HKCU) a síťové disky se hlídají jen při pravidelném skenu: sledování by bránilo přejmenování projektové složky a odhlášení uživatele.
- **Stav stanice** závisí na tom, co Windows službě oznámí. Při vypnutí s rychlým spuštěním (výchozí „Vypnout“ ve Windows 10/11) Windows služby nezastavuje, ale uspí. Agent pak při vypnutí nemusí poslat `shutdown` a po zapnutí nejspíš pošle `resume` místo `start` (ve VM zatím neověřeno). Restart posílá `shutdown` a `start` vždy. Výpadek proudu ani tvrdé vypnutí VM agent oznámit nemůže, server je pozná jen podle chybějících hlášení.
- Nevidí přenosné aplikace mimo známé cesty, WSL ani soukromá zařízení.
- **Codex a Claude Code v rozšíření editoru** (VS Code, Cursor, Windsurf…) spouští vlastní `codex.exe` a `claude.exe` ze složky rozšíření. Agent je podle cesty hlásí jako rozšíření („OpenAI Codex (rozšíření)“, „Claude Code (rozšíření)“), ne jako CLI ani Codex Desktop. Ověřeno testy s cestami z vývojové stanice, ve VM zatím ne.
- Přiřazení k uživateli je podle profilu a relace. Na sdílených stanicích se procesy přiřazují relaci, ve které běží.
- **Právně:** hostname a uživatel jsou osobní údaje. Před ostrým provozem informujte zaměstnance (GDPR, § 316 zákoníku práce). Agent nečte obsah promptů, souborů ani historii prohlížeče.

## Vývoj

Ve Windows spouštějte skript v 64bitovém PowerShellu. Používá systémové `curl.exe` a `tar.exe`, připraví Rust GNU přes rustup a stáhne Zig a cargo-zigbuild do `target/tools/`. U obou balíčků ověří SHA-256.

```powershell
.\build.ps1 Test       # všechny testy agenta, serveru, protokolu a SBOM, testy podpisu a -RequireSignature
.\build.ps1 Agent      # balíček pro Windows
.\build.ps1 Server     # balíček pro Debian
.\build.ps1 All        # oba balíčky, release/SHA256SUMS a release/sbom.json
.\build.ps1 Reproduce  # dvě sestavení commitu v různých složkách a porovnání (trvá asi 10 minut)
```

Na Debianu použijte `bash build.sh server` pro sestavení serveru, `bash build.sh test` pro testy serveru, protokolu a SBOM a `bash build.sh reproduce` pro kontrolu shody dvou sestavení.

V kořeni najdete `proto/` (formát hlášení), `agent/` (Windows), `server/` (API, SQLite a nástěnka), `buildtools/` (SBOM a kontrola hlavičky PE při sestavení) a `deploy/` (Debian, GPO a v `deploy/release/` podpis a jeho testy). Výstupy v `target/` a `release/` zůstávají lokální.

### Stav ověření

| Co | Stav |
|---|---|
| Automatické testy agenta, protokolu, serveru a sestavení | 265 testů prošlo (113 agent, 9 protokol, 137 server, 6 SBOM a nástroje sestavení) a 10 testů podpisu |
| Nastavení v nástěnce | Na 127.0.0.1 se syntetickým LDAPS a příjemcem webhooku ověřeno uložení a projevení bez restartu (AD, kanál, nečinnost, retence), přednost a zamčení `server.env`, odmítnutí neplatné skupiny beze změny, start s neplatnou hodnotou v databázi, tajné hodnoty mimo HTML a audit, odmítnutí čtenáře a cizího původu, testy AD s i bez servisního účtu (vložené PEM i otisk), ukončení relací při ztrátě členství, zákazu účtu a změně role, migrace ze schématu 18. Proti skutečnému AD a skutečným chatovacím službám zatím neověřeno. |
| Dostupnost stanic | Na syntetických hlášeních ověřeny přechody, starý agent, migrace ze schémat 16 a 17, filtry, historie a sloučená upozornění na 127.0.0.1. Testy prodlevy zahrnují návrat po minutě, hromadný restart služeb na 300 stanicích a opětovné otevření databáze při čekání na upozornění. Skutečné vypnutí a obnovení stanice ve VM zatím neověřeno. |
| Přihlášení k AD | Syntetický server LDAPS na 127.0.0.1 ověřil přenos požadavků, skupinové filtry, změny rolí, chybná hesla, odmítnutí cizí identity, kontrolu certifikátu, časový limit, pevnou délku relace a místní přihlášení při výpadku. Skutečné vnořené členství a oprávnění v AD ve VM zatím neověřeny. |
| Účty, role a audit | Na syntetických datech a 127.0.0.1 ověřeno přihlášení včetně HTTPS, vypršení relace, odhlášení, omezení pokusů, vynucená změna hesla, blokace, oprávnění, ochrana posledního správce, CSRF, audit, retence a přechod z verze databáze 14. Ve VM zatím neověřeno. |
| HTTPS a souběh s HTTP | Na 127.0.0.1 ověřen certifikát vytvořený v testu přes OpenSSL, shoda otisku, chyby při načítání klíče a certifikátu, označení stanic a oddělení nástěnky. Na Windows test využije OpenSSL z Git for Windows nebo PATH. Nová instalace s TLS na Debianu zatím neověřena. |
| Upozornění, denní souhrn, fronta po restartu a výpadek příjemce | ověřeno na syntetických datech přes 127.0.0.1, všech pět formátů, souběh kanálů, sloučení 30 stanic, pořadí při výpadku, tři trvalé chyby 4xx, výjimky 408 a 429 a vypršení po 24 h se simulovaným časem. Ve VM doručena zkušební zpráva i upozornění na nový nález do Telegramu, odkaz na nástěnku funguje po nastavení `AO_DASHBOARD_URL` na IP nebo plné jméno serveru. Slack, Discord, Teams a obecný webhook proti skutečné službě zatím neověřeny |
| Klíč stanice: vytvoření, oprávnění jen pro SYSTEM a Administrators, zachování při opakované instalaci, smazání při odinstalaci, hlavička v hlášení jen pro server z `ServerUrl`, žádný klíč v logu, `status.json` ani spoolu | ověřeno testy na dočasném klíči v HKCU (bez práv správce) a serveru na 127.0.0.1. V HKLM pod SYSTEM a přes GPO **zatím neověřeno**. |
| Vazba na serveru | Na 127.0.0.1 ověřena první vazba, odmítnutí cizího a chybějícího klíče, hodinové souhrny po restartu i při zpožděném doručení, rušení vazby, starší agent, povinný klíč a návrat změn při chybě zápisu. |
| TLS s ověřením otisku: správný otisk projde, jiný certifikát se odmítne před odesláním tokenu, `https://` bez otisku odmítne certifikát podepsaný sám sebou, `http://` jako dřív, otisk jiného typu než REG_SZ ověření nevypne | ověřeno testy s TLS serverem na 127.0.0.1 a testovacími certifikáty. Spojení služby na stanici s nasazeným serverem **zatím neověřeno** |
| Stav stanice v hlášení (start, stop, shutdown, resume) | ověřeno testy se serverem na 127.0.0.1: hlášení `start` do 5 s, `stop` do 2 s, zastavení pod 5 s i při serveru, který neodpovídá (události zůstanou ve spoolu), `shutdown` s nedoručenými událostmi pod jejich ID, bez `stop` při aktualizaci, simulovaný skok hodin a probuzení pošlou `resume`. Server bez podpory stavu hlášení přijme (ověřeno ručně). Skutečné vypnutí, restart, spánek a obnova snapshotu ve VM **zatím neověřeny**, rychlé spuštění Windows viz Omezení |
| Okamžité hlášení změn nastavení (syntetické složky, server na 127.0.0.1) | ověřeno testy: hlášení do 5 s, zapnutí a vypnutí, bouře změn, nesouvisející změna, nový profil, zastavení pod 5 s. Ve VM pod SYSTEM ověřeno: zapnutí i vypnutí rizikového nastavení Claude Code odešlo hlášení do 2 s, na nástěnce vyřešený krátkodobý nález |
| Instalace serveru na Debianu a aktualizace přes `bash build.sh update` (včetně sestavení agenta pro Windows) | před zavedením TLS ověřeno ve VM |
| Agent jako služba pod SYSTEM: instalace z nástěnky, aktualizace bez odinstalace, `ao-agent status` | ověřeno ve VM na dvou stanicích (Windows 11 v doméně) |
| ETW pod SYSTEM: příkazy `arp -a`, `whoami`, `ping` spuštěné Codex Desktop zachyceny s řetězcem procesů a uživatelem | ověřeno ve VM |
| ETW jádra s příkazovým řádkem i u velmi krátkých příkazů | ověřeno ve VM: `arp -a` a `ping` spuštěné Codex Desktop zachyceny s celým příkazovým řádkem, příkazy zadané ručně uživatelem se nezobrazí |
| Neodeslané události přežijí restart služby a odešlou se znovu se stejným ID | ověřeno ve VM, že server je započítá jen jednou, ověřují testy |
| OU stanice a uživatele | ověřeno ručním `scan` na stanici v doméně, jako služba zatím ne |
| Výkon nástěnky na 300 stanicích | změřeno na syntetických datech |
| Firemní politiky Claude Code (`HKLM\SOFTWARE\Policies\ClaudeCode`) a Codexu (`requirements.toml`) | ověřeno ve VM: agent politiku rozpozná, rizikové nastavení uživatele označí jako zmírněné a nástěnka ukáže původní závažnost. Odmítnutí režimu bez potvrzování samotným Claude Code zatím neověřeno |
| Politiky AI v prohlížečích (Copilot v Edge, Gemini v Chrome) | ověřeno ve VM: politika počítače, politika přihlášeného uživatele čtená agentem pod SYSTEM a přednost politiky počítače před uživatelem, shoda s `edge://policy` |
| DNS podle prohlížeče, politiky Brave a Firefoxu | Ve VM pod SYSTEM zatím neověřeno. Zbývá ověřit přiřazení procesu ETW a shodu s brave://policy a about:policies. |
| Nasazení a aktualizace přes GPO (naplánovaná úloha) | **zatím neověřeno** |
| Reprodukovatelné sestavení ve Windows (`build.ps1 Reproduce`) | ověřeno: dvě sestavení jednoho commitu ve dvou různých složkách dala bajtově shodných všech 7 souborů z `SHA256SUMS` (agent, server, oba archivy, skripty, SBOM), razítko PE = čas commitu. Na jiném počítači a pod jiným účtem zatím neověřeno, v binárce už ale nejsou cesty s účtem |
| Reprodukovatelné sestavení na Debianu (`bash build.sh reproduce`), shoda razítka PE z mingw | **zatím neověřeno** (skript zkontrolován jen syntakticky) |
| SBOM (`release/sbom.json`) | ověřeno testem: všech 184 balíčků z `Cargo.lock` s verzí, licencí a checksumem z lockfile |
| Podpis `ao-agent.exe` a `Install-AOAgent.ps1 -RequireSignature` / `-SignerThumbprint` | ověřeno testy na syntetických souborech a certifikátech podepsaných samy sebou: podpis přes `Set-AuthenticodeSignature`, odmítnutí nepodepsaného, nedůvěryhodného, cizího a pozměněného souboru. Instalace s platným podpisem důvěryhodné CA, `signtool`, `osslsigncode` a časové razítko podpisu **zatím neověřeny** |
| SHA-256 programu v `ao-agent status` | ověřeno testem a ručním `status` na vývojové stanici |
