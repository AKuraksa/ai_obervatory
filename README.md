# AI Observatory 3.0 (beta)

Zjišťuje, **jaké AI nástroje se ve firmě používají, kým, jak často a s jakými oprávněními**. Hlavním cílem je odhalit nebezpečné nastavení AI agentů. Například když uživatel povolí agentovi spouštět příkazy bez ptaní, připojí MCP server se shellem nebo agent začne skenovat síť.

- **Agent pro Windows** (`ao-agent.exe`, 2,4 MB, ~10 MB RAM) běží jako služba pod SYSTEM a nasazuje se přes GPO. Data jen odesílá. Od serveru nepřijímá příkazy, nastavení ani aktualizace.
- **Server pro Debian** (`ao-server`, jedna statická binárka) přijímá hlášení přes HTTPS, ukládá je do SQLite a zobrazuje českou webovou nástěnku. Nepotřebuje cloudové služby, JavaScriptové knihovny ani externí fonty.

> **Beta.** Verze `3.0.0-beta.1` obsahuje všechny funkce plánované pro verzi 3. Automatické testy procházejí a hlavní funkce jsou ověřené ve zkušební doméně na dvou stanicích. Některé části ve skutečném prostředí zatím ověřené nejsou. Jde hlavně o nasazení přes GPO, přihlášení účty AD a rozlišení prohlížečů u webových AI (viz [Stav ověření](#stav-ověření)). Před ostrým provozem nasazení vyzkoušejte na testovací OU.

## Obsah

- [Co agent zjišťuje](#co-agent-zjišťuje)
- [Rychlý start](#rychlý-start)
- [Server](#server)
- [Agent](#agent)
- [Aktualizace](#aktualizace)
- [Záloha a obnova](#záloha-a-obnova)
- [Nástěnka](#nástěnka)
- [Ověření binárek (otisky, SBOM, podpis)](#ověření-binárek-otisky-sbom-podpis)
- [Omezení, o kterých je dobré vědět](#omezení-o-kterých-je-dobré-vědět)
- [Přechod ze starších verzí](#přechod-ze-starších-verzí)
- [Vývoj](#vývoj)
- [Stav ověření](#stav-ověření)

## Co agent zjišťuje

| Oblast | Jak | Příklad výsledku |
|---|---|---|
| Nainstalované AI aplikace | registry Uninstall (stroj i uživatelé), balíčky AppX, známé složky ve všech profilech | ChatGPT, Claude Desktop, Codex, Copilot, Cursor, Windsurf, Kiro, Ollama, LM Studio… |
| AI agenti v příkazové řádce | npm, `~/.local/bin`, konfigurační složky | Claude Code, Codex CLI, Gemini CLI, Copilot CLI, opencode, Aider |
| Rozšíření editorů | `.vscode`, `.cursor`, `.windsurf`… | Copilot, Cline, Roo Code, Continue, Claude Code, Codex, Gemini, Amazon Q… |
| Lokální modely | `~/.ollama/models` | `llama3:8b`, `qwen2.5-coder:7b` |
| Intenzita používání | počet relací za 7 dní podle souborů s historií (obsah se nečte), doba běhu aplikací podle uživatele | „Claude Code: 14 relací, naposledy včera“ |
| **Riziková nastavení** | čtení konfigurací (viz níže) | `defaultMode=bypassPermissions`, `sandbox_mode=danger-full-access` |
| **Firemní politiky** | politiky Claude Code a Codexu, které rizikové nastavení ruší | nález označený jako zmírněný, se zdrojem politiky |
| **MCP servery** | konfigurace Claude Desktop/Code, Codex, Gemini, VS Code, Cursor, Windsurf, Cline, Roo, LM Studio | `nmap-mcp` se štítkem *network-scan*, `filesystem` na `C:\` |
| **Příkazy spuštěné AI agentem** | ETW jádra (start každého procesu s příkazovým řádkem, i u procesů běžících milisekundy), záložně snímky procesů | `codex.exe > codex-command-runner.exe > pwsh.exe > arp.exe` |
| **Změny nastavení hned** | upozornění Windows na změnu souborů s nastavením a firemních politik (HKLM). Po ~2 s klidu agent znovu naskenuje a při změně nálezů nebo MCP serverů pošle hlášení hned, nejvýš jedno mimořádné za 30 s | zapnutý `bypassPermissions` je na nástěnce do pár sekund, jeho vypnutí také |
| Webové AI | DNS dotazy známých prohlížečů a mezipaměť DNS stanice (vzorek každých 5 min) | chatgpt.com v Chrome, claude.ai v Edge… |
| AI v prohlížečích | politiky vestavěných funkcí: Copilot v Edge, Gemini v Chrome, Leo v Brave, chatbot ve Firefoxu | „Gemini v Chrome vypnut politikou počítače“ |
| Provoz prohlížečů s webovými AI | síťové události ETW jádra (TCP i UDP/QUIC) procesů prohlížečů. Adresa se počítá, jen když přišla z odpovědi DNS na doménu z katalogu za posledních 10 minut. Minuta je aktivní nad 4 KB provozu, karta otevřená na pozadí se nepočítá. Jen počty bajtů a minut. | Chrome, chatgpt.com, `FIRMA\novak`: 12 aktivních minut, odesláno 5 MB, přijato 80 MB |
| AI rozšíření prohlížečů | názvy složek rozšíření v profilech Chrome, Edge a Brave, ID doplňků z `extensions.json` Firefoxu (u rozšíření z katalogu i verze a udělená oprávnění), politiky `ExtensionInstallForcelist`, `ExtensionInstallBlocklist` a `ExtensionInstallAllowlist`. Hlásí jen rozšíření z katalogu (zatím Grammarly, DeepL a LanguageTool, jen s ID ověřenými v obchodě) | „Grammarly (rozšíření Edge)“, verze, přístup ke všem stránkám |
| AI weby nainstalované jako aplikace | záznamy odinstalace s `--uninstall-app-id` (Chrome, Edge, Brave) | „ChatGPT (webová aplikace, Chrome)“ |
| DNS přes HTTPS | politiky `DnsOverHttpsMode` (Chrome, Edge, Brave) a `DNSOverHTTPS` (Firefox) | „Edge používá DNS přes HTTPS: data o webových AI mohou chybět“ |
| Stav stanice | start a zastavení agenta, vypnutí a probuzení Windows | „Vypnuto od 18:02“, „Agent zastaven“ |
| Kdo | přihlášení uživatelé (relace), vlastník profilu | `FIRMA\novak` na `PC-UCETNI-03` |
| Oddělení (OU) | stav skupinových politik v registru stanice, bez dotazů do AD | stanice `Firma/Praha/IT`, uživatel `Firma/Účetnictví` |
| **Práva správce** | token přihlášeného uživatele (i filtrovaný s UAC), členové místní skupiny Administrators, povýšení procesů AI nástrojů, nastavení UAC | `FIRMA\novak` je správce přes `FIRMA\IT-Admins`, Claude Code běží s právy správce |

### Riziková nastavení, která agent hlásí

- **Claude Code:** `bypassPermissions`, potvrzený `--dangerously-skip-permissions`, povolený libovolný `Bash(*)`/`PowerShell` nebo síťové příkazy (`nmap`, `ssh`, `curl`…), přístup k celému disku, auto-povolení MCP z repozitářů, hooky, přesměrovaný API endpoint. Prochází i nastavení jednotlivých projektů.
- **Codex:** `danger-full-access`, `approval_policy=never`, síť v sandboxu (i v profilech).
- **Gemini CLI:** režim YOLO, `autoAccept`.
- **VS Code / Cursor / Windsurf:** `chat.tools.autoApprove`, automaticky schválené příkazy terminálu (včetně zástupného `/.*/`), YOLO režim Cursoru.
- **MCP servery:** štítky *shell, network-scan, remote, filesystem(-broad), database, directory, infra, email, browser* a automatické schvalování nástrojů (Cline, Roo…).
- **Ollama** otevřená do sítě (`OLLAMA_HOST=0.0.0.0`).
- **AI rozšíření prohlížeče s přístupem ke všem stránkám** (`<all_urls>`), vysoká závažnost: rozšíření čte i poštu a intranet. Rozšíření, které IT vynutí politikou (`ExtensionInstallForcelist`), se bere jako schválené a je jen informací, stejně jako rozšíření blokované politikou.
- **DNS přes HTTPS zapnuté v prohlížeči** politikou: data o webových AI pak mohou chybět.
- **Spuštění agenta s nebezpečným přepínačem** (`--dangerously-skip-permissions`, `--yolo`, `--full-auto`…).
- **Práva správce:** AI nástroj běžící povýšeně (příkazy takového agenta mají štítek *elevated*), vypnuté UAC (`EnableLUA=0`), povýšení bez dotazu (`ConsentPromptBehaviorAdmin=0`), přihlášený správce domény (Domain, Schema nebo Enterprise Admins v tokenu relace, i odpojené; na řadiči domény se nehlásí). Že je uživatel správce, agent jen hlásí, nález a jeho závažnost určuje server.
- **Příkazy agentů:** skenování sítě, průzkum AD (`nltest`, `Get-ADComputer`…), vzdálené spouštění (`psexec`, `Enter-PSSession`), přístup k heslům, vypínání ochrany, kódované příkazy PowerShellu (dekódované a ohodnocené podle obsahu), stahování. Podrobnosti níže.

#### Štítky příkazů, které hodnocení zpřesňují

| Štítek | Kdy ho agent dá | Závažnost |
|---|---|---|
| *agent-shell* | `cmd.exe` nebo `powershell.exe` pod Claude Code, jehož příkaz má **přesně** tvar spouštěče Claude Code (`$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; … Invoke-Expression -Command $__claudeCodeScript`, případně s `chcp 65001` a výstupem do souboru úlohy). Cokoli navíc v příkazu se hodnotí běžnými pravidly. Hodnotu proměnné agent nečte | informativní |
| *agent-encoded* | PowerShell s `-EncodedCommand` (`-enc`, `-ec`, `-e`), který spustil přímo proces AI agenta. Agent příkaz dekóduje na stanici a obsah ohodnotí stejnými pravidly, štítky obsahu přidá k záznamu | střední, nebo podle obsahu |
| *encoded-exec* | totéž, ale mezi agentem a PowerShellem je jiný proces (shell), nebo příkaz nejde dekódovat; dál i `Invoke-Expression` a stažení s okamžitým spuštěním | vysoká |
| *mentions* | nástroj na hledání textu (`grep`, `findstr`, `git grep`, `git log -S/-G/--grep`; `rg` se jako pomocný proces agentů nezaznamenává vůbec) hledá výraz, který zní jako rizikový příkaz. Nahradí štítky *network-scan, ad-recon, remote-exec, credentials, security-tamper, encoded-exec*. Shell s grepem uvnitř (`bash -c "grep …"`) se hodnotí normálně a uvozovky samy nic nesnižují | nízká |
| *in-dangerous-mode* | příkaz, nad nímž je AI agent spuštěný s nebezpečným přepínačem (`--dangerously-skip-permissions`…). Ostatní štítky i *elevated* zůstávají. Jen u nových záznamů | beze změny |

Dekódovaný text zakódovaného příkazu agent nikam neposílá, neloguje ani neukládá. V zachyceném příkazovém řádku zůstává místo něj `***`.

Omezení: agent vidí procesy, ne příkazy uvnitř jednoho procesu. Cmdlety PowerShellu (např. `Get-ADComputer`, `Test-NetConnection`) spuštěné ve spouštěči Claude Code nebo v jiném už běžícím PowerShellu nemají vlastní proces, a proto vidět nejsou. Vidět je jen příkazový řádek PowerShellu, se kterým se spustil.

U editorů (VS Code, Cursor) se ukládají jen rizikové příkazy, protože jejich terminál používá i sám uživatel. U samostatných agentů (Claude Code, Codex…) se ukládají všechny příkazy spuštěné přes shell agenta. Pomocné procesy aplikací (runtime, MCP servery, kontroly verzí) se ukládají jen tehdy, když jsou rizikové.

### Co agent neposílá

- Obsah promptů a odpovědí, soubory, historii prohlížeče, adresy stránek, titulky oken, schránku ani snímky obrazovky.
- Domény a adresy IP mimo katalog AI služeb. Rozšíření a webové aplikace mimo katalog.
- Hodnoty proměnných prostředí.
- Tokeny a hesla v argumentech MCP serverů a v zachycených příkazových řádcích. Agent je nahradí `***`: přepínače jako `--token`, dvojice `API_KEY=…`, hlavičku `Authorization: Bearer …`, dlouhé klíče a přihlašovací údaje v URL.

## Rychlý start

Příkazy spouštějte z kořene repozitáře. Při prvním sestavení je potřeba internet.

1. **Server (Debian 12/13 amd64).** Jako uživatel s `sudo` spusťte `bash build.sh install`. Skript doinstaluje balíčky a Rust, sestaví server i agenta pro Windows (ten je pak ke stažení v nástěnce) a spustí službu `ai-observatory`. Port lze zvolit hned: `bash build.sh install 8090`.
2. **Přihlášení.** V `sudo cat /etc/ai-observatory/server.env` najdete `AO_ADMIN_USER`, `AO_ADMIN_PASSWORD`, token pro agenty `AO_TOKEN` a instalátor vypíše otisk certifikátu. Otevřete `https://SERVER:8080/login`, ověřte otisk certifikátu v prohlížeči a po přihlášení zvolte **Změnit heslo**.
3. **Jedna stanice.** Na stránce **Stanice** stáhněte agenta a instalační skript. V PowerShellu jako správce spusťte `.\Install-AOAgent.ps1 -Server https://SERVER:8080 -Pin OTISK_SHA256`. Skript si vyžádá token. Stanice se na nástěnce objeví do několika sekund.
4. **Nasazení přes GPO.** Postup najdete v části [Nasazení přes GPO](#nasazení-přes-gpo).

Instalátor nemění firewall. Port zpřístupněte jen v síti, ze které se mají hlásit stanice a přistupovat správci.

## Server

### Instalace a správa služby

Instalace ze zdrojů: `bash build.sh install` (viz [Rychlý start](#rychlý-start)). Instalace z hotového balíčku: přeneste `release/ai-observatory-server-debian.tar.gz` na server a spusťte

```bash
tar xzf ai-observatory-server-debian.tar.gz
sudo bash debian/install.sh
```

Pro instalaci z balíčku je potřeba OpenSSL. Skript vytvoří systémového uživatele a službu `ai-observatory`. Při první instalaci vygeneruje certifikát podepsaný sám sebou na 3 650 dní. Do SAN zahrne jméno serveru, plné jméno, IP adresy a místní smyčku. Vypíše otisk SHA-256 pro agenty (`--pin`). Klíč chraňte stejně jako konfiguraci.

| Co | Kde |
|---|---|
| Konfigurace | `/etc/ai-observatory/server.env` (po změně `sudo systemctl restart ai-observatory`) |
| Databáze | `/var/lib/ai-observatory/ao.db` (SQLite, složka jen pro službu, práva `750`) |
| Logy | `sudo journalctl -u ai-observatory -f` |
| Adresa a port | `AO_LISTEN` |
| Uchování historie | `AO_RETENTION_DAYS`, výchozí 180 dní (lze změnit i v **Nastavení → Data**) |
| Odinstalace | `sudo bash deploy/debian/uninstall.sh` ze zdrojů, `sudo bash debian/uninstall.sh` z balíčku. `--purge` smaže i konfiguraci a databázi |

Opakovaná instalace zachová konfiguraci, certifikát i databázi.

### Přihlášení, role a audit

Při prvním spuštění nad databází bez účtů vytvoří server správce z `AO_ADMIN_USER` (výchozí `admin`) a `AO_ADMIN_PASSWORD`. Po přihlášení na `/login` zvolte **Změnit heslo** (u tohoto účtu to server nevynucuje). Poté můžete heslo ze `server.env` odstranit. Změna proměnných při dalším startu existující účty ani hesla nepřepíše.

| Role | Oprávnění |
|---|---|
| Čtenář (`reader`) | Prohlížení dat, export CSV, změna vlastního hesla a odhlášení |
| Správce (`admin`) | Navíc nastavení, správa účtů, stav upozornění, audit, import z AD, změny stavu rizik, stažení agenta, mazání stanic, rušení vazby klíče a test upozornění |

- **Účty** založíte v **Nastavení → Účty** (`/accounts`). Po vytvoření nebo resetu musí uživatel dočasné heslo nahradit vlastním. Heslo má alespoň 12 znaků a nejvýše 1 024 bajtů. Změna role, blokace, odblokování i změna hesla ukončí všechny relace účtu. Posledního aktivního správce nelze zablokovat ani převést na čtenáře. Pro případ ztráty hesla mějte druhého správce.
- **Relace** vyprší po 8 hodinách nečinnosti (`AO_SESSION_IDLE_SECONDS=28800`, lze změnit i v **Nastavení → Zabezpečení**). Cookie má příznaky `HttpOnly`, `Secure` a `SameSite=Strict`. Server ukládá jen otisk ID relace. Hesla ukládá jako PBKDF2-HMAC-SHA256 s náhodnou solí a 600 000 iteracemi.
- **Omezení pokusů:** po chybě se odezva prodlouží. Po pěti chybách ze stejné IP za minutu server další pokusy dočasně odmítá (HTTP 429). Pokusy z jedné IP server ověřuje postupně, za NAT nebo proxy tak přihlášení více lidí najednou chvíli čekají na sebe (u AD až 5 s na pokus).
- **Audit** (`/audit`) ukazuje přihlášení včetně neúspěšných, odhlášení, otevření detailů stanic a uživatelů, exporty, zásahy správce a změny účtů a nastavení. Filtruje podle účtu, IP, akce a cíle. Neznámé přihlašovací jméno se neukládá. Záznamy starší než `AO_RETENTION_DAYS` se mažou při startu a pak každou hodinu.
- **Skripty** mohou po nastavení `AO_BASIC_AUTH=1` posílat hlavičku Basic přes HTTPS se stejnými hesly, rolemi a omezením pokusů. Ve výchozím stavu server hlavičku Basic ignoruje, takže přihlášení zapamatované prohlížečem nebrání přihlášení formulářem.
- **Přihlášení přes HTTP jen pro vývoj.** Bez HTTPS se lze přihlásit jen přímo ze serveru (`127.0.0.1`). Z jiného počítače to povolí `AO_ALLOW_HTTP_LOGIN=1`. Heslo i cookie pak jdou po síti čitelně, server to vypíše do logu a přihlašovací stránka zobrazí upozornění. S běžícím HTTPS nemá volba účinek.
- `AO_NO_AUTH=1` vypne přihlášení pro místní testy na `127.0.0.1`. Správa účtů, nastavení, audit, test upozornění a rušení vazby jsou pak nedostupné.

### Nastavení v nástěnce

Na stránce **Nastavení** (`/settings`, jen správce) se nastavuje přihlášení přes AD, upozornění, odhlášení po nečinnosti a retence, bez úprav `server.env` a bez restartu. Týká se jen serveru. Agenti z nástěnky nic nedostávají, jejich nastavení přichází z GPO a registru.

- **Hodnota v `server.env` má vždy přednost.** Pole je pak zamčené s poznámkou „nastaveno v server.env“. Přihlášení AD a každý kanál upozornění se berou celé z jednoho zdroje: jakmile `server.env` obsahuje kteroukoli proměnnou `AO_LDAP_*` (u kanálu jeho proměnné), nástěnka se pro tuto skupinu nepoužije. Ostatní volby se zamykají jednotlivě. Když nastavení z nástěnky server rozbije, vrátíte ho zápisem do `server.env` a restartem.
- **Uložení** projde stejnou kontrolou jako `server.env`. Neplatná skupina se neuloží a stránka ukáže chybu. Změna přihlášení AD ukončí relace účtů AD, místní účty zůstanou přihlášené.
- **Neplatná hodnota v databázi** start serveru nezastaví (na rozdíl od `server.env`). Dotčená funkce se vypne a chyba je v logu, na stránce Nastavení a jako vykřičník v nabídce.
- **Tajné hodnoty** (heslo servisního účtu, token bota, adresy webhooků) jdou jen zapsat. Nástěnka ukáže `••••` a pole **Změnit**. Hodnota se nedostane do HTML, auditu ani logu.
- **Pozor: v databázi jsou tajné hodnoty uložené čitelně.** Kdo má kopii nebo zálohu `ao.db`, má i je. Práva složky s databází nerozšiřujte a zálohy chraňte stejně jako `server.env`. Kdo chce tajemství mimo databázi, nechá je v `server.env`.
- **Audit** zapíše `settings.change` se změněnými klíči, u běžných hodnot starou i novou hodnotu, u tajných jen „změněno“. Zapisuje i testy připojení, přihlášení, náhled členů a test kanálu, nikdy s heslem.

### Admin práva

V **Nastavení → Admin práva** zvolte, jak server posoudí přihlášeného místního správce. **Povoleno** zobrazí informaci, **Výchozí** vysoké riziko a **Zakázáno** navíc označí porušení firemní politiky na Přehledu. Každé nové porušení dostane ve frontě vlastní zprávu bez čekání na souhrn. Platí nastavené kanály, omezení četnosti odesílání a pravidla pro ochranu údajů.

Výjimky zapisujte po jedné na řádek, například `FIRMA\IT | Správa stanic | 2027-12-31`. Poznámku i datum lze vynechat. Rozhoduje jméno účtu nebo skupiny, přes kterou má uživatel právo, bez ohledu na velikost písmen. Výjimka platí včetně posledního dne podle času serveru. Ve všech režimech sníží nález `user.local-admin` na informaci. Změny se projeví po uložení, vypršení při první minutové kontrole nového dne nebo při startu. Zůstane uložený stav i poznámka správce. Povýšené procesy a nastavení UAC se hodnotí samostatně. Když agent jméno člena skupiny nestihne přeložit (typicky první sken po startu, než odpoví řadič domény) a pošle místo něj SID, server podle takového seznamu práva neodebere a výjimku skupiny zachová. Přepnutí politiky na zakázáno pošle jedno sloučené upozornění, okamžitě se hlásí jen porušení nově zjištěné v hlášení stanice. V `server.env` mají přednost `AO_ADMIN_POLICY` (`allow`, `default`, `deny`) a `AO_ADMIN_EXCEPTIONS`.

Po odhlášení nebo vypnutí stanice zůstává nález aktivní. Další přihlášení stejného správce na téže stanici nevyvolá nové upozornění. Server nález ukončí, když uživatel přestane mít práva správce, z úplného seznamu Administrators zmizí poslední známé přímé nebo skupinové členství nebo se uživatel 30 dní neobjeví v relacích stanice. Chybějící či neúplný seznam členů sám o sobě nález neukončí. Změny výjimek a politiky platí i během odhlášení. Pokud nově vznikne vysoké riziko nebo porušení politiky, server na ně upozorní jednou.

Sloupec **Admin** ve Stanicích a Uživatelích zohledňuje i aktivní nálezy odhlášených správců. Pokud chybí údaje o právech, filtr zobrazí **Nezjištěno**. Přehled počítá účty se zjištěnými právy a AI nástrojem nainstalovaným pro daný účet na stejné stanici. V detailu stanice je i seznam členů místní skupiny Administrators. Politika ovlivňuje pouze nástěnku a upozornění. Oprávnění ve Windows nemění.

### HTTPS

Nová instalace používá HTTPS na portu 8080 s certifikátem z instalátoru. Agent ověřuje certifikát podle otisku (`--pin`), proto stačí certifikát podepsaný sám sebou. Vlastní certifikát nastavíte v `server.env`:

```ini
AO_TLS_CERT=/etc/ai-observatory/server.crt
AO_TLS_KEY=/etc/ai-observatory/server.key
```

Server přijímá řetězec certifikátů PEM s certifikátem serveru na prvním místě a nešifrovaný privátní klíč PEM. Neúplná konfigurace, nečitelný soubor nebo neshoda klíče zastaví start. **Po výměně certifikátu nejdřív rozešlete stanicím nový otisk.** V nástěnce ho najdete u stažení agenta na stránce **Stanice**.

Výměna klíčů v TLS zatím není post-kvantová (knihovna *ring* to neumí). Zaznamenaný provoz by tak v budoucnu mohl rozšifrovat kvantový počítač. U dat agenta považujeme toto riziko za malé, token i klíč stanice lze vyměnit.

### Přihlášení účtem Active Directory (LDAPS)

Vedle místních účtů lze použít jednu doménu AD. Nastavte ji v **Nastavení → Přihlášení**, nebo v `server.env`, které má přednost. Server se k řadiči připojí přímo jako přihlašovaný uživatel. Nepotřebuje servisní účet ani členství Debianu v doméně. Uživatel musí mít právo vyhledat vlastní účet a ověřit členství ve skupinách. Ponechte si funkčního místního správce pro případ výpadku AD.

V nástěnce před uložením použijte **Otestovat připojení** a **Otestovat přihlášení**. Test použije hodnoty z formuláře, nic neuloží a nevytvoří relaci. Test přihlášení ukáže skupinu a výslednou roli. Certifikát CA se v nástěnce vkládá jako text PEM. Příklad pro `server.env`:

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

`AO_LDAP_DOMAIN` obsahuje název NetBIOS a příponu UPN oddělené čárkou. Skupiny zadejte jako úplná DN. Základ vyhledávání musí zahrnovat uživatelské účty domény. Povoleno je jen `ldaps://` (výchozí port 636).

**Ověření certifikátu řadiče.** Soubor s firemní CA ve formátu PEM musí být čitelný pro službu. Řetězec i shodu názvu ověříte příkazem níže. Čekejte `Verification: OK`. Pouhé zobrazení certifikátu úspěšné ověření nepotvrzuje, proto je v příkazu přepínač [`-verify_return_error`](https://docs.openssl.org/3.0/man1/openssl-s_client/).

```bash
dc=dc01.firma.example
openssl s_client -connect "$dc:636" -servername "$dc" -verify_hostname "$dc" \
  -verify_return_error -CAfile /etc/ai-observatory/firma-ca.pem -brief </dev/null
```

Místo `AO_LDAP_CA` lze použít `AO_LDAP_PIN` s otiskem SHA-256 koncového certifikátu řadiče (64 hexadecimálních číslic, případně s dvojtečkami). Otisk získejte od správce AD důvěryhodnou cestou. Z jeho kopie certifikátu ho vypíšete příkazem `openssl x509 -in dc01.pem -noout -fingerprint -sha256`. Při ověření otiskem rozhoduje přesná shoda certifikátu a prokázání držení klíče, jméno ani platnost se nekontrolují. Při obnově certifikátu otisk vyměňte. Obě volby najednou jsou chyba a server s nimi nenastartuje.

**Jak přihlášení probíhá:**

- Uživatel se přihlásí jako `novak`, `FIRMA\novak` nebo `novak@firma.example`. Jméno před zavináčem musí odpovídat `sAMAccountName`. Přesná shoda s místním účtem má přednost. Při shodě krátkých jmen použijte pro AD tvar s doménou. Po neúspěšném místním přihlášení server heslo do AD neposílá.
- Server odmítne prázdné heslo a přes TLS provede simple bind s UPN. Ověří [identitu přihlášeného uživatele](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/faf0b8c6-8c59-439f-ac62-dc4c078ed715) a [vnořené členství](https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax) ve skupinách přes pravidlo `1.2.840.113556.1.4.1941`. Správce má přednost před čtenářem. Bez potvrzeného členství přístup nevznikne. Na celé ověření má server 5 sekund.
- Heslo AD se neukládá. Audit ukáže například `FIRMA\novak (AD)`. Heslo ani roli doménového účtu nelze měnit v nástěnce, spravují se v AD.
- Role se zjišťuje při každém přihlášení. Relace AD vyprší nejpozději po `AO_LDAP_MAX_SESSION` sekundách (výchozí 8 hodin), dříve při nečinnosti. Restart serveru a uložení nastavení AD ukončí relace AD, místní relace zachová.
- Místní přihlášení, přihlášení přes AD a **Otestovat přihlášení** v Nastavení mají společný limit pěti neúspěšných pokusů za minutu z jedné IP. Po vyčerpání limitu server další pokus odmítne ještě před spojením s AD. Chybné heslo odeslané do AD i při testu může vést k uzamčení účtu podle politiky domény. Při nedostupném řadiči zůstávají místní účty dostupné.

**Servisní účet je volitelný.** Uživatelé se dál ověřují vlastním heslem. Servisní účet (DN nebo UPN, stačí běžný účet s právem čtení) server použije jen ke třem věcem:
1. test připojení navíc ověří jeho přihlášení, základ hledání a obě skupiny,
2. **Náhled členů skupin** vypíše až 200 účtů z každé skupiny (jen čtení),
3. každých 15 minut ověří, zda přihlášené účty AD mají ještě členství a nejsou zakázané. Účtu bez členství nebo zakázanému v AD ukončí relace a zablokuje ho do dalšího úspěšného přihlášení. Změnu role uplatní a relace ukončí. Chyba servisního účtu ani výpadek řadiče nikoho neodhlásí.

Bez servisního účtu se ztráta členství projeví až při dalším přihlášení, nejpozději po `AO_LDAP_MAX_SESSION`. Pokud servisní účet nesmí číst uživatele v základu hledání, kontrola by je vyhodnotila jako bez členství. Výsledek proto ověřte v náhledu členů.

### Velké odeslání do webové AI

V **Nastavení → Data → Webové AI** lze změnit práh velkého odeslání a zapnout upozornění. Výchozí práh je 20 MB (20 000 000 bajtů). Server sčítá odeslané bajty téhož účtu na stejné stanici pro jednu službu za kalendářní den podle času serveru. Počítá všechny prohlížeče a domény služby. Nepřiřazené přenosy eviduje zvlášť za stanici. Objem zahrnuje i režii komunikace a nedokládá odeslání souboru.

Při dosažení prahu se řádek zvýrazní. Změna prahu upraví zobrazení i pro starší dny. Upozornění `web.large-upload` je ve výchozím stavu vypnuté. Po zapnutí se při dosažení prahu novou dávkou zařadí nejvýše jednou za daný den, účet, stanici a službu do běžné fronty upozornění. V `server.env` mají přednost `AO_WEB_UPLOAD_MB` (1 až 1 000 000) a `AO_NOTIFY_WEB_UPLOAD` (1 zapne, 0 vypne). Údaje o provozu podléhají stejné retenci jako vzorky DNS.

### Upozornění

Bez nastaveného kanálu server nic neposílá. Kanály nastavte v **Nastavení → Upozornění**, nebo v `server.env` (má přednost). Lze zapnout libovolnou kombinaci. **Zprávy pro Telegram, Slack, Discord a Teams procházejí cloudem dané služby.** Adresy webhooků a token bota chraňte jako hesla. Tlačítko **Odeslat zkušební zprávu** pošle zprávu hned, i před uložením. Uložený kanál začne doručovat do několika sekund.

| Kanál | Nastavení |
|---|---|
| Telegram | U [@BotFather](https://core.telegram.org/bots/tutorial) vytvořte bota příkazem `/newbot` a token uložte do `AO_TELEGRAM_BOT_TOKEN`. Pošlete botovi `/start` nebo ho přidejte do skupiny a pošlete v ní příkaz adresovaný botovi. Zavolejte [getUpdates](https://core.telegram.org/bots/api#getupdates) na `https://api.telegram.org/bot<TOKEN>/getUpdates` a hodnotu `result[].message.chat.id` včetně případného mínusu uložte do `AO_TELEGRAM_CHAT_ID`. URL s tokenem neukládejte do historie příkazů. |
| Slack | Aktivujte [Incoming Webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/), zvolte **Add New Webhook to Workspace**, vyberte kanál a adresu vložte do `AO_SLACK_WEBHOOK_URL`. |
| Discord | V nastavení serveru otevřete [Integrace a webhooky](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks), vytvořte webhook a jeho URL vložte do `AO_DISCORD_WEBHOOK_URL`. |
| Teams | V [Teams Workflows](https://learn.microsoft.com/en-us/connectors/teams/#when-a-teams-webhook-request-is-received) vytvořte tok, který přijme POST bez přihlašování a zveřejní Adaptive Card. Adresu uložte do `AO_TEAMS_WEBHOOK_URL`. |
| Obecný JSON | `AO_WEBHOOK_URL` dostane POST typu `findings`, `command`, `digest`, `station_key` nebo `test`. Pro WhatsApp použijte vlastní bránu k WhatsApp Business API, server účty ani šablony nespravuje. |

Volby v `server.env` (odkomentujte jen vybrané řádky):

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
AO_NOTIFY_COMMAND_SCORE=9
# AO_NOTIFY_OFFLINE_HOURS=8
# AO_DAILY_DIGEST=08:00
# AO_DASHBOARD_URL=https://SERVER:8080
```

| Volba | Význam |
|---|---|
| `AO_WEBHOOK_MIN` | Nejnižší závažnost nálezu ve zprávě: `info`, `low`, `medium`, výchozí `high`. Žádoucí nastavení, politiky prohlížečů a zmírněné nálezy se neposílají. |
| `AO_NOTIFY_COMMAND_SCORE` | Okamžité upozornění na příkaz od zadaného skóre včetně (0–10, výchozí 9). V **Nastavení → Upozornění** lze práh změnit bez restartu. Hodnota v `server.env` má přednost. Stejný proces a příkazový řádek na téže stanici vyvolají nejvýš jednu zprávu za 60 minut na každý zapnutý kanál, i po restartu. Rozhoduje čas příjmu. Zpráva nečeká na sloučení, dodržuje limity kanálu. |
| `AO_NOTIFY_DETAIL` | `counts` jen počty, bez jmen stanic a uživatelů. Výchozí `hosts` přidá až deset stanic. `users` přidá i uživatele. Obsah nastavení, detaily nálezů, příkazy ani poznámky se neposílají nikdy. Zpřísnění platí i pro zprávy ve frontě. |
| `AO_NOTIFY_BATCH` | Okno slučování v sekundách, výchozí 60. První událost okno otevře, další ho neprodlužují, po jeho konci odejde jedna společná zpráva. `0` slučování vypne. Okno přežije restart. |
| `AO_NOTIFY_STOP_DELAY` | Jak dlouho počkat s upozorněním **Agent zastaven** (vysoká závažnost), výchozí 600 s. Přijde-li mezitím start, běžné hlášení nebo vypnutí počítače, upozornění se zruší, takže restart při aktualizaci zprávu nevyvolá. `0` = hned. |
| `AO_NOTIFY_OFFLINE_HOURS` | Po kolika hodinách ve stavu **Nedostupná** poslat jedno upozornění za výpadek (střední závažnost, tedy s `AO_WEBHOOK_MIN=medium` nebo nižší). Výchozí `0` = vypnuto. |
| `AO_DAILY_DIGEST` | Denní souhrn v čase `HH:MM` podle serveru. Bez jmen stanic a uživatelů obsahuje přehled druhů rizik, součty nových, znovu otevřených, vyřešených a krátkodobých nálezů a počty stanic bez hlášení déle než 24 hodin a počítačů z AD, které se neohlásily. U příkazů uvádí počet vysokých a kritických spuštění a až pět nejvážnějších z těchto pásem se skóre, hlavním štítkem, počtem a posledním časem. |
| `AO_DASHBOARD_URL` | Adresa nástěnky v odkazech a v instalačních příkazech ve **Stanice → Stáhnout agenta**. Po uložení v Nastavení stačí stránku znovu načíst. Pro příkazy použijte HTTPS s IP nebo plným jménem serveru a případně portem, bez cesty. Bez nastavené adresy se použije `AO_LISTEN` a jméno serveru. |

**Doručování.** V **Nastavení → Stav upozornění** (`/notifications`) vidíte u každého kanálu frontu, poslední doručení, poslední chybu a počet zahozených zpráv. Každý kanál drží pořadí zpráv a výpadek jednoho neblokuje ostatní. Telegram dostane nejvýš jednu zprávu za 3 s, ostatní za 1 s. Po chybě server čeká 5 s, 30 s, 2 min, 10 min, 30 min a dál vždy hodinu. U HTTP 429 respektuje [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3), u Telegramu [retry_after](https://core.telegram.org/bots/api#responseparameters). Po třetí trvalé chybě 4xx (kromě 408 a 429) zprávu zahodí. Zpráva starší 24 hodin propadne.

## Agent

### Instalace na jednu stanici

Na stránce **Stanice** stáhněte agenta a instalační skript do stejné složky (nebo rozbalte `release/ai-observatory-agent-windows.zip`). V PowerShellu jako správce:

```powershell
.\Install-AOAgent.ps1 -Server https://SERVER:8080 -Pin OTISK_SHA256
```

Skript si vyžádá token, nainstaluje službu **AI Observatory Agent** a uloží nastavení do `HKLM\SOFTWARE\AIObservatory`. Kompilátor nepotřebujete. Užitečné příkazy (ve složce s binárkou, jako správce):

```powershell
.\ao-agent.exe status  # služba, verze, SHA-256 programu, poslední odeslání a chyba, ETW, spojení se serverem
.\ao-agent.exe scan    # souhrn hlášení bez odeslání (--json celé hlášení)
.\ao-agent.exe send    # jednorázově odešle hlášení podle nastavení v registru
.\ao-agent.exe watch   # živě ukazuje příkazy spouštěné AI agenty
```

Agent hlásí každých 15 minut, poprvé zhruba do 5 sekund po startu služby. Log je v `C:\ProgramData\AIObservatory\`. Neodeslaná hlášení ukládá do `spool.json` (nejvýš 1 MiB) a pošle je znovu se stejným ID, server je započítá jen jednou.

### Nasazení přes GPO

1. Zkopírujte obsah `release/windows/` (nebo soubory ze stránky **Stanice**) do `\\DOMENA\NETLOGON\AIObservatory\`. Zápis povolte jen správcům.
2. V předvolbách počítače nastavte pod `HKLM\SOFTWARE\AIObservatory`:
   - `ServerUrl` (REG_SZ), např. `https://SERVER:8080`,
   - `Token` (REG_SZ),
   - `ServerCertSha256` (REG_SZ, otisk certifikátu serveru, **ne** REG_BINARY),
   - volitelně `IntervalMinutes` (REG_DWORD).

   Podklíč `Station` nenastavujte, ten si agent vytvoří sám.
3. Na testovací OU přidejte `Install-AOAgent.ps1` bez parametru `-Server` do *Konfigurace počítače → Zásady → Nastavení systému Windows → Skripty → Po spuštění → PowerShell*. Skript hledá binárku vedle sebe a pak v uvedené složce NETLOGON. Jinou složku určíte parametrem `-Share`.
4. Po restartu ověřte službu **AI Observatory Agent**, log a stanici na nástěnce.

Skript při prvním běhu zaregistruje naplánovanou úlohu **\AI Observatory\Update** (SYSTEM, při startu a každou hodinu), která ho spouští znovu ze sdílené složky. Novou verzi proto nasadíte výměnou `ao-agent.exe` ve sdílené složce. Pro odinstalaci nahraďte instalační skript souborem `Uninstall-AOAgent.ps1`, který odstraní i úlohu, konfiguraci a logy.

### Stav stanice

Každé hlášení nese stav stanice: `start` po startu agenta, `stop` při zastavení služby, `shutdown` při vypnutí nebo restartu Windows a `resume` po probuzení ze spánku nebo skoku hodin (např. po obnově snapshotu VM). Dále nese nastavený interval a čas startu Windows. Hlášení o zastavení trvá nejvýš 2 s a zastavení služby neprodlouží. Při aktualizaci přes `ao-agent install` (i z naplánované úlohy) se `stop` neposílá, nová verze hned pošle `start`.

### Zabezpečení spojení

**Otisk certifikátu.** S `ServerCertSha256` (nebo `--pin`) agent věří **jen tomuto certifikátu**. Certifikační autority, jméno serveru ani platnost nehrají roli. Spojení s jiným certifikátem agent odmítne ještě před odesláním tokenu a `status` ukáže `OTISK NESOUHLASÍ` i s otiskem, který server předložil.

```powershell
# Otisk z certifikátu (na Debianu: openssl x509 -in cert.pem -noout -fingerprint -sha256)
(New-Object Security.Cryptography.X509Certificates.X509Certificate2 .\server.crt).GetCertHashString('SHA256')
# Jedna stanice bez skriptu (jako správce), oddělovače : jsou povolené
.\ao-agent.exe install --server https://SERVER:8080 --token TOKEN --pin 3F2A9C1B...
```

- `https://` bez otisku ověřuje certifikát jen podle veřejných autorit přibalených v agentovi, ne podle firemní CA ani úložiště Windows. Pro interní server proto otisk nastavte.
- Otisk spolu s `http://`, neplatný otisk nebo `ServerCertSha256` jiného typu než REG_SZ agent odmítne jako chybu nastavení. Nic neodešle a `status` chybu ukáže, aby se ověření potichu nevypnulo. `--no-pin` otisk odstraní.
- `http://` funguje dál, `status` ukáže `NEŠIFROVANÉ SPOJENÍ`.

**Klíč stanice.** Při instalaci agent vygeneruje náhodný 256bitový klíč do `HKLM\SOFTWARE\AIObservatory\Station`. Podklíč mohou číst jen SYSTEM a Administrators (na rozdíl od `Token`). Klíč odchází s každým hlášením v hlavičce `X-AO-Station-Key`, jen na server z `ServerUrl`. Agent ho nevypisuje, `status` ukáže jen otisk, např. `nastaven, otisk 3f2a 9c1b 77d0 e412`. Server si u prvního hlášení s klíčem uloží jeho otisk ke jménu stanice. Další hlášení se jménem stanice a jiným nebo chybějícím klíčem odmítne (HTTP 403). Při prvním kontaktu rozhoduje první klíč, proto chraňte přístup k serveru a tokenu.

- **Odmítnutá hlášení** vidíte v detailu stanice (počet, posledních pět pokusů s časem, IP a zkráceným otiskem). První odmítnutí za stanici server oznámí hned, další shrne nejvýš jednou za hodinu.
- **Opakovaná instalace** klíč nemění. **Odinstalace**, reinstalace Windows nebo obnova z image klíč smaže. Pak v detailu stanice rozbalte **Zrušit vazbu klíče**, opište jméno stanice a potvrďte. Historie zůstane, další hlášení vytvoří novou vazbu. Totéž platí po návratu ke starší verzi agenta bez klíče nebo po ruční úpravě hodnoty `Key`.
- **Stanice bez klíče** (starší agent) mají v nástěnce štítek „bez klíče“. Po přechodu všech stanic nastavte `AO_REQUIRE_STATION_KEY=1`.
- `ao-agent send` bez práv správce klíč nepřečte a odešle hlášení jako agent bez klíče. Se `--server` nebo `AO_SERVER` na jinou adresu se klíč neposílá.

**Odpověď serveru.** Na hlášení server odpoví jen `{"ok":true}` nebo `{"ok":false}` a stavovým kódem HTTP, bez textu a dalších polí. Platí to i pro chyby, které hlásí samotný webový framework (příliš velké tělo, jiná metoda než POST). Důvod odmítnutí server zapíše jen do svého logu (`journalctl -u ai-observatory`, řádek `report odmítnut (IP, kód): …`), bez tokenu a klíče. Agent tělo odpovědi nečte ani neukládá. Důvod pro log a `ao-agent status` odvodí z kódu:

| Kód | Hláška agenta | Co udělat |
|---|---|---|
| 200 | (doručeno, i opakovaná dávka) | nic |
| 401 | `neplatný token` | sjednotit `Token` v registru agenta s `AO_TOKEN` na serveru |
| 403 | `server odmítl klíč stanice – je potřeba zrušit vazbu stanice na nástěnce` | stanice má nový klíč (reinstalace, obnova image): v detailu stanice **Zrušit vazbu klíče**. Jiná stanice se stejným jménem je podezřelá, vazbu nerušte |
| 403 | `server odmítl hlášení bez klíče stanice` | agent běží bez přístupu ke klíči (např. `send` bez práv správce), nebo server vyžaduje klíč (`AO_REQUIRE_STATION_KEY=1`). Spusťte agenta jako službu, případně zrušte vazbu |
| 400 | `hlášení odmítnuto jako chybné` | neplatné JSON, jméno stanice nebo formát klíče stanice. Podrobnost je v logu serveru |
| 413 | `hlášení je příliš velké` | tělo nad 16 MiB, podrobnost v logu serveru |
| 429, 503 | `server přetížen` | nic, agent dávku podrží a zkusí znovu za 2 min, pak s rostoucí prodlevou, nejpozději v dalším intervalu. To platí pro každé odmítnutí |
| 5xx | `chyba na serveru` | podrobnost v logu serveru |

Starší server posílá ve `{"ok":...}` ještě text `message`. Nový agent s ním funguje, text jen ignoruje.

## Aktualizace

Data, hesla, token, certifikát i port zůstávají. Na serveru stačí

```bash
cd ~/ai_obervatory && git pull && bash build.sh update
```

Skript sestaví server i agenta pro Windows. Při aktualizaci instalátor ještě před výměnou serveru zazálohuje běžící databázi pod účtem služby. Pokud soubor databáze zatím neexistuje, zálohu přeskočí a pokračuje. Při chybě zálohy vypíše důvod, odstraní `ao-server.new` a skončí s chybou. Původní server běží dál. Po úspěšné výměně binárek se služba restartuje a při startu převede databázi na nové schéma. Před aktualizací si uschovejte také dosavadní binárku `/usr/local/bin/ao-server` a odpovídající konfiguraci.

- **Stanice přes GPO:** nahrajte nový `ao-agent.exe` z **Stanice → Stáhnout agenta** do `\\DOMENA\NETLOGON\AIObservatory\`. Naplánovaná úloha ho do hodiny nasadí, bez restartu a odinstalace.
- **Jednotlivá stanice:** spusťte nový `.\ao-agent.exe install` jako správce. Služba se zastaví, program se vymění a služba se znovu spustí. Konfigurace zůstane.
- **Pořadí:** nejdřív server, pak agenti. Starší server nová pole hlášení ignoruje.

Verze má tvar `3.0.0-beta.1+<commit>.<čas commitu UTC>`, u necommitnutých změn s příponou `-dirty`. Najdete ji u každé stanice, v patičce nástěnky, v `ao-agent status` a na `/health`. Odkaz **Jiná verze agenta** na Přehledu a ve Stanicích ukáže počítače, které za 30 dní ohlásily jinou verzi.

## Záloha a obnova

**Ruční záloha za provozu** pro výchozí cestu na Debianu

```bash
sudo -u ai-observatory /usr/local/bin/ao-server backup \
  "/var/lib/ai-observatory/manual-$(date -u +%Y%m%dT%H%M%SZ).bak"
```

Příkaz čte zdroj z `AO_DB` (výchozí `/var/lib/ai-observatory/ao.db`). U jiné cesty použijte `sudo -u ai-observatory env AO_DB=/cesta/data.db /usr/local/bin/ao-server backup /cesta/kopie.bak`. Cílová složka musí být zapisovatelná pro službu a podporovat pevné odkazy. Cílový soubor nesmí existovat. SQLite zahrne i potvrzené změny z WAL. Samostatnou kopii server před zveřejněním pod cílovým názvem ověří pomocí `quick_check`. Vlastní ji účet, pod kterým příkaz běžel, na Debianu s právy `0600`.

**Automatické zálohy** vznikají při aktualizaci vedle databáze pod názvem `ao.db.<číslo schématu před migrací>.<datum a čas UTC>.bak`. Při vlastní cestě se použije název souboru z `AO_DB` v `server.env`. Instalátor uchová tři poslední automatické zálohy napříč verzemi schématu. Pro ruční kopie volte jiné názvy. Záloha může obsahovat přihlašovací údaje integrací. Uchovávejte chráněnou kopii také mimo server spolu s `/etc/ai-observatory/server.env`, certifikátem, soukromým klíčem a odpovídající verzí serveru.

**Když databáze chybí**, ani jeden příkaz nezaloží databázi ani zálohu. Instalační příkaz `ao-server backup-before-update` vypíše „`Databáze <cesta> zatím neexistuje, záloha se přeskakuje.`“ a skončí s kódem 0. Ruční `ao-server backup <cíl>` vypíše chybu s cestou k chybějící databázi a skončí s kódem 1. Pokud jste očekávali existující data, ověřte cestu `AO_DB` a připojení datového disku.

**Obnova** vrátí data ke chvíli pořízení snímku. Pozdější hlášení, změny vazeb i účtů v něm chybějí. Nejdřív ověřte kopii v izolovaném prostředí. Následující příklad spusťte jako správce v Bashi, upravte cesty a před spuštěním služby obnovte odpovídající konfiguraci a dvojici certifikátu a klíče, pokud se změnily.

```bash
set -e
db=/var/lib/ai-observatory/ao.db
backup=/bezpecna-zaloha/snapshot.bak
test -s "$backup"
systemctl stop ai-observatory
saved=$(mktemp -d "$(dirname "$db")/pred-obnovou.XXXXXXXX")
for file in "$db" "$db-wal" "$db-shm" "$db-journal"; do
    if test -e "$file"; then mv -- "$file" "$saved/"; fi
done
install -o ai-observatory -g ai-observatory -m 600 "$backup" "$db"
# Při návratu ke starší verzi zde vyměňte i server podle pokynů níže.
systemctl start ai-observatory
systemctl is-active ai-observatory
journalctl -u ai-observatory -n 20 --no-pager
```

**Návrat ke starší verzi** vyžaduje starší server i jeho zálohu **před migrací**. Novější schéma starší server odmítne. V postupu výše vyberte odpovídající snímek a ještě před `systemctl start` spusťte `install -m 755 /bezpecna-zaloha/ao-server /usr/local/bin/ao-server`. Poté ověřte verzi na `/health`, přihlášení, historii, vazby stanic a příjem hlášení. Odložené soubory v `$saved` ponechte spolu do dokončení kontroly.

## Nástěnka

**Nabídka:** Monitoring (Přehled, Stanice, Pokrytí, Webové AI), Inventář (Uživatelé, Nástroje, MCP servery), Rizika (Rizika, Příkazy agentů, Katalog rizik). Správce navíc vidí Správu s Auditem a Nastavením (Přihlášení, Účty, Upozornění, Stav upozornění, Admin práva, Zabezpečení, Data).

**Ovládání.** Všechny stránky mají stejné filtry: období, OU včetně podřízených oddělení, nástroj, závažnost a hledání ve stanici, uživateli i příkazu. Sloupce lze řadit, tabulky se stránkují a odkaz s filtry lze poslat dál. Stanice se řadí přirozeně (LAB2 před LAB10). Tabulky lze exportovat do CSV pro Excel (oddělovač `;`). Grafy jsou pod tabulkami. Při jediném denním souhrnu ukazují počty, od druhého dne časový průběh za 90 dní.

**Vzhled.** Světlý a tmavý režim. Výchozí volba **podle systému** se řídí Windows nebo prohlížečem. Přepínač (monitor, slunce, měsíc) je v horní liště a na přihlašovací stránce. Levý panel lze sbalit na ikony. Obojí funguje bez JavaScriptu a pamatuje si to cookie. Tisk je vždy světlý. Barvy splňují kontrast WCAG 2.2 AA a hlídá to automatický test.

### Přehled

- **Souhrnné počty** a pod nimi riziková nastavení a deset nejvážnějších příkazů ve výběru. Dlaždice sčítá kritická a vysoká spuštění a počítá dotčené stanice bez duplicit. V tabulce se stejná stanice, AI agent, proces a příkazový řádek sloučí do jednoho řádku s nejvyšším skóre, celkovým počtem a posledním časem. Vysoká aktivní rizika jsou rozdělená na nová, přijatá a zmírněná politikou podle původní závažnosti. Stanice s více nálezy se do počtu zasažených stanic započte jednou. Odkazy otevřou odpovídající seznamy.
- **Online X / Y**: stanice s hlášením mladším než dva intervaly plus 5 minut (bez známého intervalu 35 minut). Hlášení o vypnutí nebo zastavení platí do dalšího hlášení. Po limitu bez rozloučení je stanice **Nedostupná**. Kliknutím na **Online**, **Vypnuto**, **Agent zastaven** nebo **Nedostupná** otevřete seznam stanic v tomto stavu.
- **Krátkodobá rizika**: nálezy kratší než 24 hodin ukončené za posledních 7 dní (např. zapnutý a hned vypnutý `bypassPermissions`).
- **AI v prohlížečích** má dvě části:
  - **Webové služby podle DNS**: pro každou dvojici služby a prohlížeče počet stanic a poslední den. „Neurčeno“ znamená, že prohlížeč neznáme (viz [Omezení](#omezení-o-kterých-je-dobré-vědět)).
  - **Politiky vestavěných funkcí AI**: počet stanic bez zákazu a s vypnutou funkcí podle poslední politiky počítače. Sleduje [ikonu Copilotu v Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/microsoft365copilotchaticonenabled), Gemini v Chrome, [Leo v Brave](https://github.com/brave/brave-core/blob/master/components/policy/resources/templates/policy_definitions/BraveSoftware/BraveAIChatEnabled.yaml) a [chatbot ve Firefoxu](https://mozilla.github.io/policy-templates/#aicontrols). „Bez zákazu“ zahrnuje i nenastavenou politiku. Vypnutí funkce neblokuje webovou službu. Politiky uživatelů (HKCU) jsou v detailu stanice a uživatele. Do počtů rizik nevstupují.
- **AI nástroje a webové služby celkem**, graf **Vývoj adopce AI za 90 dní**. Adopce počítá instalace AI nástrojů včetně rozšíření a dny s dobou běhu. Samotný VS Code je jen hostitel a nepočítá se. Chybějící dny před nasazením se odhadují. Uzavřené souhrny neobsahují jména a po smazání stanice se nepřepočítávají.

### Další stránky

- **Stanice**: stav (Online, Vypnuto, Agent zastaven, Nedostupná) a od kdy platí, OU, verze agenta, štítky „bez klíče“ a „nešifrováno“, počet AI nástrojů. Detail stanice ukazuje inventář, nálezy, MCP servery, dobu běhu, webové AI s prohlížečem, čas startu Windows, historii stavů za 7 dní a vazbu klíče. Dole je **Smazat data stanice…** (nevratné, agent při dalším hlášení založí nový záznam). Ve Stanicích je i stažení agenta a skriptů.
- **Pokrytí** ukazuje stanice bez hlášení déle než 24 hodin nebo 7 dní. Uvádí i prohlížeče, kde není vypnuté DNS přes HTTPS (DoH) a mohou chybět údaje o webových AI. Po importu CSV z AD porovnává dva podíly ze stejného seznamu ve vybrané OU. Evidované pokrytí zahrnuje stanice s alespoň jedním hlášením, čerstvé jen ty s kontaktem za posledních 24 hodin. Stanice mimo import se do podílů nezapočítají.
- **Rizika**: nález otevřete kliknutím na název. Detail vysvětlí riziko a postup nápravy s ukázkou. Riziko lze přijmout s poznámkou nebo vrátit mezi nové. Nález, který v hlášení chybí, server označí jako vyřešený, při návratu ho znovu otevře. Když agent soubor nastavení nebo politiku v registru nemůže přečíst (soubor zamkl jiný program, chybí práva) nebo má neplatný formát, pošle nálezy z posledního úspěšného čtení beze změny a v detailu stanice pod **Upozornění agenta** uvede zdroj a chybu. Nález tak není vyřešený jen kvůli chybě čtení. Nejdéle 24 hodin od posledního úspěšného čtení, pak nálezy pustí a chyba zůstane. Smazaný soubor, nebo soubor přečtený bez rizika, nález ukončí hned. Paměť drží jen běžící služba: po jejím restartu (a při ručním `ao-agent send`) se nic nedrží. Přijetí platí i po dočasném zmizení. Vyřešené nálezy jsou šedě za aktivními, volba **Jen aktivní** je skryje. Žádoucí nastavení najdete volbou **Vše včetně info**.
- **Příkazy agentů** zobrazují ve výchozím stavu skóre od 5. Vyberte jednotlivé pásmo nebo dolní hranici a řaďte podle skóre. Dlouhý příkaz na Přehledu lze rozbalit.
- **Katalog rizik** uvádí váhy štítků příkazů a vysvětluje nálezy a štítky příkazů a MCP.
- **Webové AI** ukazují aktivní minuty, odeslané a přijaté MB podle služby, prohlížeče a uživatele. Největší odesílatelé jsou nahoře. Při souběhu se minuty jednotlivých domén a prohlížečů sčítají. Denní přehled je i v detailu uživatele a stanice. Den určuje čas hlášení převedený na místní čas serveru. Pokud čas chybí nebo se odchyluje o víc než sedm dní, použije se den přijetí. Export `web_use.csv` uvádí přesné počty bajtů a minut za den, stanici, účet, prohlížeč a doménu. Původní `web.csv` zachovává vzorky DNS se sloupcem `browsers`.

**Skóre příkazů 0–10** počítá server při příjmu a při první migraci pro celou uloženou historii. Migrace sama nevyvolá okamžitá upozornění. Závažnost nálezů nastavení zůstává na stupnici 0–3.

| Skóre | Pásmo | Výchozí zobrazení a upozornění |
|---|---|---|
| 0–2 | Informativní | Po změně filtru |
| 3–4 | Nízké | Po změně filtru |
| 5–6 | Střední | Přehled a Příkazy |
| 7–8 | Vysoké | Navíc denní souhrn, pokud je zapnutý |
| 9–10 | Kritické | Navíc okamžitá zpráva, pokud je nastavený kanál |

Základ je nejvyšší váha štítku. Neznámý štítek dostane podle původní závažnosti 0, 2, 4 nebo 7 bodů. Za `elevated` a `in-dangerous-mode` se přičte po jednom bodu. Další dva body se přičtou jen jednou, pokud se objeví `download` spolu s `encoded-exec`, `agent-encoded` nebo `credentials`, případně `remote-exec` spolu s `network-scan` nebo `ad-recon`. Strop je 10. Například samotné `network-scan` má 7 bodů, s `remote-exec` má 10.

U starších hlášení server rozpozná obal Claude Code s proměnnou `$__claudeCodeScript` a jejím spuštěním přes `Invoke-Expression` jako `agent-shell` (0). Maskovaný `-EncodedCommand ***` s přímým rodičem `claude.exe` u `powershell.exe` hodnotí jako `agent-encoded` (4). Ostatní rizikové štítky zůstávají v platnosti. Značka **nový** označuje první výskyt procesu s daným příkazovým řádkem v uchované historii celé firmy a skóre nemění.

**CSV** zahrnuje všechny stránky výběru. Odkazy přenášejí hledání, období, OU, nástroj a příslušné filtry závažnosti a stavu. Příkazy se exportují po jednotlivých uložených záznamech včetně sloupce `score` a respektují vybrané pásmo. Přímá adresa bez filtrů, například `/export/activity.csv`, stáhne úplná data včetně informačních záznamů. Název souboru i audit rozlišují úplný export (`all`) a výběr. `days-0` znamená celé období, `min-2` závažnost od střední. Místo hledaného textu se ukládá krátký otisk `q-`, aby se do názvu ani auditu nedostaly části příkazů.

Na 300 stanicích a 360 000 záznamech příkazů se stránky načítají zhruba za 0,01–0,5 s a vykreslování nebrzdí příjem hlášení (měřeno na syntetických datech). Formuláře odmítají požadavky z cizího původu podle hlaviček `Sec-Fetch-Site` a `Origin`.

## Ověření binárek (otisky, SBOM, podpis)

`.\build.ps1 All` i `bash build.sh` zapíšou vedle balíčků:

- `release/SHA256SUMS`: SHA-256 všech výstupů ve tvaru `sha256sum` (agent, server, oba archivy, skripty, SBOM),
- `release/sbom.json`: seznam všech knihoven ve formátu CycloneDX 1.5.

**Otisky.** Na Debianu `cd release && sha256sum -c SHA256SUMS`, ve Windows `Get-FileHash .\release\windows\ao-agent.exe`. Na stanici `ao-agent.exe status` vypíše cestu programu a jeho SHA-256, které musí odpovídat řádku `windows/ao-agent.exe`:

```
AI Observatory agent 3.0.0-beta.1+724b3c8.20261229T1622
  program:       C:\Program Files\AIObservatory\ao-agent.exe
  SHA-256:       <64 hex znaků, malými písmeny>
```

Agent spočítá SHA-256 jednou za běh služby a posílá ho v každém hlášení v poli `agent_sha256`. V detailu stanice je u verze agenta zkrácený otisk. Celý se ukáže po najetí myší. Ve **Stanice → Stáhnout agenta** správce najde celý otisk nabízeného souboru `ao-agent.exe`. Pro přepínač `--pin` použijte otisk certifikátu serveru.

Filtr **Jiná binárka než nabízená** najde i stanice se stejnou verzí, ale jiným souborem. Na Přehledu a ve Stanicích odkaz ukazuje rozdíly za posledních 30 dní. Starší agenty a stanice bez platného otisku porovnání vynechá. Nástěnka porovnává se souborem, který sama nabízí ke stažení (obvykle sestavený `build.sh` na serveru a nepodepsaný). Na stanice, i do sdílené složky GPO, proto nasazujte právě tento soubor. Jiné sestavení nebo podepsaná kopie mají jiný otisk a všechny takové stanice se ukážou jako „Jiná binárka“. Hodnotu hlásí sama stanice, takže shoda sama o sobě nedokazuje pravost programu.

**Reprodukovatelné sestavení.** Stejný commit sestavený stejnou verzí Rustu dá bajtově shodné `ao-agent.exe` a `ao-server` v jakékoli složce a pod jakýmkoli účtem. Časy ve verzi, v hlavičce PE a v archivech jsou časem commitu. Cesty ke zdrojům se v binárce nahradí pevnými `/build` a `/cargo`, takže neobsahuje jméno toho, kdo ji sestavil.

```powershell
git checkout 724b3c8                     # commit z verze agenta (část za „+“ před tečkou)
$env:AO_RUST_TOOLCHAIN = '1.101.0'       # verze rustc ze sbom.json (metadata.tools)
.\build.ps1 All                          # pak porovnejte release\SHA256SUMS
.\build.ps1 Reproduce                    # nebo: sestaví commit podruhé v jiné složce a porovná všechny soubory
```

Na Debianu totéž dělá `bash build.sh reproduce` se stejnou proměnnou `AO_RUST_TOOLCHAIN`. Windows a Debian používají jiný překladač a linker (Zig a clang proti gcc, musl a mingw), proto dávají jiné bajty. Porovnávejte vždy sestavení ze stejné platformy.

**SBOM** obsahuje každý balíček z `Cargo.lock` s verzí, licencí, SHA-256 balíčku `.crate` (stejná hodnota jako v `Cargo.lock`), odkazem ke stažení a stromem závislostí, a také verze nástrojů sestavení. Přehled licencí:

```powershell
(Get-Content .\release\sbom.json -Raw | ConvertFrom-Json).components |
    Select-Object name, version, @{n='licence'; e={ $_.licenses[0].expression }} | Format-Table
```

**Podpis (volitelný).** S certifikátem pro podpis kódu (`.pfx`) ho `build.ps1` podepíše. Bez certifikátu se nic nepodepisuje.

```powershell
$env:AO_SIGN_PFX = 'D:\podpis\firma-code-signing.pfx'
$env:AO_SIGN_PASSWORD = Read-Host 'Heslo k PFX'                # jen proměnná prostředí, nikdy parametr
$env:AO_SIGN_TIMESTAMP_URL = 'http://timestamp.digicert.com'   # volitelně: podpis platí i po vypršení certifikátu
.\build.ps1 All
Get-AuthenticodeSignature .\release\windows\ao-agent.exe | Format-List Status, SignerCertificate
```

Použije se `signtool.exe` nebo `osslsigncode` z PATH (nebo `AO_SIGNTOOL`), jinak `Set-AuthenticodeSignature`. `signtool` a `osslsigncode` dostanou heslo jako argument, na sdíleném počítači ho tak uvidí jiní správci v seznamu procesů. Vedle podepsaného souboru zůstane `ao-agent-unsigned.exe` pro porovnání se sestavením ze zdrojů, nenasazuje se.

Instalační skript umí nepodepsanou binárku odmítnout. Parametr přidejte i ve skriptu v GPO. Uloží se do naplánované úlohy, takže kontrolou projde každá další verze:

```powershell
.\Install-AOAgent.ps1 -SignerThumbprint 0123456789ABCDEF0123456789ABCDEF01234567   # jen tento certifikát (SHA-1, více oddělte čárkou)
.\Install-AOAgent.ps1 -RequireSignature                                            # jakýkoli platný podpis, kterému Windows důvěřuje
```

Certifikátu musí stanice důvěřovat (veřejná nebo firemní CA, případně vlastní certifikát rozeslaný přes GPO do *Důvěryhodní vydavatelé* a *Důvěryhodné kořenové certifikační autority*). Otisk zjistíte příkazem `(Get-AuthenticodeSignature .\ao-agent.exe).SignerCertificate.Thumbprint`.

## Omezení, o kterých je dobré vědět

- **Detekuje, neblokuje.** K blokování slouží firemní politiky nástrojů (např. `C:\Program Files\ClaudeCode\managed-settings.json` pro Claude Code, agent ukazuje, kde je nasazená), AppLocker a firewall.
- **Webové AI** pokrývají jen domény z [katalogu agenta](agent/src/catalog.rs). Dotaz DNS může vzniknout na pozadí a nedokládá návštěvu, přihlášení ani použití AI. Prohlížeč agent pod SYSTEM pozná podle procesu, který se ptal (ETW DNS-Client), ze [seznamu prohlížečů](proto/src/lib.rs): Edge, Chrome, Firefox, Brave, Opera, Vivaldi, Arc, Chromium, Waterfox, LibreWolf, Zen, Comet, DuckDuckGo a Internet Explorer. Prohlížeče se stejným názvem procesu nerozliší.
- **Neurčeno** znamená, že pro stanici, doménu a den chybí přiřazení k prohlížeči: starší hlášení, samotný vzorek mezipaměti, dotaz přes službu Windows nebo od krátce běžícího procesu. Bez přiřazení i bez vzorku se služba nemusí objevit vůbec. Stanice může mít u jedné služby více řádků podle prohlížeče. Domény, na které se ptaly jen AI aplikace (např. Codex volá chatgpt.com), mezi webové AI nepatří.
- **DNS přes HTTPS (DoH).** Když prohlížeč vyřídí dotaz sám, Windows ho nezaznamená. Agent hlásí, jak je DoH nastavené politikou. Nastavení uživatele nečte. Režim lze řídit politikami [Chrome](https://chromeenterprise.google/policies/dns-over-https-mode/), [Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/dnsoverhttpsmode) a [Firefoxu](https://mozilla.github.io/enterprise-admin-reference/reference/policies/dnsoverhttps/). Agent nastavení DNS nemění.
- **Firefox.** Agent odhaduje stav podle [pravidel Mozilly](https://github.com/mozilla-firefox/firefox/blob/release/toolkit/components/enterprisepolicies/WindowsGPOParser.sys.mjs): celá politika počítače má přednost před uživatelskou, `AIControls` přebíjí starší `GenerativeAI`, `SidebarChatbot` přebíjí `Default` a `Chatbot` přebíjí `Enabled`. Neuzamčenou volbu může uživatel změnit. U starších verzí ověřte výsledek v `about:policies`.
- **Provoz s webovými AI** se počítá jen pro adresy z odpovědí DNS na domény z katalogu. Když služba sdílí adresu CDN s jiným webem, započítá se do 10 minut od dotazu i provoz toho webu. Bez odpovědi DNS se provoz nezapočítá (DoH, adresa uložená v prohlížeči před startem agenta). Nahrání souboru na jinou doménu služby, která není v katalogu (např. úložiště souborů), se také nezapočítá. U přijatých paketů UDP (QUIC) Windows někdy neuvádí správné číslo procesu, přijatá data pak mohou chybět (např. Chrome a Gemini), odeslaná by měla sedět. Měření potřebuje vlastní systémovou relaci ETW. Windows jich dovolí nejvýš 8 a část může obsadit antivirus (EDR). Když relace nejde spustit, agent jede dál jen s DNS a `ao-agent status` ukáže „provoz s AI: neměří se“.
- **Bez práv SYSTEM/admin** (např. ruční `scan`) vidí agent jen profil aktuálního uživatele a místo ETW používá snímky procesů po 2 s, které nezachytí velmi krátké příkazy.
- **Okamžité hlášení změn** sleduje složky s nastavením v profilech a firemní politiky v `C:\Program Files`, `C:\ProgramData` a `HKLM\SOFTWARE\Policies`. Nastavení kratší než ~2 s se může minout a mezistavy při rychlých změnách se nemusí odeslat. Nastavení v projektových složkách, politiky HKCU a síťové disky se kontrolují jen při pravidelném skenu.
- **Stav stanice** závisí na tom, co Windows službě oznámí. Při vypnutí s rychlým spuštěním (výchozí „Vypnout“ ve Windows 10/11) se služby uspí. Agent pak nemusí poslat `shutdown` a po zapnutí pošle spíš `resume` než `start`. Výpadek proudu ani tvrdé vypnutí VM agent oznámit nemůže, server je pozná jen podle chybějících hlášení.
- **Codex a Claude Code v rozšíření editoru** spouští vlastní `codex.exe` a `claude.exe` ze složky rozšíření. Agent je podle cesty hlásí jako rozšíření („OpenAI Codex (rozšíření)“, „Claude Code (rozšíření)“).
- **Oddělení (OU)** ve Stanicích patří počítači, v Uživatelích se bere z nejnovějšího záznamu účtu. Přítomnost účtu na stanici nedokládá používání AI.
- **Přiřazení k uživateli** je podle profilu a relace. Na sdílených stanicích se procesy přiřazují relaci, ve které běží.
- Agent nevidí přenosné aplikace mimo známé cesty, WSL ani soukromá zařízení. Rozšíření prohlížeče pro podrobnější sledování webových AI verze 3 nemá.
- **Právně:** hostname a uživatel jsou osobní údaje. Před ostrým provozem informujte zaměstnance (GDPR, § 316 zákoníku práce).

## Přechod ze starších verzí

Platí jen pro instalace z doby před betou. Nová instalace nic z toho nepotřebuje.

- **Server na HTTP.** Aktualizace ponechá původní konfiguraci a připraví certifikát. Pro přechod ponechte starým agentům port HTTP jen pro hlášení a nástěnku přesuňte na HTTPS:

  ```ini
  AO_LISTEN=0.0.0.0:8443
  AO_TLS_CERT=/etc/ai-observatory/server.crt
  AO_TLS_KEY=/etc/ai-observatory/server.key
  AO_LISTEN_HTTP=0.0.0.0:8080
  ```

  Port HTTP přijímá jen hlášení a `/health`. Token, klíč stanice i hlášení jdou přes něj nešifrovaně, proto ho používejte jen v izolované síti. Stanice, které naposledy hlásily přes HTTP, mají štítek **nešifrováno**. Až je převedete na HTTPS s otiskem, odstraňte `AO_LISTEN_HTTP` a upravte i `AO_DASHBOARD_URL`.
- **Sdílené heslo nástěnky.** Po aktualizaci vytvoří server z `AO_ADMIN_USER` a `AO_ADMIN_PASSWORD` účet správce, přihlaste se na `/login`.
- **Teams v databázi verze 8.** Adresu Teams přesuňte z `AO_WEBHOOK_URL` do `AO_TEAMS_WEBHOOK_URL`. `AO_WEBHOOK_URL` teď vždy znamená obecný JSON. Starší zprávy bez určeného kanálu se ponechají bez odeslání do konce retence.
- **Starší data** mají některé údaje jen odhadem: doby nálezů z databáze verze 6, adopce za dny před nasazením a webové AI bez prohlížeče („neurčeno“).
- **Agenti bez klíče stanice** a se starší verzí: viz [Klíč stanice](#zabezpečení-spojení) a odkaz **Jiná verze agenta**.

## Vývoj

Ve Windows spouštějte skript v 64bitovém PowerShellu. Používá systémové `curl.exe` a `tar.exe`, připraví Rust GNU přes rustup a stáhne Zig a cargo-zigbuild (s kontrolou SHA-256) do `target/tools/`. MSVC ani práva správce nejsou potřeba.

```powershell
.\build.ps1 Test       # testy agenta, serveru, protokolu a SBOM, testy podpisu a -RequireSignature
.\build.ps1 Agent      # balíček pro Windows
.\build.ps1 Server     # balíček pro Debian
.\build.ps1 All        # oba balíčky, release/SHA256SUMS a release/sbom.json
.\build.ps1 Reproduce  # dvě sestavení commitu v různých složkách a porovnání (asi 10 minut)
```

Na Debianu: `bash build.sh server` (server), `bash build.sh test` (testy serveru, protokolu a SBOM), `bash build.sh reproduce` (kontrola shody).

Struktura: `proto/` (formát hlášení), `agent/` (Windows), `server/` (API, SQLite a nástěnka, grafy jako SVG ze serveru), `buildtools/` (SBOM a kontrola hlavičky PE) a `deploy/` (Debian, GPO, podpis a jeho testy). Výstupy v `target/` a `release/` zůstávají lokální.

## Stav ověření

Testy používají jen syntetická data a `127.0.0.1`. Ve VM se ověřuje ve zkušební doméně se serverem na Debianu a dvěma stanicemi s Windows 11.

**Automatické testy:** 336 testů prošlo (155 agent, 13 protokol, 162 server, 6 SBOM a nástroje sestavení) a 10 testů podpisu.

### Ověřeno ve VM

| Co | Výsledek |
|---|---|
| Agent jako služba pod SYSTEM | instalace z nástěnky, aktualizace bez odinstalace a `ao-agent status` na dvou stanicích v doméně |
| Instalace serveru a `bash build.sh update` | ověřeno před zavedením HTTPS |
| Příkazy AI agentů (ETW jádra) | `arp -a`, `whoami` a `ping` spuštěné Codex Desktop zachyceny s celým příkazovým řádkem, řetězcem procesů a uživatelem. Příkazy zadané ručně uživatelem se nezobrazí |
| Okamžité hlášení změn | zapnutí i vypnutí rizikového nastavení Claude Code odešlo hlášení do 2 s, na nástěnce krátkodobý nález |
| Neodeslané události | přežijí restart služby, server je započítá jen jednou |
| Firemní politiky Claude Code a Codexu | agent politiku rozpozná, nález označí jako zmírněný a nástěnka ukáže původní závažnost. Že Claude Code sám odmítne režim bez potvrzování, ověřeno není |
| Politiky Copilotu v Edge a Gemini v Chrome | politika počítače, politika přihlášeného uživatele čtená pod SYSTEM, přednost počítače, shoda s `edge://policy` |
| Upozornění do Telegramu | zkušební zpráva i nový nález doručeny, odkaz funguje s `AO_DASHBOARD_URL` |
| OU stanice a uživatele | ověřeno ručním `scan`, jako služba zatím ne |

### Ověřeno jen testy (ve VM zatím ne)

| Co | Co testy pokrývají |
|---|---|
| Záloha a obnova | Kopie při zápisu do WAL, oprávnění na Windows, rotace podle data, start serveru nad obnoveným souborem, přihlášení a příjem hlášení na 127.0.0.1. Ověřeny oba příkazy při chybějící databázi, chyba při poškozené databázi a úklid instalátoru v simulaci. Automatická záloha přes systemd a návrat ke starší verzi na Debianu čekají na ověření. |
| CSV, Přehled a Pokrytí | Odkazy a rozsah devíti exportů na syntetických datech, stažení čtenářem a audit, vysoká rizika podle stavu a počty stanic, posledních 24 hodin včetně hranice a omezení na import AD a OU. |
| HTTPS na serveru | certifikát z OpenSSL, shoda otisku, chyby klíče a certifikátu, souběh s HTTP. Nová instalace s HTTPS na Debianu zatím neověřena |
| TLS s otiskem v agentovi | správný otisk projde, jiný certifikát se odmítne před odesláním tokenu, `https://` bez otisku odmítne certifikát podepsaný sám sebou, otisk jiného typu než REG_SZ ověření nevypne |
| Klíč stanice | vytvoření, oprávnění, zachování při reinstalaci, smazání při odinstalaci, žádný klíč v logu ani spoolu (na dočasném klíči v HKCU). Server: první vazba, odmítnutí, hodinové souhrny, rušení vazby, povinný klíč |
| Odpověď serveru jen `{"ok":...}` | přesné tělo pro 200, opakovanou dávku, 401, 403, 400, 413 a 405 přes HTTP. Agent: hláška podle kódu se serverem nového i starého formátu na 127.0.0.1, tělo odpovědi se nedostane do logu ani `status.json` |
| Účty, role a audit | přihlášení, vypršení relace, omezení pokusů, vynucená změna hesla, blokace, oprávnění, ochrana posledního správce, CSRF, audit, retence |
| Přihlášení AD | syntetický server LDAPS: skupinové filtry, změny rolí, chybná hesla, cizí identita, kontrola certifikátu, časový limit, délka relace, místní přihlášení při výpadku. Skutečné AD a vnořené členství neověřeny |
| Nastavení v nástěnce | uložení bez restartu, přednost `server.env`, neplatné hodnoty, tajné hodnoty mimo HTML a audit, testy AD, ukončení relací při ztrátě členství |
| Stav a dostupnost stanic | `start`, `stop`, `shutdown`, `resume`, prodleva upozornění, hromadný restart 300 stanic. Skutečné vypnutí, spánek a obnova snapshotu neověřeny |
| Upozornění | všech pět formátů, slučování, pořadí, výpadky a vypršení. Slack, Discord, Teams a obecný webhook proti skutečné službě neověřeny |
| Měření webových AI na serveru | Migrace nad existující databází, opakované i závěrečné dávky, retence, filtry, CSV, práh a lokální webhook. Testováno se syntetickými hlášeními. Ve VM neověřeno. |
| Webové AI podle prohlížeče, politiky Brave a Firefoxu | přiřazení dotazů, souběh prohlížečů, migrace, CSV, pravidla přednosti politik. Ve VM zbývá ověřit, že ETW přiřadí dotaz procesu prohlížeče, a shodu s `brave://policy` a `about:policies` |
| Provoz prohlížečů, AI rozšíření, webové aplikace, DoH | aktivní minuty a práh pro kartu na pozadí, minuta rozdělená mezi dvě dávky, spool, adresy jen z čerstvých odpovědí DNS, rozložení dat síťové události, práce na paket (~0,1 µs v release), shody jen s katalogem, politiky rozšíření a DoH. Ruční `scan` na vývojové stanici: tři nálezy DoH bez politiky, žádné rozšíření z katalogu (žádné tam není). Tvar `userPermissions` v `extensions.json` ověřen na skutečném profilu Firefoxu. Stav měření v `ao-agent status`. Skutečné síťové ETW, QUIC, DoH, zátěž CPU a RAM ve VM neověřeny |
| Rozšíření editorů (Codex, Claude Code) | rozlišení podle cesty na vzorcích z vývojové stanice |
| Skóre příkazů | Přepočet historie ze schématu 24, kompatibilita obalů, pásma, CSV, Přehled a denní souhrn na syntetických datech. Přesný počet okamžitých upozornění ověřen s místním příjemcem. |
| Výkon nástěnky | 300 stanic a 360 000 syntetických příkazů. Medián tří vykreslení Přehledu 0,50 s a výchozí stránky Příkazy 0,24 s ve vývojovém sestavení. |
| Podpis a `-RequireSignature` / `-SignerThumbprint` | podpis přes `Set-AuthenticodeSignature`, odmítnutí nepodepsaného, nedůvěryhodného, cizího a pozměněného souboru. `signtool`, `osslsigncode`, časové razítko a certifikát důvěryhodné CA neověřeny |
| SBOM | všech 184 balíčků z `Cargo.lock` s verzí, licencí a checksumem |
| SHA-256 programu v `ao-agent status`, hlášení a nástěnce | Ruční `status` na vývojové stanici. Testy výpočtu v agentovi, migrace, detailu stanice a filtru přes HTTP včetně výměny souboru se stejnou verzí. Ve VM neověřeno. |
| Admin práva na serveru | Migrace nad existující databází, neznámé relace, všechny tři režimy, výjimky a jejich vypršení, odhlášení a opětovné přihlášení, odebrání členství, 30 dní bez relace a lokální webhook. Ve VM neověřeno. |
| SHA-256 programu v `ao-agent status` a v hlášení | test a ruční `status` na vývojové stanici. Hlášení: test pole v protokolu a výpočtu v agentovi, ve VM neověřeno |
| Práva správce v agentovi | rozhodnutí podle syntetických tokenů (i deny-only s UAC) a členů skupiny, limit 200, nálezy UAC, správce domény podle RID 512/518/519 (i z jiné domény, ne na řadiči), štítek *elevated*, staré JSON. Ruční `scan` na vývojové stanici (správce přes doménovou skupinu, s UAC). Token relace pod SYSTEM, povýšený proces a vypnuté UAC ve VM neověřeny |
| Nečitelný soubor nastavení nebo politika | zamčený soubor (otevřený bez sdílení), neplatný JSON a TOML, smazaný a opravený soubor, vypršení 24 h, restart služby, projekty z `.claude.json`, politika Claude Code a Codexu. Ve VM neověřeno |
| Reprodukovatelné sestavení ve Windows | dvě sestavení jednoho commitu v různých složkách dala shodných všech 7 souborů. Na jiném počítači a pod jiným účtem neověřeno |

### Zatím neověřeno

- **Nasazení a aktualizace přes GPO** (naplánovaná úloha).
- **Reprodukovatelné sestavení na Debianu** (`bash build.sh reproduce`), skript je zkontrolovaný jen syntakticky.
