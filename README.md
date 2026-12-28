# AI Observatory 3.0 (prototyp)

Zjišťuje, **jaké AI nástroje se ve firmě používají, kým, jak často a s jakými oprávněními**. Hlavním cílem je odhalit nebezpečné nastavení AI agentů, třeba když uživatel povolí agentovi spouštět příkazy bez ptaní, připojí MCP server se shellem nebo agent začne skenovat síť.

- **Agent pro Windows** (`ao-agent.exe`, 1,2 MB, ~10 MB RAM) běží jako služba pod SYSTEM. Nasazuje se přes GPO a data pouze odesílá. Od serveru nepřijímá žádné příkazy ani nastavení.
- **Server pro Debian** (`ao-server`, jedna statická binárka) obsahuje HTTP API, databázi SQLite a českou webovou nástěnku.

> Jde o výzkumný prototyp. Spojení je zatím **nešifrované HTTP** se sdíleným tokenem. TLS, podpisy a řízení přístupu přijdou v další fázi.

## Co agent zjišťuje

| Oblast | Jak | Příklad výsledku |
|---|---|---|
| Nainstalované AI aplikace | registry Uninstall (stroj i uživatelé), balíčky AppX, známé složky ve všech profilech | ChatGPT, Claude Desktop, Codex, Copilot, Cursor, Windsurf, Kiro, Ollama, LM Studio… |
| AI agenti v příkazové řádce | npm, `~/.local/bin`, konfigurační složky | Claude Code, Codex CLI, Gemini CLI, Copilot CLI, opencode, Aider |
| Rozšíření editorů | `.vscode`, `.cursor`, `.windsurf`… | Copilot, Cline, Roo Code, Continue, Claude Code, Codex, Gemini, Amazon Q… |
| Lokální modely | `~/.ollama/models` | `llama3:8b`, `qwen2.5-coder:7b` |
| Intenzita používání | počet relací za 7 dní podle souborů s historií (obsah se nečte), doba běhu aplikací podle uživatele | „Claude Code: 14 relací, naposledy včera“ |
| **Riziková nastavení** | čtení konfigurací (viz níže) | `defaultMode=bypassPermissions`, `sandbox_mode=danger-full-access` |
| **MCP servery** | konfigurace Claude Desktop/Code, Codex, Gemini, VS Code, Cursor, Windsurf, Cline, Roo, LM Studio | `nmap-mcp` se štítkem *network-scan*, `filesystem` na `C:\` |
| **Příkazy spuštěné AI agentem** | ETW (start každého procesu), záložně snímky procesů | `claude.exe > powershell.exe > Test-NetConnection 10.0.0.5 -Port 445` |
| Webové AI | DNS cache stanice (vzorek každých 5 min) | chatgpt.com, claude.ai, gemini.google.com… |
| Kdo | přihlášení uživatelé (relace), vlastník profilu | `FIRMA\novak` na `PC-UCETNI-03` |

### Riziková nastavení, která agent hlásí

- **Claude Code:** `bypassPermissions`, potvrzený `--dangerously-skip-permissions`, povolený libovolný `Bash(*)`/`PowerShell` nebo síťové příkazy (`nmap`, `ssh`, `curl`…), přístup k celému disku, auto-povolení MCP z repozitářů, hooky, přesměrovaný API endpoint. Prochází i nastavení jednotlivých projektů.
- **Codex:** `danger-full-access`, `approval_policy=never`, síť v sandboxu (i v profilech).
- **Gemini CLI:** režim YOLO, `autoAccept`.
- **VS Code / Cursor / Windsurf:** `chat.tools.autoApprove`, automaticky schválené příkazy terminálu (včetně zástupného `/.*/`), YOLO režim Cursoru.
- **MCP servery:** štítky *shell, network-scan, remote, filesystem(-broad), database, directory, infra, email, browser* a automatické schvalování nástrojů (Cline, Roo…).
- **Ollama** otevřená do sítě (`OLLAMA_HOST=0.0.0.0`).
- **Spuštění agenta s nebezpečným přepínačem** (`--dangerously-skip-permissions`, `--yolo`, `--full-auto`…).
- **Příkazy agentů:** skenování sítě, průzkum AD (`nltest`, `Get-ADComputer`…), vzdálené spouštění (`psexec`, `Enter-PSSession`), přístup k heslům, vypínání ochrany, kódované PowerShell příkazy, stahování.

U editorů (VS Code, Cursor) se zaznamenávají jen rizikové příkazy, protože jejich terminál používá i sám uživatel. U samostatných agentů (Claude Code, Codex…) se ukládá vše.

Ze souborů se neposílají žádné hodnoty proměnných prostředí. Argumenty MCP serverů, které vypadají jako tokeny nebo hesla, se maskují (`***`).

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

Skript vytvoří systémového uživatele a službu `ai-observatory`. V `/etc/ai-observatory/server.env` najdete přihlášení do nástěnky (`AO_ADMIN_USER`, `AO_ADMIN_PASSWORD`) a token pro agenty (`AO_TOKEN`). Nástěnku otevřete na `http://SERVER:8080/`. Nahraďte `SERVER` názvem nebo IP adresou serveru. Instalátor nemění firewall. Port zpřístupněte jen v testovací síti.

Opakovaná instalace zachová konfiguraci i SQLite databázi v `/var/lib/ai-observatory/ao.db`. Adresu a port určuje `AO_LISTEN`, databázi `AO_DB` a dobu uchování historie `AO_RETENTION_DAYS` (výchozí hodnota 180 dní). Po změně nastavení použijte `sudo systemctl restart ai-observatory`. Logy zobrazíte příkazem `sudo journalctl -u ai-observatory -f`. Server odinstalujete pomocí `sudo bash deploy/debian/uninstall.sh` ze zdrojů nebo `sudo bash debian/uninstall.sh` z balíčku. Volba `--purge` smaže i konfiguraci a databázi.

### 2. Zkouška na jedné stanici (Windows 10/11 x64)

V PowerShellu **jako správce** spusťte následující příkazy. Token zadejte na výzvu.

```powershell
.\build.ps1 Install -Server http://SERVER:8080
& "$env:ProgramFiles\AIObservatory\ao-agent.exe" status
```

Pokud už máte `release/ai-observatory-agent-windows.zip`, rozbalte ho a v jeho složce spusťte `.\Install-AOAgent.ps1 -Server http://SERVER:8080`. Tato varianta nevyžaduje kompilátor. Ve složce s binárkou můžete po konfiguraci služby použít také:

```powershell
.\ao-agent.exe scan    # vypíše souhrn hlášení včetně OU bez odeslání (--json celé hlášení)
.\ao-agent.exe send    # jednorázově odešle hlášení podle nastavení v registru
.\ao-agent.exe status  # diagnostika: služba, verze, poslední odeslání a chyba, ETW, spojení se serverem
.\ao-agent.exe watch   # živě ukazuje příkazy spouštěné AI agenty
```

### 3. Nasazení přes AD (GPO)

1. Zkopírujte obsah `release/windows/` do `\\DOMENA\NETLOGON\AIObservatory\`. Zápis povolte jen správcům.
2. V předvolbách počítače nastavte pod `HKLM\SOFTWARE\AIObservatory` hodnoty `ServerUrl` a `Token` typu REG_SZ, případně `IntervalMinutes` typu REG_DWORD.
3. Na testovací OU přidejte `Install-AOAgent.ps1` bez parametru `-Server` do *Konfigurace počítače → Zásady → Nastavení systému Windows → Skripty → Po spuštění → PowerShell*. Skript hledá binárku vedle sebe, poté v uvedené složce NETLOGON. Jinou složku lze zvolit parametrem `-Share`.
4. Po restartu ověřte službu **AI Observatory Agent** a log v `C:\ProgramData\AIObservatory\`.

Skript si při prvním běhu zaregistruje naplánovanou úlohu **\AI Observatory\Update** (SYSTEM, při startu a každou hodinu), která ho znovu spouští ze sdílené složky. Novou verzi proto nasadíte jen výměnou `ao-agent.exe` ve sdílené složce. Stanice si ji vezmou do hodiny, bez restartu a bez odinstalace. Při shodné binárce se nic nestane. Pro odinstalaci nahraďte instalační skript souborem `Uninstall-AOAgent.ps1`, který odstraní i úlohu, konfiguraci a logy.

Agent hlásí každých 15 minut, poprvé přibližně 20–120 sekund po startu. Neodeslané události ukládá do `spool.json` s limitem 1 MiB. Server podle `report_id` rozpozná opakované doručení stejné dávky.

## Aktualizace (bez přeinstalace)

Postup je vždy stejný: opravit, commitnout, na serveru stáhnout a sestavit. Data, hesla, token i port zůstávají.

```bash
# Debian: stáhne změny z gitu, sestaví server i agenta pro Windows, vymění binárky a restartuje službu
bash build.sh update
```

Nový agent je pak ke stažení v nástěnce (horní lišta na **Přehledu** a **Stanicích**: `ao-agent.exe`, `Install-AOAgent.ps1`). Na stránce Stanice uvidíte, které stanice ještě běží s jinou verzí.

- **Testovací stanice:** stáhněte `ao-agent.exe` z nástěnky a jako správce spusťte `.\ao-agent.exe install`. Služba se zastaví, exe se vymění a služba se znovu spustí. Konfigurace zůstane v registru.
- **Stanice přes GPO:** nahrajte nový `ao-agent.exe` do `\\DOMENA\NETLOGON\AIObservatory\`. Naplánovaná úloha ho do hodiny nasadí.

Verze má tvar `3.0.0-alpha.1+<commit>.<čas UTC>` (s příponou `-dirty` u necommitnutých změn). Uvidíte ji v nástěnce u každé stanice, v patičce nástěnky (server), v `ao-agent status` a na `http://SERVER:8080/health`.

Databáze se při spuštění nového serveru sama převede na nové schéma (číslované migrace). Starší server novější databázi odmítne otevřít, místo aby ji poškodil.

Postup ověření ve VM je v [docs/TEST-VM.md](docs/TEST-VM.md).

## Nástěnka

**Přehled** (počty, graf nejrozšířenějších nástrojů podle počtu stanic, webové AI, vysoká rizika, rizikové příkazy) · **Stanice** · **Uživatelé** · **Nástroje** · **Rizika** · **Příkazy agentů** · **MCP servery** · **Webové AI** · export do CSV (pro Excel, oddělovač `;`).

## Omezení, o kterých je dobré vědět

- **Detekuje, neblokuje.** K blokování slouží firemní politiky nástrojů (např. `C:\Program Files\ClaudeCode\managed-settings.json` pro Claude Code; agent ukazuje, kde je nasazená), AppLocker a firewall.
- **Webové AI** se poznají jen podle DNS: víme, že stanice komunikovala s chatgpt.com, ale ne kdo a k čemu. Podrobnosti by dalo rozšíření prohlížeče, které ale zatím není.
- **Bez práv SYSTEM/admin** (např. při ručním `scan`) agent vidí jen profil aktuálního uživatele a místo ETW používá snímky procesů po 2 s, které nezachytí velmi krátké příkazy.
- Nevidí přenosné aplikace mimo známé cesty, WSL ani soukromá zařízení.
- Přiřazení k uživateli je podle profilu a relace. Na sdílených stanicích se procesy přiřazují relaci, ve které běží.
- **Právně:** hostname a uživatel jsou osobní údaje. Před ostrým provozem informujte zaměstnance (GDPR, § 316 zákoníku práce). Agent nečte obsah promptů, souborů ani historii prohlížeče.

## Vývoj

Ve Windows spouštějte skript v 64bitovém PowerShellu. Používá systémové `curl.exe` a `tar.exe`, připraví Rust GNU přes rustup a stáhne Zig a cargo-zigbuild do `target/tools/`. U obou balíčků ověří SHA-256.

```powershell
.\build.ps1 Test     # všechny testy agenta, serveru a protokolu
.\build.ps1 Agent    # balíček pro Windows
.\build.ps1 Server   # balíček pro Debian
.\build.ps1 All      # oba balíčky a release/SHA256SUMS
```

Na Debianu použijte `bash build.sh server` pro sestavení serveru a `bash build.sh test` pro testy serveru a protokolu.

V kořeni najdete `proto/` (formát hlášení), `agent/` (Windows), `server/` (API, SQLite a nástěnka) a `deploy/` (Debian a GPO). Výstupy v `target/` a `release/` zůstávají lokální.

### Stav ověření

| Co | Stav |
|---|---|
| Jednotkové testy (pravidla, parsování konfigurací, maskování tajemství, DNS, ukládání a vykreslení na serveru, ochrana CSV, kompatibilita protokolu) | 47 testů prošlo (28 agent, 19 server), včetně migrací databáze a stahování agenta |
| Sken reálné stanice bez admin práv (0,7 s, nalezeny Claude Code, Codex, rozšíření, webové AI) | ověřeno |
| Zachycení příkazů spuštěných Claude Code snímkováním (`ping`, `Test-NetConnection`) a odeslání na server | ověřeno |
| Spotřeba agenta (10,5 MB RAM, ~0,5 % jednoho jádra) | změřeno |
| ETW pod SYSTEM, instalace služby, GPO skript, instalace serveru na Debianu | **zatím neověřeno, otestujte ve VM** |

## Pro vývojáře a AI nástroje

Zadání a myšlenka projektu: [docs/ZADANI.md](docs/ZADANI.md) · stav práce: [docs/STATUS.md](docs/STATUS.md) · pravidla pro Codex a Claude: [AGENTS.md](AGENTS.md) a [CLAUDE.md](CLAUDE.md) · hotové prompty: [docs/PROMPTY.md](docs/PROMPTY.md)
