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

### 1. Server (Debian 12/13)

```bash
# zkopírujte release/ai-observatory-server-debian.tar.gz na server
tar xzf ai-observatory-server-debian.tar.gz
cd debian && sudo ./install.sh          # volitelně port: sudo ./install.sh 8080
```

Skript vytvoří systémového uživatele, službu `ai-observatory`, náhodný **token pro agenty** a **heslo do nástěnky** a obojí vypíše. Uložené jsou v `/etc/ai-observatory/server.env`. Nástěnka běží na `http://SERVER:8080/`, logy najdete přes `journalctl -u ai-observatory -f`.

### 2. Zkouška na jedné stanici

V PowerShellu **jako správce**:

```powershell
.\ao-agent.exe scan                                                    # jen vypíše, co by poslal
.\ao-agent.exe send --server http://SERVER:8080 --token TOKEN          # jednorázově odešle
.\ao-agent.exe install --server http://SERVER:8080 --token TOKEN       # nainstaluje službu
.\ao-agent.exe status
.\ao-agent.exe watch                                                   # živě ukazuje, co spouštějí AI agenti
```

### 3. Nasazení přes AD (GPO)

1. Zkopírujte `ao-agent.exe` do `\\DOMENA\NETLOGON\AIObservatory\`.
2. V `Install-AOAgent.ps1` vyplňte `$Server` a `$Token`.
3. GPO na OU se stanicemi: *Konfigurace počítače → Zásady → Nastavení systému Windows → Skripty → Po spuštění → PowerShell* a přidejte `Install-AOAgent.ps1`.
4. Po restartu stanice se služba **AI Observatory Agent** nainstaluje a spustí. Log je v `C:\ProgramData\AIObservatory\`.

Aktualizace: přepište `ao-agent.exe` ve sdílené složce. Při dalším startu se stanice samy aktualizují, a když se nic nezměnilo, skript nic nedělá.
Odinstalace: místo instalačního skriptu nasaďte `Uninstall-AOAgent.ps1`.
Místo skriptu lze adresu a token nastavit i přes *GPO → Předvolby → Registr*: `HKLM\SOFTWARE\AIObservatory` s hodnotami `ServerUrl` (REG_SZ), `Token` (REG_SZ) a `IntervalMinutes` (REG_DWORD).

Agent hlásí každých 15 minut (první hlášení 20–120 s po startu, aby 300 stanic nepřišlo naráz). Na serveru připadá zhruba jedno hlášení za 3 s, s čímž si SQLite hravě poradí.

## Nástěnka

**Přehled** (počty, nejrozšířenější nástroje, webové AI, vysoká rizika, rizikové příkazy) · **Stanice** · **Uživatelé** · **Nástroje** · **Rizika** · **Příkazy agentů** · **MCP servery** · **Webové AI** · export do CSV (pro Excel, oddělovač `;`).

## Omezení, o kterých je dobré vědět

- **Detekuje, neblokuje.** K blokování slouží firemní politiky nástrojů (např. `C:\Program Files\ClaudeCode\managed-settings.json` pro Claude Code; agent ukazuje, kde je nasazená), AppLocker a firewall.
- **Webové AI** se poznají jen podle DNS: víme, že stanice komunikovala s chatgpt.com, ale ne kdo a k čemu. Podrobnosti by dalo rozšíření prohlížeče, které ale zatím není.
- **Bez práv SYSTEM/admin** (např. při ručním `scan`) agent vidí jen profil aktuálního uživatele a místo ETW používá snímky procesů po 2 s, které nezachytí velmi krátké příkazy.
- Nevidí přenosné aplikace mimo známé cesty, WSL ani soukromá zařízení.
- Přiřazení k uživateli je podle profilu a relace. Na sdílených stanicích se procesy přiřazují relaci, ve které běží.
- **Právně:** hostname a uživatel jsou osobní údaje. Před ostrým provozem informujte zaměstnance (GDPR, § 316 zákoníku práce). Agent nečte obsah promptů, souborů ani historii prohlížeče.

## Vývoj

```bash
pip install ziglang cargo-zigbuild
rustup target add x86_64-pc-windows-gnu x86_64-unknown-linux-musl
bash build.sh                                                     # → release/
cargo-zigbuild test --target x86_64-pc-windows-gnu                # testy agenta i serveru
```

Struktura: `proto/` (formát hlášení), `agent/` (Windows), `server/` (Linux), `deploy/` (Debian a GPO skripty).

### Stav ověření

| Co | Stav |
|---|---|
| Jednotkové testy (pravidla, parsování konfigurací, maskování tajemství, DNS, ukládání a vykreslení na serveru, ochrana CSV, kompatibilita protokolu) | 15 testů prošlo |
| Sken reálné stanice bez admin práv (0,7 s, nalezeny Claude Code, Codex, rozšíření, webové AI) | ověřeno |
| Zachycení příkazů spuštěných Claude Code snímkováním (`ping`, `Test-NetConnection`) a odeslání na server | ověřeno |
| Spotřeba agenta (10,5 MB RAM, ~0,5 % jednoho jádra) | změřeno |
| ETW pod SYSTEM, instalace služby, GPO skript, instalace serveru na Debianu | **zatím neověřeno, otestujte ve VM** |

## Pro vývojáře a AI nástroje

Zadání a myšlenka projektu: [docs/ZADANI.md](docs/ZADANI.md) · stav práce: [docs/STATUS.md](docs/STATUS.md) · pravidla pro Codex a Claude: [AGENTS.md](AGENTS.md) · hotové prompty: [docs/PROMPTY.md](docs/PROMPTY.md)
