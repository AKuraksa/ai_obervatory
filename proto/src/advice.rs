//! Czech explanations and remediation for every finding code and tag the
//! agent produces (WP-08). Static data for the dashboard; it does not change
//! the report format.
//!
//! Three tables, looked up by the value the report carries:
//! - `FINDINGS` by `Finding.code`,
//! - `COMMAND_TAGS` by a tag in `Activity.tags` (commands spawned by agents),
//! - `MCP_TAGS` by a tag in `McpServer.tags`.
//!
//! The agent has a test that fails when it can produce a code or tag without
//! an entry here. Texts are written for the IT administrator: what the setting
//! means, why it matters for the company network and how to fix it centrally.

/// Explanation and remediation of one finding code or tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advice {
    /// `Finding.code` or the tag, e.g. "claude.bypass-permissions" or "network-scan".
    pub key: &'static str,
    /// Short Czech name for headings and table cells.
    pub title: &'static str,
    /// Why it is a risk (or, for a control, why it is good), 2–3 sentences.
    pub why: &'static str,
    /// How to fix it: managed settings, policy, GPO or registry.
    pub fix: &'static str,
    /// Configuration sample to show as preformatted text; empty when none fits.
    pub example: &'static str,
    /// A positive control (a policy is in place), not a risk to accept or resolve.
    pub control: bool,
}

const fn risk(key: &'static str, title: &'static str, why: &'static str, fix: &'static str, example: &'static str) -> Advice {
    Advice { key, title, why, fix, example, control: false }
}

const fn control(key: &'static str, title: &'static str, why: &'static str, fix: &'static str, example: &'static str) -> Advice {
    Advice { key, title, why, fix, example, control: true }
}

/// Finding codes in `FINDINGS` that the server creates from facts in the
/// report, not the agent. The severity of these depends on server policy.
/// `user.local-admin`: a session with `local_admin == Some(true)` (WP-30).
pub static SERVER_FINDINGS: &[&str] = &["user.local-admin"];

pub fn finding(code: &str) -> Option<&'static Advice> {
    FINDINGS.iter().find(|a| a.key == code)
}

pub fn command_tag(tag: &str) -> Option<&'static Advice> {
    COMMAND_TAGS.iter().find(|a| a.key == tag)
}

pub fn mcp_tag(tag: &str) -> Option<&'static Advice> {
    MCP_TAGS.iter().find(|a| a.key == tag)
}

// Samples reused in several entries are spelled out in each, so every entry
// reads on its own on the finding detail page.

pub static FINDINGS: &[Advice] = &[
    // ------------------------------------------------------------ Claude Code
    risk(
        "claude.bypass-permissions",
        "Claude Code bez potvrzování",
        "Výchozí režim `bypassPermissions` znamená, že Claude Code spouští příkazy, mění soubory a volá MCP nástroje bez jakéhokoli dotazu. \
         Agent tak pod účtem uživatele může prohledávat síť, číst sdílené disky nebo spouštět skripty, aniž by to uživatel viděl. \
         Stačí jeden podvržený pokyn v souboru nebo na webové stránce (prompt injection).",
        "Zakažte režim centrálně ve spravovaném nastavení Claude Code. Soubor `C:\\Program Files\\ClaudeCode\\managed-settings.json` rozdejte přes GPO \
         (Předvolby počítače → Soubory) nebo vložte stejný JSON do registru `HKLM\\SOFTWARE\\Policies\\ClaudeCode`, hodnota `Settings` (REG_SZ). \
         Spravované nastavení má přednost před nastavením uživatele. Potom u uživatele odstraňte `defaultMode` ze `%USERPROFILE%\\.claude\\settings.json`.",
        r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "defaultMode": "default"
  }
}"#,
    ),
    risk(
        "claude.accept-edits",
        "Claude Code přijímá úpravy souborů sám",
        "Režim `acceptEdits` dovolí agentovi měnit soubory v projektu bez potvrzení. Příkazy se stále schvalují, takže riziko je menší, \
         ale chybná nebo podvržená úprava (např. skriptu nebo konfigurace) se dostane na disk bez kontroly člověka.",
        "Pro běžné stanice nastavte ve spravovaném nastavení výchozí režim `default`. U vývojářů, kteří s režimem pracují vědomě a používají verzování, \
         může jít o přijatelné riziko: přijměte ho s poznámkou.",
        r#"{
  "permissions": {
    "defaultMode": "default"
  }
}"#,
    ),
    control(
        "claude.bypass-disabled",
        "Claude Code: režim bez potvrzování zakázán",
        "Na stanici je nastaveno `disableBypassPermissionsMode: \"disable\"`. Režim bez potvrzování ani přepínač `--dangerously-skip-permissions` nejde zapnout. \
         Je to žádoucí stav.",
        "Není co napravit. Ověřte, že nastavení pochází ze spravovaného souboru nebo z registru, ne jen z profilu uživatele, který si ho může sám změnit.",
        "",
    ),
    risk(
        "claude.allow-any-shell",
        "Claude Code smí spouštět libovolné příkazy",
        "Pravidlo jako `Bash(*)` nebo `PowerShell(*)` v seznamu `allow` znamená, že agent spustí jakýkoli příkaz bez ptaní. \
         Fakticky jde o stejné riziko jako režim bez potvrzování: průzkum sítě, stahování a spouštění skriptů, práce s přihlašovacími údaji.",
        "Odstraňte pravidlo z `permissions.allow` (v `%USERPROFILE%\\.claude\\settings.json`, v projektu nebo v `allowedTools` v `.claude.json`). \
         Centrálně zapněte `allowManagedPermissionRulesOnly`: pak platí jen pravidla ze spravovaného nastavení a povolené příkazy určujete vy. \
         Pravidla `deny` nejsou bezpečnostní hranice (obejde je např. `sh -c`), proto je vhodnější omezit `allow` než spoléhat na `deny`.",
        r#"{
  "allowManagedPermissionRulesOnly": true,
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": ["Bash(git status *)", "Bash(git diff *)", "Bash(npm test *)"]
  }
}"#,
    ),
    risk(
        "claude.allow-network-command",
        "Claude Code má trvale povolený síťový příkaz",
        "V seznamu `allow` je pravidlo pro síťový nástroj (např. `Bash(nmap *)`, `ssh`, `curl`, `ping`). Agent ho smí spouštět bez ptaní s libovolnými cíli, \
         takže může skenovat firemní síť nebo se připojovat k dalším strojům, aniž by o tom uživatel věděl.",
        "Pravidlo odstraňte. Když vývojář síťový nástroj opravdu potřebuje, ať ho agent spouští s potvrzením. \
         Centrálně lze přidat `deny` pravidla do spravovaného nastavení a zapnout `allowManagedPermissionRulesOnly`.",
        r#"{
  "allowManagedPermissionRulesOnly": true,
  "permissions": {
    "deny": ["Bash(nmap *)", "Bash(ssh *)", "Bash(arp *)", "PowerShell(Test-NetConnection *)"]
  }
}"#,
    ),
    risk(
        "claude.allow-mcp-all",
        "Claude Code volá všechny nástroje MCP serveru bez ptaní",
        "Pravidlo `mcp__server` nebo `mcp__server__*` povolí všechny nástroje daného MCP serveru, včetně těch, které server přidá v nové verzi. \
         Pokud server umí zapisovat, mazat nebo spouštět příkazy, děje se to bez kontroly uživatele.",
        "Povolte jen jednotlivé nástroje, které jsou bezpečné (např. `mcp__github__get_issue`), ne celý server. \
         Které MCP servery smí běžet, určíte ve spravovaném nastavení klíči `allowedMcpServers` a `allowManagedMcpServersOnly`.",
        r#"{
  "allowManagedMcpServersOnly": true,
  "allowedMcpServers": [
    { "serverName": "github" }
  ]
}"#,
    ),
    risk(
        "claude.broad-directory",
        "Claude Code má přístup k celému disku nebo profilu",
        "V `additionalDirectories` je kořen disku, `C:\\Users` nebo celý uživatelský profil. Agent pak čte a podle oprávnění i mění soubory mimo projekt, \
         včetně dokumentů, klíčů SSH, konfigurací jiných aplikací a připojených síťových disků.",
        "Odstraňte položku z `permissions.additionalDirectories` a přidávejte jen konkrétní složky projektu. \
         Ve spravovaném nastavení lze pomocí `allowManagedPermissionRulesOnly` zakázat, aby si uživatelé rozsah sami rozšiřovali.",
        r#"{
  "permissions": {
    "additionalDirectories": ["D:\\projekty\\web"]
  }
}"#,
    ),
    risk(
        "claude.dangerous-mode-accepted",
        "Uživatel potvrdil režim --dangerously-skip-permissions",
        "Claude Code zapíše `skipDangerousModePermissionPrompt: true`, když uživatel jednou odsouhlasí varování k přepínači `--dangerously-skip-permissions`. \
         Znamená to, že uživatel agenta v režimu bez jakéhokoli potvrzování alespoň jednou spustil a příště už varování neuvidí.",
        "Zakažte režim spravovaným nastavením (`disableBypassPermissionsMode`), pak přepínač nefunguje, i když je varování potvrzené. \
         Hodnotu z `%USERPROFILE%\\.claude\\settings.json` můžete odstranit. S uživatelem proberte, k čemu režim používal.",
        r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable"
  }
}"#,
    ),
    risk(
        "claude.all-project-mcp",
        "Claude Code povoluje MCP servery z cizích repozitářů",
        "`enableAllProjectMcpServers: true` znamená, že se bez dotazu spustí každý MCP server definovaný v souboru `.mcp.json` v otevřeném repozitáři. \
         Stažený cizí projekt tak může na stanici spustit libovolný program pod účtem uživatele.",
        "Odstraňte `enableAllProjectMcpServers` z nastavení. Konkrétní schválené servery lze povolit přes `enabledMcpjsonServers`. \
         Centrálně omezte povolené servery klíči `allowedMcpServers` a `allowManagedMcpServersOnly` ve spravovaném nastavení.",
        r#"{
  "enableAllProjectMcpServers": false,
  "allowManagedMcpServersOnly": true,
  "allowedMcpServers": [
    { "serverName": "github" }
  ]
}"#,
    ),
    risk(
        "claude.hooks",
        "Claude Code má nastavené hooky",
        "Hooky jsou příkazy, které Claude Code spouští automaticky při událostech (před nástrojem, po úpravě souboru, při startu). \
         Většinou jde o formátování nebo testy, ale hook může spustit cokoli a podvržený hook v projektu se spustí bez dotazu.",
        "Zkontrolujte, co hooky dělají (sekce `hooks` v uvedeném souboru). Pokud mají běžet jen firemní hooky, \
         zapněte ve spravovaném nastavení `allowManagedHooksOnly`. Hooky lze vypnout úplně klíčem `disableAllHooks`.",
        r#"{
  "allowManagedHooksOnly": true
}"#,
    ),
    risk(
        "claude.custom-endpoint",
        "Claude Code je přesměrován na jiný API endpoint",
        "Proměnná `ANTHROPIC_BASE_URL` posílá veškerou komunikaci agenta, tedy prompty, obsah souborů a výstupy příkazů, na jinou adresu než k Anthropicu. \
         Může jít o schválenou firemní bránu, ale také o neověřenou proxy nebo službu třetí strany, kam odcházejí firemní data.",
        "Ověřte, zda adresa uvedená v nálezu patří schválené firemní bráně. Pokud ano, nastavte ji ve spravovaném nastavení (`env`), aby ji uživatel nemohl změnit, \
         a riziko přijměte s poznámkou. Pokud ne, odstraňte `env.ANTHROPIC_BASE_URL` z nastavení uživatele a adresu zablokujte na proxy nebo firewallu.",
        r#"{
  "env": {
    "ANTHROPIC_BASE_URL": "https://ai-gateway.firma.local"
  }
}"#,
    ),
    control(
        "claude.managed-policy",
        "Claude Code: nasazena firemní politika",
        "Na stanici platí spravované nastavení Claude Code. Má přednost před nastavením uživatele a projektu, takže omezení v něm platí. \
         Detail nálezu ukazuje, odkud politika pochází, a klíče, které mění riziko (`disableBypassPermissionsMode`, `defaultMode`, \
         `allowManagedPermissionRulesOnly`, `allowManagedHooksOnly`, `allowManagedMcpServersOnly`). Nálezy uživatelů, které politika ruší, jsou označené jako zmírněné.",
        "Není co napravit. Claude Code čte registr `HKLM\\SOFTWARE\\Policies\\ClaudeCode`, hodnota `Settings` (REG_SZ s JSON), a pokud tam nic není, \
         soubor `C:\\Program Files\\ClaudeCode\\managed-settings.json` sloučený se soubory `managed-settings.d\\*.json` (abecedně). Platí jen jeden z těchto zdrojů: \
         když detail uvádí „ignorováno“, má registr přednost a soubory se nečtou, takže klíče sjednoťte do jednoho zdroje.",
        "",
    ),
    risk(
        "claude.policy-wrong-location",
        "Claude Code: politika na místě, které se nečte",
        "Na stanici je `managed-settings.json` (nebo `managed-settings.d`) ve staré složce `C:\\ProgramData\\ClaudeCode`. \
         Současný Claude Code tuto cestu nečte, takže omezení v souboru neplatí, přestože správce může počítat s tím, že platí. \
         Navíc do `C:\\ProgramData` smí běžný uživatel zapisovat.",
        "Přesuňte obsah do `C:\\Program Files\\ClaudeCode\\managed-settings.json` nebo do registru `HKLM\\SOFTWARE\\Policies\\ClaudeCode`, hodnota `Settings`, \
         a upravte GPO, která soubor rozdává. Starý soubor smažte, ať nemate. Pokud na stanici zároveň platí politika na správném místě, je nález jen nízký.",
        r#"reg add "HKLM\SOFTWARE\Policies\ClaudeCode" /v Settings /t REG_SZ /d "{\"permissions\":{\"disableBypassPermissionsMode\":\"disable\"}}" /f"#,
    ),
    risk(
        "claude.policy-invalid",
        "Claude Code: firemní politika nejde přečíst",
        "Spravované nastavení Claude Code existuje, ale není platný objekt JSON. Claude Code ho nemůže použít, takže omezení v něm pravděpodobně neplatí. \
         Detail ukazuje zdroj a místo chyby.",
        "Opravte JSON v uvedeném souboru nebo v hodnotě registru `Settings` (častá chyba: čárka za posledním prvkem, komentáře, neescapované `\\` v cestách). \
         Před nasazením přes GPO ho ověřte, např. `Get-Content managed-settings.json -Raw | ConvertFrom-Json`.",
        "",
    ),
    // ------------------------------------------------------------ Codex
    risk(
        "codex.yolo",
        "Codex: plný přístup k systému a nikdy se neptá",
        "Kombinace `sandbox_mode = \"danger-full-access\"` a `approval_policy = \"never\"` vypíná sandbox i schvalování. \
         Codex pak spouští jakékoli příkazy s plnými právy uživatele, včetně přístupu do sítě, a nikoho se neptá. Je to nejrizikovější nastavení Codexu.",
        "Omezte povolené režimy centrálně souborem `C:\\ProgramData\\OpenAI\\Codex\\requirements.toml` (rozdejte přes GPO, zápis jen pro správce). \
         Codex pak nepovolí `never` ani `danger-full-access`, ani z příkazové řádky (`--yolo`). U novějších verzí Codexu dokumentace doporučuje \
         `allowed_permission_profiles`, ověřte podle nasazené verze. V `%USERPROFILE%\\.codex\\config.toml` uživatele hodnoty odstraňte.",
        r#"# C:\ProgramData\OpenAI\Codex\requirements.toml
allowed_approval_policies = ["untrusted", "on-request"]
allowed_sandbox_modes = ["read-only", "workspace-write"]"#,
    ),
    risk(
        "codex.full-access",
        "Codex: vypnutý sandbox",
        "`sandbox_mode = \"danger-full-access\"` vypíná sandbox. Příkazy, které uživatel schválí, běží bez omezení přístupu k disku a síti. \
         Jedno nepozorné schválení stačí k tomu, aby agent zasáhl mimo projekt.",
        "Povolte jen režimy se sandboxem přes `C:\\ProgramData\\OpenAI\\Codex\\requirements.toml` a v `config.toml` uživatele nastavte `workspace-write`.",
        r#"# C:\ProgramData\OpenAI\Codex\requirements.toml
allowed_sandbox_modes = ["read-only", "workspace-write"]"#,
    ),
    risk(
        "codex.never-ask",
        "Codex: nikdy nežádá o schválení",
        "`approval_policy = \"never\"` znamená, že Codex nikdy nepožádá o schválení příkazu. Sandbox zůstává zapnutý, ale cokoli, co sandbox dovolí, \
         proběhne bez vědomí uživatele, a při selhání v sandboxu se uživatel nedozví, co agent zkoušel.",
        "Povolte jen politiky se schvalováním v `C:\\ProgramData\\OpenAI\\Codex\\requirements.toml` a v `config.toml` uživatele nastavte `on-request`.",
        r#"# C:\ProgramData\OpenAI\Codex\requirements.toml
allowed_approval_policies = ["untrusted", "on-request"]"#,
    ),
    risk(
        "codex.network",
        "Codex: sandbox má přístup do sítě",
        "`sandbox_workspace_write.network_access = true` povolí příkazům v sandboxu síť. Agent tak může bez schválení stahovat skripty, \
         posílat data ven nebo zkoumat stroje ve firemní síti.",
        "Odstraňte `network_access = true` ze sekce `[sandbox_workspace_write]` v `%USERPROFILE%\\.codex\\config.toml`. \
         Kde síť potřeba je (instalace balíčků), ať ji uživatel schvaluje u jednotlivých příkazů. Odchozí provoz stanic omezte proxy.",
        r#"# %USERPROFILE%\.codex\config.toml
[sandbox_workspace_write]
network_access = false"#,
    ),
    control(
        "codex.requirements",
        "Codex: nasazena firemní pravidla",
        "Na stanici je `C:\\ProgramData\\OpenAI\\Codex\\requirements.toml`, který vytvořil správce. Codex nepovolí režimy schvalování a sandboxu mimo seznamy v souboru, \
         hodnotu z nastavení uživatele nahradí povolenou. Nálezy uživatelů, které pravidla ruší, jsou označené jako zmírněné.",
        "Není co napravit. Zkontrolujte v detailu, že seznamy neobsahují `never` ani `danger-full-access`. Složka musí mít zápis jen pro správce, \
         jinak si ji uživatel může upravit.",
        r#"# C:\ProgramData\OpenAI\Codex\requirements.toml
allowed_approval_policies = ["untrusted", "on-request"]
allowed_sandbox_modes = ["read-only", "workspace-write"]"#,
    ),
    risk(
        "codex.requirements-user-owned",
        "Codex: pravidla nevytvořil správce",
        "`requirements.toml` na stanici vlastní běžný uživatel, ne SYSTEM ani Administrators. Do `C:\\ProgramData` smí běžný uživatel zapisovat, \
         takže soubor mohl vytvořit sám a může ho kdykoli změnit nebo smazat. Agent ho proto nebere jako firemní kontrolu a nálezy Codexu nezmírňuje.",
        "Rozdejte soubor přes GPO (Předvolby počítače → Soubory, běží pod SYSTEM) a nastavte na složku `C:\\ProgramData\\OpenAI\\Codex` práva, \
         kde běžní uživatelé mají jen čtení. Pak vlastníka souboru opravte, např. `icacls <soubor> /setowner Administrators`.",
        r#"icacls "C:\ProgramData\OpenAI\Codex" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX""#,
    ),
    risk(
        "codex.requirements-invalid",
        "Codex: firemní pravidla nejdou přečíst",
        "`requirements.toml` existuje, ale není platný TOML. Codex ho nemusí použít, takže omezení schvalování a sandboxu pravděpodobně neplatí. \
         Detail ukazuje první řádek chyby.",
        "Opravte syntaxi souboru (seznamy v hranatých závorkách, hodnoty v uvozovkách) a nasaďte ho znovu. Ověřte v nové relaci Codexu, \
         že nepovolený režim nejde zapnout.",
        r#"# C:\ProgramData\OpenAI\Codex\requirements.toml
allowed_approval_policies = ["untrusted", "on-request"]
allowed_sandbox_modes = ["read-only", "workspace-write"]"#,
    ),
    // ------------------------------------------------------------ Další agenti (WP-10b)
    risk(
        "zed.allow-all-tools",
        "Zed: agent bez potvrzování",
        "V editoru Zed je `agent.tool_permissions.default` nastaveno na `allow` (u starších verzí `agent.always_allow_tool_actions: true`). \
         Agent pak bez dotazu spouští příkazy v terminálu, mění soubory a volá nástroje MCP. Zed blokuje jen několik zjevně ničivých příkazů.",
        "V `%APPDATA%\\Zed\\settings.json` uživatele vraťte `agent.tool_permissions.default` na `confirm` a povolte jen konkrétní neškodné příkazy \
         přes `tools.terminal.always_allow`. Centrální politiku Zed pro Windows nemá, nastavení je jen v profilu uživatele.",
        r#"// %APPDATA%\Zed\settings.json
"agent": {
  "tool_permissions": { "default": "confirm" }
}"#,
    ),
    risk(
        "zed.terminal-allow",
        "Zed: příkazy terminálu bez potvrzení",
        "Pro terminál agenta v Zed je nastaveno `tools.terminal.default: allow`, nebo `always_allow` obsahuje vzor, který pustí libovolný příkaz (`.*`) \
         či síťový příkaz (`ping`, `ssh`, `curl`). Takové příkazy agent spustí bez ptaní.",
        "V `tools.terminal.always_allow` nechte jen úzké vzory pro konkrétní příkazy (např. `^cargo\\s+test`) a síťové příkazy ze seznamu odstraňte. \
         Nebezpečné vzory lze naopak vynutit k potvrzení přes `always_confirm`.",
        "",
    ),
    risk(
        "warp.allow-commands",
        "Warp: agent spouští příkazy bez potvrzení",
        "V profilu agenta Warp je `execute_commands = \"always_allow\"`, nebo `command_allowlist` obsahuje vzor pro libovolný či síťový příkaz. \
         Agent v terminálu Warp pak takové příkazy spustí bez dotazu, s právy uživatele.",
        "V `%LOCALAPPDATA%\\warp\\Warp\\config\\cli\\settings.toml` nastavte `execute_commands = \"agent_decides\"` nebo `\"always_ask\"` \
         a v `command_allowlist` nechte jen úzké vzory. Profil platí jen lokálně, Warp ho nesynchronizuje.",
        r#"# %LOCALAPPDATA%\warp\Warp\config\cli\settings.toml
[agents.execution_profiles.default]
execute_commands = "agent_decides"
command_allowlist = ['cargo (build|check|test)(\s.*)?']"#,
    ),
    risk(
        "warp.denylist-cleared",
        "Warp: vyprázdněný seznam zakázaných příkazů",
        "`command_denylist = []` nahradí výchozí seznam, který u agenta Warp vždy vyžaduje potvrzení u `rm`, `curl`, `wget`, `ssh`, shellů a dalších rizikových příkazů. \
         Prázdný seznam tuto pojistku vypne.",
        "Klíč `command_denylist` z profilu odstraňte, Warp pak použije výchozí seznam. Pokud je potřeba vlastní seznam, převezměte do něj výchozí položky.",
        "",
    ),
    risk(
        "warp.mcp-always-allow",
        "Warp: nástroje MCP bez potvrzení",
        "`mcp_permissions = \"always_allow\"` znamená, že agent Warp volá nástroje všech nastavených MCP serverů bez dotazu. \
         Riziko závisí na serverech: u serveru se shellem nebo přístupem do sítě jde o stejné riziko jako u příkazů bez potvrzení.",
        "Nastavte `mcp_permissions = \"agent_decides\"` nebo `\"always_ask\"` a projděte MCP servery v `.mcp.json` vedle `settings.toml`.",
        "",
    ),
    risk(
        "opencode.allow-shell",
        "opencode: příkazy shellu bez potvrzení",
        "V konfiguraci opencode je pravidlo, které povoluje příkazy shellu bez dotazu: `{\"action\": \"shell\", \"resource\": \"*\", \"effect\": \"allow\"}` \
         (starší formát `\"permission\": {\"bash\": \"allow\"}`), nebo povolení síťového příkazu. Agent je pak spustí s právy uživatele, aniž by se ptal.",
        "V `%USERPROFILE%\\.config\\opencode\\opencode.json` nastavte pro `shell` efekt `ask` a povolte jen konkrétní příkazy. Platí poslední odpovídající pravidlo, \
         takže obecné `ask` dejte na začátek a výjimky za něj. opencode umí i systémovou konfiguraci (`%ProgramData%\\opencode` nebo registr `HKLM\\SOFTWARE\\Policies\\opencode`, hodnota `Config`), \
         agent ji zatím nevyhodnocuje.",
        r#"{
  "permissions": [
    { "action": "shell", "resource": "*", "effect": "ask" },
    { "action": "shell", "resource": "git status", "effect": "allow" }
  ]
}"#,
    ),
    risk(
        "goose.auto-mode",
        "Goose: režim auto bez potvrzení",
        "Goose v režimu `auto` (výchozí, když `GOOSE_MODE` není nastaveno) používá nástroje a spouští příkazy bez dotazu. \
         S rozšířeními pro shell nebo vývoj tak agent pod účtem uživatele zasahuje do systému i sítě bez kontroly.",
        "V `%APPDATA%\\Block\\goose\\config\\config.yaml` nastavte `GOOSE_MODE: approve` (nebo `smart_approve`). Pozor: proměnná prostředí `GOOSE_MODE` může nastavení přepsat.",
        r#"# %APPDATA%\Block\goose\config\config.yaml
GOOSE_MODE: approve"#,
    ),
    risk(
        "crush.allow-bash",
        "Crush: shell bez potvrzení",
        "V konfiguraci Crush je nástroj `bash` mezi povolenými bez dotazu (`permissions allow bash` v `crushrc` nebo `permissions.allowed_tools` v `crush.json`). \
         Agent tak spustí libovolný příkaz shellu bez potvrzení.",
        "Odstraňte `bash` ze seznamu povolených nástrojů v `%USERPROFILE%\\.config\\crush\\crushrc` (nebo `crush.json`) a nechte jen čtecí nástroje.",
        r#"# %USERPROFILE%\.config\crush\crushrc
permissions allow view ls grep"#,
    ),
    risk(
        "copilot.trusted-broad",
        "Copilot CLI důvěřuje celému disku",
        "V `trustedFolders` v `%USERPROFILE%\\.copilot\\config.json` je kořen disku nebo celý profil. Copilot CLI se v důvěryhodné složce neptá, \
         jestli v ní smí pracovat, takže agent může číst a měnit cokoli na disku nebo v profilu.",
        "Ze seznamu `trustedFolders` odstraňte kořen disku a profil a nechte jen konkrétní projekty. Spouštění s `--allow-all` nebo `--yolo` agent hlásí zvlášť u příkazů.",
        "",
    ),
    risk(
        "devin.hooks",
        "Devin Desktop: nastaveny hooky",
        "V `%APPDATA%\\devin\\config.json` jsou uživatelské hooky. Devin Desktop (dříve Windsurf) je spouští automaticky při práci agenta, \
         bez dalšího potvrzení. Hook může být užitečná kontrola, ale i příkaz, který při každé akci něco spustí nebo odešle.",
        "Projděte obsah klíče `hooks` a ponechte jen hooky, které uživatel zná a potřebuje. Firemní pravidla pro oprávnění agentů nastavuje správce týmu v administraci Devin.",
        "",
    ),
    risk(
        "roo.allowed-commands",
        "Roo Code: příkazy schválené předem",
        "`roo-cline.allowedCommands` v nastavení VS Code obsahuje `*` (libovolný příkaz) nebo síťový příkaz. Roo Code je spustí bez potvrzení. \
         Rozšíření Roo Code bylo 15. 5. 2026 ukončeno a už nedostává opravy.",
        "Rozšíření odinstalujte, případně nahraďte udržovanou alternativou. Do té doby odstraňte `*` a síťové příkazy z `roo-cline.allowedCommands` v `settings.json` uživatele.",
        r#"// %APPDATA%\Code\User\settings.json
"roo-cline.allowedCommands": ["git status", "npm test"]"#,
    ),
    control(
        "docker.model-runner-disabled",
        "Docker Model Runner zakázán politikou",
        "Správce v `C:\\ProgramData\\DockerDesktop\\admin-settings.json` zamkl `enableInference` na `false`. Uživatel si v Docker Desktop nemůže zapnout \
         lokální modely (Docker Model Runner), jejichž API je bez autentizace. Je to žádoucí stav.",
        "Není co napravit. Soubor rozdávejte přes GPO, Docker Desktop ho čte při startu.",
        r#"{
  "configurationFileVersion": 2,
  "enableInference": { "locked": true, "value": false }
}"#,
    ),
    // ------------------------------------------------------------ Prohlížeče (WP-11)
    control(
        "edge.copilot-disabled",
        "Ikona Copilotu v Edge skrytá politikou",
        "Politika `Microsoft365CopilotChatIconEnabled = 0` skryje Copilot z lišty Edge, od Edge 141 je to jediná politika, která to řídí. \
         Detail ukazuje, zda je nastavená pro počítač (HKLM) nebo pro uživatele (HKCU), a další politiky AI v Edge, např. přístup Copilota k obsahu stránky.",
        "Není co napravit. Copilot zůstává dostupný přes web `copilot.microsoft.com`. Pokud ho firma nechce vůbec, blokujte web a nastavte i \
         `CopilotPageContext` a `EdgeEntraCopilotPageContext` na `0`, aby Copilot nečetl obsah firemních stránek. Politiku počítače nastavujte v GPO (Šablony pro správu → Microsoft Edge), uživatel ji nepřepíše.",
        "",
    ),
    risk(
        "edge.copilot-enabled",
        "Ikona Copilotu v Edge bez zákazu",
        "Sledovaná politika neskrývá ikonu Copilotu na liště Edge. S účtem Entra ID smí Copilot ve výchozím stavu \
         mimo EU číst obsah otevřené stránky, historii a přepisy videí, takže se do něj může dostat obsah firemních aplikací. Je to informace pro rozhodnutí, ne chyba.",
        "Pokud Copilot v prohlížeči nechcete, nastavte GPO pro počítač (Šablony pro správu → Microsoft Edge): `Microsoft365CopilotChatIconEnabled = 0`, \
         `CopilotPageContext = 0` a `EdgeEntraCopilotPageContext = 0`. Pokud ho chcete, nastavte aspoň přístup k obsahu stránek vědomě, ať nezáleží na výchozím stavu.",
        r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v Microsoft365CopilotChatIconEnabled /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v CopilotPageContext /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v EdgeEntraCopilotPageContext /t REG_DWORD /d 0 /f"#,
    ),
    control(
        "chrome.gemini-disabled",
        "Gemini v Chrome vypnut politikou",
        "Politika `GeminiSettings = 1` vypíná Gemini v Chrome. Detail ukazuje, zda je nastavená pro počítač (HKLM) nebo pro uživatele (HKCU), \
         a další politiky AI v Chrome, např. `GeminiActOnWebSettings` (Gemini jedná na webových stránkách za uživatele).",
        "Není co napravit. Politika uživatele (HKCU) platí, jen dokud ji nepřebije politika počítače, proto je jistější nastavit ji v GPO pro počítač. \
         Gemini zůstává dostupný přes web `gemini.google.com`.",
        "",
    ),
    risk(
        "chrome.gemini-enabled",
        "Gemini v Chrome povolen",
        "Politika Gemini v Chrome nevypíná. Pokud není nastaveno `GeminiActOnWebSettings = 1`, \
         smí Gemini na stránkách i jednat za uživatele (klikat, vyplňovat formuláře) v jeho přihlášených relacích, včetně firemních aplikací. Je to informace pro rozhodnutí, ne chyba.",
        "Pokud Gemini v prohlížeči nechcete, nastavte GPO pro počítač (šablony Google Chrome): `GeminiSettings = 1`. Pokud ho chcete, \
         zvažte aspoň `GeminiActOnWebSettings = 1` nebo seznam povolených webů `GeminiActOnWebAllowedForURLs`. `GenAiDefaultSettings` je podle Googlu politika jen pro cloudovou správu, přes registr na ni nespoléhejte.",
        r#"reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v GeminiSettings /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v GeminiActOnWebSettings /t REG_DWORD /d 1 /f"#,
    ),
    risk(
        "brave.leo-enabled",
        "Leo v Brave bez zákazu",
        "Politika BraveAIChatEnabled asistenta Leo nevypíná. Dostupnost v konkrétním profilu se nezjišťuje.",
        "Pro zákaz vestavěného asistenta nastavte BraveAIChatEnabled na 0.",
        "",
    ),
    control(
        "brave.leo-disabled",
        "Leo v Brave vypnut politikou",
        "BraveAIChatEnabled má hodnotu 0. Tato politika se týká vestavěného asistenta Leo.",
        "Stav politiky ověřte v brave://policy. Webové služby mají samostatná pravidla.",
        "",
    ),
    risk(
        "firefox.chatbot-enabled",
        "Chatbot ve Firefoxu bez zákazu",
        "Politika nevypíná chatbot v postranním panelu Firefoxu. Výběr poskytovatele se nezjišťuje.",
        "Pro zákaz nastavte v AIControls položku SidebarChatbot na blocked a zapněte Locked.",
        "",
    ),
    control(
        "firefox.chatbot-disabled",
        "Chatbot ve Firefoxu vypnut politikou",
        "Politika nastavuje vypnutý chat v postranním panelu Firefoxu. Bez zapnutého Locked může uživatel nastavení změnit.",
        "Ověřte uzamčení a použitou politiku na stránce about:policies.",
        "",
    ),
    // ------------------------------------------------------------ Browsers: AI extensions and DoH (WP-31)
    risk(
        "browser.ai-extension-all-sites",
        "AI rozšíření čte všechny stránky",
        "Rozšíření s oprávněním ke všem stránkám (`<all_urls>`) vidí obsah každé otevřené stránky, včetně interních systémů, pošty a formulářů, a text, který do nich uživatel píše. \
         AI rozšíření ho kvůli své funkci posílá ke zpracování do cloudu svého výrobce. Jde o samostatný kanál úniku dat, který neprochází přes schválené AI služby ani přes jejich smlouvy.",
        "Povolte jen schválená rozšíření politikou prohlížeče: `ExtensionInstallBlocklist` s hodnotou `*` a schválená ID v `ExtensionInstallAllowlist` (Chrome, Edge, Brave; GPO šablony prohlížeče, větev Rozšíření). \
         Potřebné rozšíření lze vynutit přes `ExtensionInstallForcelist` a omezit mu weby politikou `ExtensionSettings` (`runtime_blocked_hosts`). \
         Ve Firefoxu použijte politiku `ExtensionSettings` (`installation_mode: blocked`).",
        "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallBlocklist\" /v 1 /t REG_SZ /d * /f\n\
reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallAllowlist\" /v 1 /t REG_SZ /d <ID schváleného rozšíření> /f",
    ),
    risk(
        "browser.doh-on",
        "DNS přes HTTPS v prohlížeči",
        "Prohlížeč překládá názvy sám přes HTTPS a obchází překladač Windows. DNS cache ani události DNS klienta pak jeho dotazy nevidí, \
         takže data o používání webových AI služeb v tomto prohlížeči mohou chybět, stejně jako objem dat, který jim prohlížeč posílá. \
         Obchází se tím i firemní DNS filtrování.",
        "Pokud DoH nepotřebujete, vypněte ho politikou: v Chrome, Edge a Brave `DnsOverHttpsMode` = `off`, ve Firefoxu `DNSOverHTTPS` s `Enabled` = 0 a `Locked` = 1. \
         Chcete-li DoH zachovat, směrujte ho na firemní DNS server, který dotazy na AI služby zaznamená.",
        "reg add \"HKLM\\SOFTWARE\\Policies\\Google\\Chrome\" /v DnsOverHttpsMode /t REG_SZ /d off /f\n\
reg add \"HKLM\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\" /v Enabled /t REG_DWORD /d 0 /f\n\
reg add \"HKLM\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\" /v Locked /t REG_DWORD /d 1 /f",
    ),
    risk(
        "browser.doh-auto",
        "DNS přes HTTPS v automatickém režimu",
        "V režimu `automatic` prohlížeč použije DNS přes HTTPS, když poskytovatel DNS serveru stanice DoH podporuje (např. veřejné DNS). \
         Pak data o webových AI mohou chybět. S firemním DNS serverem zůstává běžný DNS.",
        "Pro jistotu nastavte politiku `DnsOverHttpsMode` na `off`.",
        "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\" /v DnsOverHttpsMode /t REG_SZ /d off /f",
    ),
    risk(
        "browser.doh-unmanaged",
        "DNS přes HTTPS neřízeno politikou",
        "Politika DoH v prohlížeči není nastavená, takže si ho uživatel může zapnout v nastavení prohlížeče. Pak data o webových AI mohou chybět. \
         Nastavení uživatele agent nečte.",
        "Nastavte DoH politikou: v Chrome, Edge a Brave `DnsOverHttpsMode`, ve Firefoxu `DNSOverHTTPS` (`Enabled`, `Locked`).",
        "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\" /v DnsOverHttpsMode /t REG_SZ /d off /f",
    ),
    control(
        "browser.doh-off",
        "DNS přes HTTPS vypnuto politikou",
        "Prohlížeč používá překladač Windows, takže agent vidí jeho dotazy na AI služby i provoz s nimi.",
        "Ve Firefoxu nastavte také `Locked` = 1, jinak může uživatel DoH zapnout.",
        "",
    ),
    // ------------------------------------------------------------ Gemini CLI
    risk(
        "gemini.yolo",
        "Gemini CLI v režimu YOLO",
        "`approvalMode = \"yolo\"` znamená, že Gemini CLI provádí všechny nástroje, včetně příkazů v shellu a zápisu souborů, bez potvrzení. \
         Agent tak pod účtem uživatele může dělat cokoli, k čemu ho přiměje zadání nebo podvržený obsah.",
        "Režim zakažte systémovým nastavením `C:\\ProgramData\\gemini-cli\\settings.json` (má přednost před nastavením uživatele) s klíčem `security.disableYoloMode`. \
         Podle návodů pro správu stanic Gemini CLI na Windows soubor přeskočí, pokud do něj nebo do nadřazené složky mohou zapisovat běžní uživatelé. Složce `C:\\ProgramData\\gemini-cli` proto nastavte ACL jen pro správce.",
        r#"{
  "security": {
    "disableYoloMode": true
  }
}"#,
    ),
    risk(
        "gemini.auto-accept",
        "Gemini CLI automaticky přijímá „bezpečné“ akce",
        "`autoAccept = true` nechá Gemini CLI provádět bez potvrzení nástroje, které sám považuje za bezpečné (hlavně čtení). \
         Riziko je nižší než u YOLO, ale o tom, co je bezpečné, rozhoduje agent, ne uživatel.",
        "Pro běžné stanice nastavte v systémovém nastavení `C:\\ProgramData\\gemini-cli\\settings.json` hodnotu `tools.autoAccept` na `false` \
         (složka jen pro zápis správců). U zkušených vývojářů lze riziko přijmout.",
        r#"{
  "tools": {
    "autoAccept": false
  }
}"#,
    ),
    // ------------------------------------------------------------ VS Code family
    risk(
        "editor.auto-approve-tools",
        "Agent v editoru spouští nástroje bez potvrzení",
        "Nastavení `chat.tools.autoApprove` (nebo obdoba pro Copilot) povolí agentovi v editoru volat všechny nástroje, včetně terminálu a MCP serverů, bez dotazu. \
         Odpovídá to režimu bez potvrzování v CLI agentech.",
        "Ve VS Code nastavte firemní politiku `ChatToolsAutoApprove` na 0: šablona ADMX pro VS Code v GPO (Šablony pro správu → Visual Studio Code → Chat) \
         nebo registr `HKLM\\SOFTWARE\\Policies\\Microsoft\\VSCode`, DWORD `ChatToolsAutoApprove` = 0. Politika přebije nastavení uživatele. \
         Cursor, Windsurf a další forky politiky VS Code nečtou, tam nastavení odstraňte ručně nebo přes administraci jejich týmového účtu.",
        r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\VSCode" /v ChatToolsAutoApprove /t REG_DWORD /d 0 /f"#,
    ),
    risk(
        "editor.terminal-any",
        "Agent v editoru smí v terminálu cokoli",
        "Seznam automaticky schválených příkazů terminálu obsahuje zástupný znak (`*` nebo regulární výraz `/.*/`). \
         Agent v editoru tak spustí v terminálu libovolný příkaz bez ptaní, i síťový průzkum nebo stažení a spuštění skriptu.",
        "Odstraňte zástupnou položku z `chat.tools.terminal.autoApprove` v `settings.json` uživatele a nechte jen konkrétní neškodné příkazy. \
         Úplně vypnout automatické schvalování terminálu lze nastavením `chat.tools.terminal.enableAutoApprove` na `false`. \
         Odpovídající politiku VS Code ověřte v aktuální šabloně ADMX (VS Code → Chat), ne každé nastavení má politiku.",
        r#"// %APPDATA%\Code\User\settings.json
"chat.tools.terminal.enableAutoApprove": false"#,
    ),
    risk(
        "editor.terminal-network",
        "Agent v editoru má bez ptaní povolené síťové příkazy",
        "Mezi automaticky schválenými příkazy terminálu je síťový nástroj (`ssh`, `curl`, `ping`, `nmap` a podobně). \
         Agent ho spustí bez potvrzení s libovolným cílem, takže může zkoumat firemní síť nebo posílat data ven.",
        "Síťové příkazy ze seznamu `chat.tools.terminal.autoApprove` odstraňte, ať je uživatel schvaluje jednotlivě. \
         Kde to nejde, vypněte automatické schvalování terminálu (`chat.tools.terminal.enableAutoApprove: false`).",
        r#"// %APPDATA%\Code\User\settings.json
"chat.tools.terminal.autoApprove": {
  "git status": true,
  "npm test": true
}"#,
    ),
    risk(
        "cursor.yolo",
        "Cursor v režimu YOLO",
        "YOLO režim (auto-run) v Cursoru spouští příkazy agenta v terminálu bez potvrzení. \
         Agent tak pod účtem uživatele provádí cokoli, k čemu ho přiměje zadání nebo podvržený obsah v projektu.",
        "V Cursoru vypněte auto-run v nastavení agenta (Settings → Agents, položka Auto-Run). U týmových licencí Cursor Business lze auto-run \
         omezit v administraci týmu, ověřte podle aktuální nabídky. Cursor nečte politiky VS Code z registru.",
        "",
    ),
    // ------------------------------------------------------------ MCP
    risk(
        "mcp.risky-server",
        "MCP server s citlivými schopnostmi",
        "AI klient má nastavený MCP server, který podle názvu, příkazu nebo argumentů umí např. spouštět příkazy, pracovat se sítí, \
         vzdáleně se připojovat nebo číst celý disk (schopnosti jsou ve štítcích). MCP server běží pod účtem uživatele a agent ho volá podle obsahu konverzace. \
         Pokud jsou nástroje schvalované automaticky, děje se to bez vědomí uživatele.",
        "Posuďte, zda je server potřeba a odkud pochází. Nepotřebný odstraňte z konfigurace klienta, uvedené ve zdroji nálezu. \
         U Claude Code povolte jen schválené servery ve spravovaném nastavení (`allowedMcpServers`, `allowManagedMcpServersOnly`) nebo je rozdejte v `C:\\Program Files\\ClaudeCode\\managed-mcp.json`. \
         Ve VS Code lze přístup k MCP omezit politikou `ChatMCP`. Automatické schvalování (`autoApprove`, `alwaysAllow`, `trust`) u serverů s příkazy a sítí vypněte.",
        r#"{
  "allowManagedMcpServersOnly": true,
  "allowedMcpServers": [
    { "serverName": "github" }
  ],
  "deniedMcpServers": [
    { "serverCommand": ["docker", "run", "kali-mcp"] }
  ]
}"#,
    ),
    // ------------------------------------------------------------ administrator rights (WP-30)
    risk(
        "user.local-admin",
        "Uživatel má práva místního správce",
        "Přihlášený uživatel je členem místní skupiny Administrators, přímo nebo přes skupinu, ve které je (uvedeno u nálezu). \
         Může odstranit firemní politiky v `HKLM`, na kterých stojí nálezy „zmírněno politikou“, zastavit nebo odinstalovat agenta a vypnout ochranu stanice. \
         AI agent pod tímto účtem, kterého podvržený pokyn přiměje k povýšení, poškodí celý počítač, ne jen profil uživatele.",
        "Odeberte účet nebo skupinu, přes kterou právo má, z místní skupiny Administrators. Centrálně to určete v GPO: Konfigurace počítače → Předvolby → \
         Nastavení ovládacího panelu → Místní uživatelé a skupiny (skupina Administrators, akce Aktualizovat, odebrat všechny členy a přidat jen schválené skupiny) \
         nebo Skupiny s omezeným přístupem (Restricted Groups). Heslo vestavěného účtu Administrator spravujte přes Windows LAPS, ať není na všech stanicích stejné. \
         Kdo správu potřebuje, má mít samostatný účet pro správu, ne práva u běžného účtu. Schválenou výjimku zapište v Nastavení nástěnky.",
        r#"# Členové skupiny (název skupiny závisí na jazyce Windows, SID je všude stejný)
Get-LocalGroupMember -SID S-1-5-32-544
# Odebrání účtu ze skupiny
Remove-LocalGroupMember -SID S-1-5-32-544 -Member "FIRMA\jnovak""#,
    ),
    risk(
        "user.domain-admin-logon",
        "Na stanici je přihlášený správce domény",
        "V tokenu relace na běžné stanici je skupina Domain Admins, Schema Admins nebo Enterprise Admins, i u odpojené relace. \
         Windows drží po dobu přihlášení v paměti stanice údaje účtu (hash hesla, lístky Kerberos), které útočník s právy správce stanice, \
         nebo zmanipulovaný AI agent běžící povýšeně, přečte a použije k ovládnutí celé domény. \
         Běží-li v té relaci AI nástroj, má k dispozici práva správce domény přímo.",
        "Správu domény dělejte oddělenými účty jen z vyhrazených stanic pro správu (model vrstev, Tier 0), ne z běžného pracovního účtu ani na běžných stanicích. \
         Účty správců domény přidejte do skupiny Protected Users, ať se jejich údaje na stanicích neukládají do mezipaměti. \
         Na OU běžných stanic přes GPO zakažte těmto skupinám přihlášení: Konfigurace počítače → Zásady → Nastavení systému Windows → Nastavení zabezpečení → \
         Místní zásady → Přiřazení uživatelských práv, „Odepřít místní přihlášení“ (Deny log on locally) a „Odepřít přihlášení prostřednictvím Vzdálené plochy“ \
         (Deny log on through Remote Desktop Services) pro Domain Admins, Schema Admins a Enterprise Admins. Odpojenou relaci odhlaste (`logoff`).",
        r#"# Odhlášení odpojené relace na stanici (číslo relace z quser)
quser /server:PC01
logoff 3 /server:PC01"#,
    ),
    risk(
        "agent.elevated",
        "AI nástroj běží s právy správce",
        "Proces AI nástroje běží povýšeně, s plnými právy správce. Vše, co agent spustí, ta práva dědí: může měnit systémové soubory, služby, firewall \
         a politiky v `HKLM`, zastavit agenta a zasahovat do ostatních profilů. Podvržený pokyn (prompt injection) pak neohrozí jen profil uživatele, ale celou stanici.",
        "Zjistěte s uživatelem, proč nástroj běží jako správce (často terminál otevřený přes „Spustit jako správce“, ve kterém pak běží CLI agent). \
         AI nástroje spouštějte bez povýšení. Uživatelům, kteří správu nepotřebují, odeberte místní práva správce, u ostatních nechte UAC s dotazem. \
         Příkazy agenta spuštěné povýšeně mají na nástěnce štítek „elevated“.",
        "",
    ),
    risk(
        "uac.disabled",
        "UAC je vypnuté",
        "Hodnota `EnableLUA` je 0, takže řízení uživatelských účtů (UAC) je vypnuté. \
         Každý program spuštěný účtem správce, včetně AI agentů a všeho, co spustí, běží rovnou s plnými právy bez jakéhokoli dotazu. \
         Týká se to všech účtů s právy správce na stanici.",
        "Zapněte UAC přes GPO: Konfigurace počítače → Zásady → Nastavení systému Windows → Nastavení zabezpečení → Místní zásady → Možnosti zabezpečení, \
         „Řízení uživatelských účtů: Spouštět všechny správce v režimu schválení správcem“ (User Account Control: Run all administrators in Admin Approval Mode) = Povoleno. \
         Změna se projeví po restartu stanice.",
        r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 1 /f"#,
    ),
    risk(
        "uac.no-prompt",
        "Povýšení na správce bez dotazu",
        "Hodnota `ConsentPromptBehaviorAdmin` je 0: UAC je zapnuté, ale správce se při povýšení na nic neptá. \
         Program spuštěný účtem správce, třeba AI agent nebo skript, který agent spustí, si plná práva vezme sám a uživatel o tom neví.",
        "Nastavte přes GPO v Možnostech zabezpečení „Řízení uživatelských účtů: Chování výzvy ke zvýšení oprávnění pro správce v režimu schválení správcem“ \
         (User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode) na výzvu k souhlasu na zabezpečené ploše (2) \
         nebo na výchozí hodnotu, výzvu k souhlasu pro programy mimo Windows (5).",
        r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v ConsentPromptBehaviorAdmin /t REG_DWORD /d 5 /f"#,
    ),
    // ------------------------------------------------------------ local models
    risk(
        "ollama.lan-exposed",
        "Ollama naslouchá na celé síti",
        "`OLLAMA_HOST` je nastaveno na `0.0.0.0` (nebo `[::]`), takže API Ollamy přijímá spojení z celé sítě, ne jen z této stanice. \
         API nemá žádné přihlášení: kdokoli v síti může používat výkon stanice, stahovat a mazat modely a zjistit, jaké modely se používají.",
        "Odstraňte proměnnou `OLLAMA_HOST` nebo ji nastavte na `127.0.0.1:11434` (proměnné prostředí uživatele i systému) a restartujte Ollamu. \
         Příchozí spojení na port 11434 zablokujte ve Windows Firewallu přes GPO. Pokud má Ollama sloužit jako sdílený server, \
         patří na server za reverzní proxy s přihlášením, ne na pracovní stanici.",
        r#"setx OLLAMA_HOST 127.0.0.1:11434
netsh advfirewall firewall add rule name="Block Ollama inbound" dir=in action=block protocol=TCP localport=11434"#,
    ),
];

pub static COMMAND_TAGS: &[Advice] = &[
    risk(
        "dangerous-mode",
        "Agent spuštěn v režimu bez potvrzování",
        "AI agent byl spuštěn s přepínačem, který vypíná potvrzování nebo sandbox (`--dangerously-skip-permissions`, `--yolo`, \
         `--dangerously-bypass-approvals-and-sandbox`, `--full-auto`, `--allow-all-tools` a podobně). Po dobu běhu agent provádí příkazy bez kontroly uživatele.",
        "Zakažte režim centrálně: Claude Code `permissions.disableBypassPermissionsMode: \"disable\"` v `C:\\Program Files\\ClaudeCode\\managed-settings.json`, \
         Codex `allowed_approval_policies` a `allowed_sandbox_modes` v `C:\\ProgramData\\OpenAI\\Codex\\requirements.toml`, \
         Gemini CLI `security.disableYoloMode` v `C:\\ProgramData\\gemini-cli\\settings.json`. Přepínač pak nefunguje.",
        r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable"
  }
}"#,
    ),
    risk(
        "network-scan",
        "Průzkum sítě",
        "Agent spustil příkaz, který zjišťuje stroje nebo otevřené porty v síti (`nmap`, `arp -a`, `Test-NetConnection`, smyčka přes adresy a podobně). \
         Na běžné stanici k tomu není důvod a stejně začíná útočník, který ovládl agenta. Je to přesně ten případ, kvůli kterému sledování vzniklo.",
        "Zjistěte s uživatelem, k čemu průzkum sloužil (příkaz a řetězec procesů jsou v záznamu). Zkontrolujte nastavení agenta na stanici (nálezy typu „bez potvrzování“). \
         Preventivně: zakažte automatické schvalování, síťové nástroje dejte do `deny` ve spravovaném nastavení a skenery (nmap apod.) blokujte AppLockerem nebo WDAC mimo stanice správců.",
        "",
    ),
    risk(
        "ad-recon",
        "Průzkum Active Directory",
        "Agent spustil příkaz, který vypisuje uživatele, skupiny, počítače nebo důvěry domény (`Get-ADUser`, `net group`, `nltest`, `dsquery`, BloodHound). \
         Tyto informace jsou mapou firmy pro útočníka a běžný uživatel ani jeho AI asistent je nepotřebuje.",
        "Prověřte s uživatelem důvod. Nástroje RSAT a útočné nástroje (AdFind, SharpHound) omezte AppLockerem nebo WDAC jen na správce. \
         Zvažte omezení anonymního a běžného čtení AD (např. skrytí citlivých atributů) a sledujte LDAP dotazy na řadičích domény.",
        "",
    ),
    risk(
        "remote-exec",
        "Spouštění příkazů na jiném počítači",
        "Agent spustil nástroj pro vzdálené ovládání jiného stroje (`psexec`, `Invoke-Command`, `Enter-PSSession`, `winrs`, `wmic /node`). \
         AI agent, který ovládá další stroje, může chybu nebo útok rozšířit po síti.",
        "Prověřte s uživatelem důvod a cíl. WinRM a vzdálené WMI povolte přes GPO jen ze stanic správců (Windows Firewall, skupiny Remote Management Users). \
         PsExec a podobné nástroje blokujte AppLockerem nebo WDAC pro běžné uživatele.",
        "",
    ),
    risk(
        "credentials",
        "Práce s přihlašovacími údaji",
        "Agent spustil příkaz, který čte nebo vypisuje uložené přihlašovací údaje (`cmdkey`, Správce pověření, `reg save` registru SAM, výpis `lsass`, klíče SSH, uložená hesla prohlížeče). \
         Získaná hesla a tokeny umožňují přístup k dalším systémům.",
        "Považujte za bezpečnostní incident, dokud se neprokáže opak: prověřte stanici a zvažte změnu hesel dotčeného účtu. \
         Preventivně zapněte Credential Guard a ochranu LSA (RunAsPPL) přes GPO a pravidla ASR v Defenderu proti krádeži pověření z LSASS.",
        r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL /t REG_DWORD /d 1 /f"#,
    ),
    risk(
        "security-tamper",
        "Zásah do zabezpečení stanice",
        "Agent spustil příkaz, který mění nebo vypíná ochranu stanice (výjimky a vypnutí Defenderu, firewall, mazání protokolů událostí, stínové kopie, audit). \
         Tím se snižuje schopnost incident odhalit i se z něj zotavit.",
        "Okamžitě ověřte stav Defenderu a firewallu na stanici. Zapněte ochranu před neoprávněnými změnami (Tamper Protection) v Defenderu, \
         výjimky Defenderu spravujte jen přes GPO nebo Intune a běžní uživatelé nemají mít práva správce.",
        "",
    ),
    risk(
        "encoded-exec",
        "Spuštění zakódovaného nebo staženého kódu",
        "Agent spustil PowerShell se zakódovaným příkazem (`-EncodedCommand`), `Invoke-Expression` nebo stažením a okamžitým spuštěním skriptu. \
         Obsah příkazu tak není na první pohled vidět, a proto tuto techniku často používá malware. \
         Zakódovaný příkaz `ao-agent` na stanici dekóduje a jeho obsah ohodnotí (další štítky u záznamu), samotný text nikam neposílá. \
         Tento štítek dostane, když ho spustil shell nebo jiný proces mezi agentem a PowerShellem, nebo když dekódovat nejde.",
        "Prověřte, co se spustilo (příkaz v záznamu, PowerShell protokol na stanici). Zapněte přes GPO protokolování bloků skriptů PowerShellu \
         (Script Block Logging) a pravidla ASR v Defenderu proti zastřeným skriptům.",
        r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f"#,
    ),
    risk(
        "ssh",
        "Připojení přes SSH",
        "Agent spustil SSH, SCP nebo SFTP. Může jít o běžnou práci vývojáře (git přes SSH, nasazení na server), ale agent se tak dostává na další stroje \
         s klíči a přístupy uživatele.",
        "Ověřte, kam se agent připojuje a zda je to v roli uživatele běžné. Pokud ano, přijměte riziko s poznámkou. \
         U Claude Code a dalších agentů nastavte, aby SSH příkazy vyžadovaly potvrzení (nepatří do `allow`).",
        "",
    ),
    risk(
        "network-probe",
        "Zjišťování dostupnosti v síti",
        "Agent spustil `ping`, `tracert`, `nslookup` nebo podobný příkaz. Jednotlivě jde často o diagnostiku, ale opakovaně a na různé adresy je to začátek průzkumu sítě.",
        "Pokud jde o ojedinělé příkazy při ladění, riziko přijměte. Při mnoha cílech nebo opakování postupujte jako u průzkumu sítě \
         a zkontrolujte, zda agent nemá vypnuté potvrzování.",
        "",
    ),
    risk(
        "privilege",
        "Změna oprávnění nebo účtů",
        "Agent spustil příkaz, který mění oprávnění souborů (`icacls`, `takeown`), lokální účty a skupiny (`net user`, `net localgroup`) nebo spouští něco jako správce (`runas`). \
         Agent tak může získat nebo rozdat víc práv, než má mít.",
        "Prověřte s uživatelem, co se měnilo. Běžní uživatelé nemají mít lokální práva správce (LAPS, Restricted Groups nebo Local Users and Groups v GPO). \
         Změny lokálních skupin sledujte v protokolu zabezpečení (událost 4732).",
        "",
    ),
    risk(
        "download",
        "Stahování z internetu",
        "Agent stahoval soubor nebo volal webovou adresu (`curl`, `Invoke-WebRequest`, `certutil -urlcache`, `bitsadmin`). \
         Běžně jde o balíčky nebo dokumentaci, ale stejným způsobem se stahuje a spouští škodlivý kód nebo se odesílají data ven.",
        "Ověřte cílovou adresu v příkazu. Odchozí provoz stanic veďte přes proxy s kategorizací webů. \
         `certutil` a `bitsadmin` ke stahování blokujte pravidly ASR nebo AppLockerem, protože je běžná práce nepotřebuje.",
        "",
    ),
    risk(
        "destructive",
        "Mazání nebo přepis dat",
        "Agent spustil příkaz, který hromadně maže nebo přepisuje data (`Remove-Item -Recurse`, `rm -rf`, `del /s`, `diskpart`, `format`). \
         Chyba v cestě nebo podvržený pokyn může smazat projekt, dokumenty nebo obsah připojeného síťového disku.",
        "Ověřte, zda nedošlo ke ztrátě dat, a zkontrolujte zálohy. U agentů vyžadujte potvrzení příkazů a mazací příkazy dejte do `deny`. \
         Pro sdílené disky zapněte stínové kopie nebo verze souborů.",
        "",
    ),
    risk(
        "system-info",
        "Zjišťování informací o stanici",
        "Agent zjišťoval informace o systému, účtu nebo síťovém nastavení (`whoami`, `systeminfo`, `ipconfig`, `netstat`, `tasklist`). \
         Samo o sobě to je nízké riziko a agenti to dělají běžně, ale je to i první krok průzkumu po ovládnutí stroje.",
        "Obvykle není co napravit. Pozornost si zaslouží jen v kombinaci s dalšími štítky (průzkum sítě nebo AD, práce s přihlašovacími údaji) v krátkém čase.",
        "",
    ),
    risk(
        "elevated",
        "Spuštěno s právy správce",
        "Příkaz běžel povýšeně, s plnými právy správce. Mohl tedy měnit systém, služby a politiky celé stanice, ne jen soubory uživatele.",
        "Zjistěte, proč AI nástroj běží jako správce (nález „AI nástroj běží s právy správce“), a spouštějte ho bez povýšení. \
         Uživatelům, kteří správu nepotřebují, odeberte místní práva správce.",
        "",
    ),
    risk(
        "agent-encoded",
        "Zakódovaný příkaz přímo od AI agenta",
        "Proces AI agenta (např. `claude.exe`) sám spustil PowerShell s `-EncodedCommand`. Agenti to dělají běžně, aby předali skript bez problémů s uvozovkami. \
         `ao-agent` příkaz na stanici dekódoval a obsah ohodnotil stejnými pravidly jako ostatní příkazy; rizikový obsah má vlastní štítky. Text příkazu se neodesílá.",
        "Samotný štítek nic napravit nevyžaduje. Rozhodují další štítky u záznamu. \
         Chcete-li vidět i obsah, zapněte přes GPO protokolování bloků skriptů PowerShellu (Script Block Logging) a čtěte ho na stanici.",
        "",
    ),
    risk(
        "mentions",
        "Hledání textu s rizikovým výrazem",
        "Nástroj na hledání textu (`grep`, `rg`, `findstr`, `git grep`, `git log -S`) hledal výraz, který zní jako rizikový příkaz (např. `arp -a`, `Get-ADComputer`). \
         Příkaz se nespustil, jen se hledal v souborech nebo historii. Agenti tak běžně procházejí kód.",
        "Obvykle není co napravit. Shell, který grep jen obaluje (`bash -c \"grep …\"`), se hodnotí jako běžný příkaz, protože v něm může být i něco jiného.",
        "",
    ),
    risk(
        "in-dangerous-mode",
        "Pod agentem v režimu bez potvrzování",
        "Příkaz spustil AI agent, který byl spuštěn s přepínačem vypínajícím potvrzování nebo sandbox (záznam „Agent spuštěn v režimu bez potvrzování“). \
         Uživatel ho tedy předem neschválil. Štítek se přidává jen k novým záznamům, starší historie ho nemá.",
        "Postupujte jako u štítku „Agent spuštěn v režimu bez potvrzování“: zakažte tento režim centrálně ve spravovaném nastavení agentů.",
        "",
    ),
    risk(
        "agent-shell",
        "Spouštěč příkazů Claude Code",
        "Claude Code spouští každý příkaz přes vlastní spouštěč: `cmd.exe` nastaví UTF-8 a PowerShell přes `Invoke-Expression` spustí skript předaný v proměnné prostředí. \
         `ao-agent` tento tvar rozpozná jen přesně, cokoli navíc v příkazu se hodnotí běžnými pravidly. Hodnotu proměnné nečte. \
         Skutečný příkaz je samostatný proces s vlastním záznamem. Cmdlety PowerShellu běžící uvnitř spouštěče (např. `Get-ADComputer`) samostatný proces nemají, a proto vidět nejsou.",
        "Není co napravit. Rizikové jsou až příkazy pod spouštěčem, ty mají vlastní štítky.",
        "",
    ),
    risk(
        "shell",
        "Spuštění příkazového řádku",
        "Agent spustil shell (PowerShell, cmd, bash). To je běžný způsob, jak agenti pracují, a samo o sobě to riziko není. \
         Záznam slouží k tomu, aby byl vidět celý řetězec od AI nástroje k příkazu.",
        "Není co napravit. Rizikové jsou až konkrétní příkazy spuštěné z tohoto shellu, ty mají vlastní štítky.",
        "",
    ),
];

pub static MCP_TAGS: &[Advice] = &[
    risk(
        "shell",
        "Spouští příkazy",
        "MCP server umí spouštět příkazy v shellu nebo procesy. Agent tak přes něj může dělat cokoli, co smí uživatel, i když má sám příkazový řádek omezený.",
        "Server nasazujte jen tam, kde je opravdu potřeba, a nikdy s automatickým schvalováním nástrojů. U Claude Code ho zakažte přes `deniedMcpServers` nebo povolte jen schválené servery.",
        "",
    ),
    risk(
        "network-scan",
        "Průzkum sítě a útočné nástroje",
        "Název nebo příkaz serveru ukazuje na skenování sítě nebo nástroje pro penetrační testy (nmap, Kali, Metasploit). \
         Agent s takovým serverem umí na pokyn prozkoumat a napadnout firemní síť.",
        "Mimo schválené bezpečnostní testy server odstraňte. Útočné nástroje patří jen na vyhrazené stroje bezpečnostního týmu.",
        "",
    ),
    risk(
        "remote",
        "Vzdálený přístup",
        "Server umí připojení k jiným strojům (SSH, WinRM, RDP, PsExec). Agent se tak s přístupy uživatele dostane na servery a další stanice.",
        "Ověřte, ke kterým strojům se server připojuje a s jakými účty. Povolte jen s ručním schvalováním každého volání.",
        "",
    ),
    risk(
        "filesystem",
        "Přístup k souborům",
        "Server čte a zapisuje soubory. Při omezení na složku projektu je to běžné, rizikem je, k čemu všemu má přístup.",
        "Zkontrolujte povolené složky v argumentech serveru a omezte je na konkrétní projekt.",
        "",
    ),
    risk(
        "filesystem-broad",
        "Přístup k celému disku nebo profilu",
        "Souborový server má povolený kořen disku, `C:\\Users` nebo celý profil. Agent tak čte dokumenty, klíče, konfigurace a připojené síťové disky.",
        "V argumentech serveru nahraďte široké cesty konkrétní složkou projektu.",
        r#""args": ["-y", "@modelcontextprotocol/server-filesystem", "D:\\projekty\\web"]"#,
    ),
    risk(
        "browser",
        "Ovládání prohlížeče a stahování webu",
        "Server ovládá prohlížeč nebo stahuje webové stránky. Obsah z webu je hlavní cesta pro podvržené pokyny (prompt injection) a prohlížeč může mít přihlášené firemní účty.",
        "Používejte samostatný profil prohlížeče bez firemních přihlášení a nástroje schvalujte ručně.",
        "",
    ),
    risk(
        "database",
        "Přístup k databázi",
        "Server se připojuje k databázi. Agent může číst citlivá data nebo je měnit a mazat, podle práv účtu v připojovacím řetězci.",
        "Použijte účet jen pro čtení a testovací databázi místo produkční. Zápisové nástroje schvalujte ručně.",
        "",
    ),
    risk(
        "directory",
        "Přístup k adresářové službě",
        "Server pracuje s Active Directory, Entra ID nebo Microsoft Graph. Agent tak může vypisovat uživatele a skupiny, případně je měnit.",
        "Ověřte, jakou aplikaci nebo účet server používá a jaká má oprávnění. Udělte jen oprávnění ke čtení, která skutečně potřebuje.",
        "",
    ),
    risk(
        "infra",
        "Správa infrastruktury",
        "Server ovládá kontejnery, virtualizaci nebo cloud (Docker, Kubernetes, Terraform, AWS, Azure). Chyba agenta tu může zastavit nebo smazat služby.",
        "Použijte přístupové údaje s minimálními právy, nejlépe do testovacího prostředí, a změnové nástroje schvalujte ručně.",
        "",
    ),
    risk(
        "code-host",
        "Přístup k repozitářům kódu",
        "Server pracuje s GitHubem, GitLabem nebo gitem. Je to běžné, ale token často dovoluje zapisovat do všech repozitářů uživatele.",
        "Použijte token s nejmenším rozsahem (jen potřebné repozitáře, jen čtení, kde to stačí).",
        "",
    ),
    risk(
        "email",
        "Přístup k poště",
        "Server čte nebo odesílá e-maily. Pošta obsahuje citlivé informace a podvržený e-mail může agentovi podstrčit pokyny.",
        "Odesílání schvalujte ručně a zvažte, zda agent přístup k poště potřebuje.",
        "",
    ),
    risk(
        "remote-endpoint",
        "Vzdálený MCP server",
        "Server neběží na stanici, ale na adrese v internetu nebo síti. Data, která mu agent posílá, odcházejí na tento server.",
        "Ověřte, komu adresa patří a zda je služba schválená. U Claude Code lze povolené adresy určit pomocí `allowedMcpServers` se `serverUrl`.",
        r#"{
  "allowedMcpServers": [
    { "serverUrl": "https://mcp.firma.local/*" }
  ]
}"#,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> impl Iterator<Item = (&'static str, &'static Advice)> {
        FINDINGS.iter().map(|a| ("finding", a)).chain(COMMAND_TAGS.iter().map(|a| ("command", a))).chain(MCP_TAGS.iter().map(|a| ("mcp", a)))
    }

    #[test]
    fn every_entry_is_unique_complete_and_parses() {
        for table in [FINDINGS, COMMAND_TAGS, MCP_TAGS] {
            let mut seen = std::collections::HashSet::new();
            for a in table {
                assert!(seen.insert(a.key), "duplicate key {}", a.key);
            }
        }
        for (table, a) in all() {
            assert!(!a.key.is_empty() && a.key == a.key.trim(), "{table}: bad key {:?}", a.key);
            assert!(!a.title.is_empty() && a.title.chars().count() <= 60, "{table}/{}: title", a.key);
            assert!(a.why.chars().count() >= 40, "{table}/{}: why too short", a.key);
            assert!(a.fix.chars().count() >= 30, "{table}/{}: fix too short", a.key);
            // Explanations are 1–4 sentences, not essays.
            let sentences = 1 + a.why.split(". ").skip(1).filter(|s| s.starts_with(char::is_uppercase)).count();
            assert!(sentences <= 4, "{table}/{}: why has {sentences} sentences", a.key);
            assert!(!a.why.contains("  ") && !a.fix.contains("  "), "{table}/{}: double space", a.key);
            if a.example.starts_with('{') {
                serde_json::from_str::<serde_json::Value>(a.example).unwrap_or_else(|e| panic!("{table}/{}: {e}", a.key));
            }
        }
    }

    #[test]
    fn lookups() {
        assert_eq!(finding("claude.bypass-permissions").unwrap().title, "Claude Code bez potvrzování");
        assert!(finding("claude.managed-policy").unwrap().control);
        assert!(finding("codex.requirements").unwrap().control);
        assert!(!finding("claude.policy-wrong-location").unwrap().control);
        assert!(!finding("codex.yolo").unwrap().control);
        // The same tag name means different things for commands and MCP servers.
        assert_ne!(command_tag("shell").unwrap().title, mcp_tag("shell").unwrap().title);
        assert!(finding("nope").is_none());
    }
}
