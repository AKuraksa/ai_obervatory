//! Known AI tools and how to recognise them on disk and in the process list.

/// How the process watcher treats descendants of this tool.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Watch {
    /// Not an agent host: descendants are not inspected.
    No,
    /// Dedicated AI agent: record every spawned command.
    All,
    /// Editor that also runs the user's own terminals: record only risky commands.
    Risky,
}

pub struct Tool {
    pub id: &'static str,
    pub name: &'static str,
    /// "app", "cli", "ide", "local-llm", "host".
    pub category: &'static str,
    /// Lowercase prefixes of uninstall DisplayName.
    pub uninstall: &'static [&'static str],
    /// Paths relative to a user profile folder.
    pub profile_paths: &'static [&'static str],
    /// Absolute machine-wide paths.
    pub machine_paths: &'static [&'static str],
    /// Lowercase prefixes of package folders under C:\Program Files\WindowsApps.
    pub appx: &'static [&'static str],
    /// Lowercase executable names. Ambiguous names are resolved in `classify_process`.
    pub processes: &'static [&'static str],
    pub watch: Watch,
}

macro_rules! tool {
    ($id:expr, $name:expr, $cat:expr, un: [$($u:expr),*], prof: [$($p:expr),*], mach: [$($m:expr),*], appx: [$($a:expr),*], proc: [$($x:expr),*], $watch:expr) => {
        Tool { id: $id, name: $name, category: $cat, uninstall: &[$($u),*], profile_paths: &[$($p),*],
               machine_paths: &[$($m),*], appx: &[$($a),*], processes: &[$($x),*], watch: $watch }
    };
}

pub static TOOLS: &[Tool] = &[
    // Chat desktops
    tool!("chatgpt-desktop", "ChatGPT Desktop", "app", un: ["chatgpt"], prof: ["AppData\\Local\\Programs\\ChatGPT"], mach: [], appx: ["openai.chatgpt"], proc: ["chatgpt.exe"], Watch::All),
    tool!("claude-desktop", "Claude Desktop", "app", un: ["claude"], prof: ["AppData\\Local\\AnthropicClaude"], mach: [], appx: ["claude_", "anthropic"], proc: [], Watch::All),
    tool!("codex-desktop", "Codex Desktop", "app", un: ["codex"], prof: ["AppData\\Local\\Programs\\Codex"], mach: [], appx: ["openai.codex"], proc: [], Watch::All),
    tool!("copilot-windows", "Microsoft Copilot", "app", un: [], prof: [], mach: [], appx: ["microsoft.copilot_", "microsoft.microsoft365copilot"], proc: ["m365copilot.exe"], Watch::No),
    tool!("perplexity", "Perplexity", "app", un: ["perplexity"], prof: ["AppData\\Local\\Programs\\Perplexity"], mach: [], appx: ["perplexity"], proc: ["perplexity.exe"], Watch::No),
    tool!("gemini-desktop", "Gemini Desktop", "app", un: ["gemini"], prof: [], mach: [], appx: ["google.gemini"], proc: [], Watch::No),
    // Agentic CLIs
    tool!("claude-code", "Claude Code", "cli", un: [], prof: [".local\\bin\\claude.exe", "AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code"], mach: [], appx: [], proc: [], Watch::All),
    tool!("codex-cli", "OpenAI Codex CLI", "cli", un: [], prof: ["AppData\\Roaming\\npm\\node_modules\\@openai\\codex"], mach: [], appx: [], proc: ["codex.exe"], Watch::All),
    tool!("gemini-cli", "Gemini CLI", "cli", un: [], prof: ["AppData\\Roaming\\npm\\node_modules\\@google\\gemini-cli"], mach: [], appx: [], proc: [], Watch::All),
    tool!("copilot-cli", "GitHub Copilot CLI", "cli", un: [], prof: ["AppData\\Roaming\\npm\\node_modules\\@github\\copilot"], mach: [], appx: [], proc: [], Watch::All),
    tool!("opencode", "opencode", "cli", un: [], prof: ["AppData\\Roaming\\npm\\node_modules\\opencode-ai", ".opencode\\bin"], mach: [], appx: [], proc: ["opencode.exe"], Watch::All),
    tool!("qwen-code", "Qwen Code", "cli", un: [], prof: ["AppData\\Roaming\\npm\\node_modules\\@qwen-code\\qwen-code"], mach: [], appx: [], proc: [], Watch::All),
    // Goose (goose-docs.ai/docs/getting-started/installation, read 2026-12-28): desktop
    // per-user in %LOCALAPPDATA%\\Programs\\Goose, config in %APPDATA%\\Block\\goose.
    // goose.exe is resolved by path in `classify_process` (a database migration tool has the same name).
    tool!("goose", "Goose", "cli", un: [], prof: ["AppData\\Local\\Programs\\Goose", "AppData\\Roaming\\Block\\goose"], mach: [], appx: [], proc: [], Watch::All),
    // Crush (crush.charm.land/configuration, read 2026-12-28): config %USERPROFILE%\\.config\\crush,
    // data %LOCALAPPDATA%\\crush.
    tool!("crush", "Crush", "cli", un: [], prof: [".config\\crush", "AppData\\Local\\crush"], mach: [], appx: [], proc: ["crush.exe"], Watch::All),
    // Kiro CLI, successor of the Amazon Q Developer CLI (kiro.dev/docs/cli and
    // /docs/reference/settings, read 2026-12-28): standalone `kiro-cli` binary, ~/.kiro/settings/cli.json.
    tool!("kiro-cli", "Kiro CLI", "cli", un: [], prof: [".kiro\\settings\\cli.json"], mach: [], appx: [], proc: ["kiro-cli.exe"], Watch::All),
    tool!("aider", "Aider", "cli", un: [], prof: [".local\\bin\\aider.exe", "pipx\\venvs\\aider-chat"], mach: [], appx: [], proc: ["aider.exe"], Watch::All),
    // AI editors
    tool!("cursor", "Cursor", "ide", un: ["cursor"], prof: ["AppData\\Local\\Programs\\cursor"], mach: [], appx: [], proc: ["cursor.exe"], Watch::Risky),
    tool!("windsurf", "Windsurf", "ide", un: ["windsurf"], prof: ["AppData\\Local\\Programs\\Windsurf"], mach: [], appx: [], proc: ["windsurf.exe"], Watch::Risky),
    tool!("kiro", "Kiro", "ide", un: ["kiro"], prof: ["AppData\\Local\\Programs\\Kiro"], mach: [], appx: [], proc: ["kiro.exe"], Watch::Risky),
    tool!("antigravity", "Google Antigravity", "ide", un: ["antigravity"], prof: ["AppData\\Local\\Programs\\Antigravity"], mach: [], appx: [], proc: ["antigravity.exe"], Watch::Risky),
    // Zed (zed.dev/docs/windows and /docs/uninstall, read 2026-12-28): listed as "Zed" in
    // installed apps, data in %APPDATA%\\Zed and %LOCALAPPDATA%\\Zed. The exe name zed.exe is not
    // in the docs; verify in the VM.
    tool!("zed", "Zed", "ide", un: ["zed"], prof: ["AppData\\Roaming\\Zed", "AppData\\Local\\Zed"], mach: [], appx: [], proc: ["zed.exe"], Watch::Risky),
    tool!("trae", "Trae", "ide", un: ["trae"], prof: ["AppData\\Local\\Programs\\Trae"], mach: [], appx: [], proc: ["trae.exe"], Watch::Risky),
    // Warp (docs.warp.dev, read 2026-12-28): installer or `winget install Warp.Warp`, data in
    // %LOCALAPPDATA%\\warp\\Warp. It is a terminal: what runs in it is mostly typed by the
    // user, so descendants are not attributed to the agent. Exe name warp.exe is not in the docs.
    tool!("warp", "Warp", "app", un: ["warp"], prof: ["AppData\\Local\\warp\\Warp"], mach: [], appx: [], proc: ["warp.exe"], Watch::No),
    // Local models
    tool!("ollama", "Ollama", "local-llm", un: ["ollama"], prof: ["AppData\\Local\\Programs\\Ollama"], mach: [], appx: [], proc: ["ollama.exe", "ollama app.exe"], Watch::No),
    tool!("lm-studio", "LM Studio", "local-llm", un: ["lm studio"], prof: ["AppData\\Local\\Programs\\LM Studio", "AppData\\Local\\Programs\\lm-studio"], mach: [], appx: [], proc: ["lm studio.exe"], Watch::All),
    tool!("jan", "Jan", "local-llm", un: ["jan"], prof: ["AppData\\Local\\Programs\\jan"], mach: [], appx: [], proc: ["jan.exe"], Watch::No),
    tool!("gpt4all", "GPT4All", "local-llm", un: ["gpt4all"], prof: [], mach: [], appx: [], proc: [], Watch::No),
    tool!("anythingllm", "AnythingLLM", "local-llm", un: ["anythingllm"], prof: ["AppData\\Local\\Programs\\AnythingLLM"], mach: [], appx: [], proc: ["anythingllm.exe"], Watch::No),
    tool!("msty", "Msty", "local-llm", un: ["msty"], prof: ["AppData\\Local\\Programs\\Msty"], mach: [], appx: [], proc: ["msty.exe"], Watch::No),
    // Hosts that run AI extensions but are not AI tools themselves.
    tool!("vscode", "Visual Studio Code", "host", un: [], prof: [], mach: [], appx: [], proc: ["code.exe", "code - insiders.exe"], Watch::Risky),
    // Agents an editor extension ships as its own executable, e.g.
    // .vscode\extensions\openai.chatgpt-<version>-win32-x64\bin\windows-x86_64\codex.exe or
    // .vscode\extensions\anthropic.claude-code-<version>-win32-x64\resources\native-binary\claude.exe.
    // Found on disk through EXTENSIONS, in the process list by path (`extension_tool`).
    tool!("ext-codex", "OpenAI Codex (rozšíření)", "ide-extension", un: [], prof: [], mach: [], appx: [], proc: [], Watch::All),
    tool!("ext-claude-code", "Claude Code (rozšíření)", "ide-extension", un: [], prof: [], mach: [], appx: [], proc: [], Watch::All),
];

pub fn tool(id: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.id == id)
}

/// Editor extensions: (lowercase folder prefix without version, tool id, name).
pub static EXTENSIONS: &[(&str, &str, &str)] = &[
    ("github.copilot-chat", "ext-copilot-chat", "GitHub Copilot Chat"),
    ("github.copilot", "ext-copilot", "GitHub Copilot"),
    ("anthropic.claude-code", "ext-claude-code", "Claude Code (rozšíření)"),
    ("openai.chatgpt", "ext-codex", "OpenAI Codex (rozšíření)"),
    ("saoudrizwan.claude-dev", "ext-cline", "Cline"),
    ("rooveterinaryinc.roo-cline", "ext-roo", "Roo Code"),
    ("kilocode.kilo-code", "ext-kilo", "Kilo Code"),
    ("continue.continue", "ext-continue", "Continue"),
    ("google.geminicodeassist", "ext-gemini", "Gemini Code Assist"),
    ("amazonwebservices.amazon-q-vscode", "ext-amazon-q", "Amazon Q"),
    ("codeium.codeium", "ext-codeium", "Codeium / Windsurf Plugin"),
    ("tabnine.tabnine-vscode", "ext-tabnine", "Tabnine"),
    ("sourcegraph.cody-ai", "ext-cody", "Sourcegraph Cody"),
    ("supermaven.supermaven", "ext-supermaven", "Supermaven"),
    ("blackboxapp.blackbox", "ext-blackbox", "Blackbox AI"),
    ("ms-windows-ai-studio.windows-ai-studio", "ext-ai-toolkit", "AI Toolkit"),
];

/// Profile-relative extension folders and the editor they belong to.
pub static EXTENSION_DIRS: &[(&str, &str)] = &[
    (".vscode\\extensions", "VS Code"),
    (".vscode-insiders\\extensions", "VS Code Insiders"),
    (".cursor\\extensions", "Cursor"),
    (".windsurf\\extensions", "Windsurf"),
    (".kiro\\extensions", "Kiro"),
    (".antigravity\\extensions", "Antigravity"),
];

/// An AI browser extension by its store id.
pub struct BrowserExtension {
    /// Tool id in `proto::TOOL_NAMES`.
    pub tool: &'static str,
    pub name: &'static str,
    /// Chrome Web Store / Edge Add-ons id (the folder name under `Extensions`).
    /// An id is derived from the extension's signing key, so it is the same
    /// extension in every Chromium browser.
    pub chromium: &'static [&'static str],
    /// Firefox add-on id (`addons[].id` in `extensions.json`).
    pub firefox: &'static [&'static str],
}

/// Only ids checked in the store go here; an id that could not be checked is
/// left out (owner's decision 2026-12-30). Checked 2026-12-30:
/// - Grammarly: microsoftedge.microsoft.com/addons/detail/grammarly/cnlefmmeadmemmdciolhbnfeacpdfbkd,
///   addons.mozilla.org/firefox/addon/grammarly-1/ (guid 87677a2c52b84ad3a151a4a72f5bd3c4@jetpack).
/// - DeepL: addons.mozilla.org/firefox/addon/deepl-translate/ (guid firefox-extension@deepl.com).
/// - LanguageTool: addons.mozilla.org/firefox/addon/languagetool/ (guid languagetool-webextension@languagetool.org).
///
/// Chrome Web Store ids could not be checked (the store answered automated
/// requests with a consent page), so none is listed.
pub static BROWSER_EXTENSIONS: &[BrowserExtension] = &[
    BrowserExtension { tool: "bext-grammarly", name: "Grammarly", chromium: &["cnlefmmeadmemmdciolhbnfeacpdfbkd"], firefox: &["87677a2c52b84ad3a151a4a72f5bd3c4@jetpack"] },
    BrowserExtension { tool: "bext-deepl", name: "DeepL", chromium: &[], firefox: &["firefox-extension@deepl.com"] },
    BrowserExtension { tool: "bext-languagetool", name: "LanguageTool", chromium: &[], firefox: &["languagetool-webextension@languagetool.org"] },
];

/// AI web sites installed as apps (PWA) from a Chromium browser, recognised by
/// the uninstall entry's DisplayName, which is the app's name from its web
/// manifest: (tool id, lowercase name prefixes). The entry has no start URL.
pub static WEB_APPS: &[(&str, &[&str])] = &[
    ("webapp-chatgpt", &["chatgpt"]),
    ("webapp-claude", &["claude"]),
    ("webapp-gemini", &["gemini", "google gemini"]),
    ("webapp-m365-copilot", &["microsoft 365 copilot", "m365 copilot"]),
    ("webapp-copilot", &["microsoft copilot", "copilot"]),
    ("webapp-perplexity", &["perplexity"]),
    ("webapp-notebooklm", &["notebooklm"]),
    ("webapp-deepseek", &["deepseek"]),
    ("webapp-grok", &["grok"]),
    ("webapp-mistral", &["le chat", "mistral ai"]),
];

/// AI web services recognised in the DNS cache: (domain suffix, service name).
pub static DOMAINS: &[(&str, &str)] = &[
    ("chatgpt.com", "ChatGPT"),
    ("chat.openai.com", "ChatGPT"),
    ("api.openai.com", "OpenAI API"),
    ("claude.ai", "Claude"),
    ("api.anthropic.com", "Anthropic API"),
    ("gemini.google.com", "Gemini"),
    ("aistudio.google.com", "Google AI Studio"),
    ("generativelanguage.googleapis.com", "Gemini API"),
    ("notebooklm.google.com", "NotebookLM"),
    ("copilot.microsoft.com", "Microsoft Copilot"),
    ("m365.cloud.microsoft", "Microsoft 365 Copilot"),
    ("githubcopilot.com", "GitHub Copilot"),
    ("perplexity.ai", "Perplexity"),
    ("chat.deepseek.com", "DeepSeek"),
    ("api.deepseek.com", "DeepSeek API"),
    ("grok.com", "Grok"),
    ("x.ai", "xAI"),
    ("chat.mistral.ai", "Mistral Le Chat"),
    ("api.mistral.ai", "Mistral API"),
    ("poe.com", "Poe"),
    ("character.ai", "Character.AI"),
    ("huggingface.co", "Hugging Face"),
    ("openrouter.ai", "OpenRouter"),
    ("groq.com", "Groq"),
    ("api.together.xyz", "Together AI"),
    ("you.com", "You.com"),
    ("phind.com", "Phind"),
    ("cursor.sh", "Cursor"),
    ("cursor.com", "Cursor"),
    ("codeium.com", "Codeium/Windsurf"),
    ("windsurf.com", "Windsurf"),
    ("chat.qwen.ai", "Qwen"),
    ("kimi.com", "Kimi"),
    ("meta.ai", "Meta AI"),
    ("deepl.com", "DeepL"),
    ("gamma.app", "Gamma"),
    ("midjourney.com", "Midjourney"),
    ("suno.com", "Suno"),
    ("elevenlabs.io", "ElevenLabs"),
    ("lovable.dev", "Lovable"),
    ("bolt.new", "Bolt"),
    ("v0.dev", "v0"),
    ("v0.app", "v0"),
    ("replit.com", "Replit"),
];

/// Resolve a running process to a tool id.
/// `name` is the lowercase executable name, `path` the lowercase image path
/// and `cmdline` the lowercase command line (only read for ambiguous names).
pub fn classify_process(name: &str, path: &str, cmdline: &str) -> Option<&'static str> {
    // An executable inside a known MSIX package belongs to that package's tool,
    // whatever its name. The Codex app (package OpenAI.Codex) ships its window
    // as chatgpt.exe and starts codex.exe from the same package; without this
    // one session showed up as both ChatGPT Desktop and Codex Desktop.
    // Likewise an executable inside an editor extension belongs to the
    // extension: the Codex extension's codex.exe is neither Codex Desktop nor
    // the CLI.
    if needs_details(name) {
        if let Some(id) = extension_tool(path).or_else(|| appx_tool(path)) {
            return Some(id);
        }
    }
    match name {
        // Claude Desktop and the native Claude Code binary share an executable name.
        "claude.exe" => {
            if path.contains("anthropicclaude") || path.contains("windowsapps") || path.contains("\\programs\\claude") {
                Some("claude-desktop")
            } else {
                Some("claude-code")
            }
        }
        "codex.exe" => {
            if path.contains("windowsapps") || path.contains("\\programs\\codex") {
                Some("codex-desktop")
            } else {
                Some("codex-cli")
            }
        }
        "copilot.exe" => {
            if path.contains("windowsapps") {
                Some("copilot-windows")
            } else {
                Some("copilot-cli")
            }
        }
        "node.exe" | "bun.exe" | "deno.exe" => classify_script(cmdline),
        "goose.exe" => {
            let goose_dir = path.contains("\\programs\\goose\\") || path.contains("\\goose\\goose.exe") || path.contains("\\.local\\bin\\goose.exe");
            goose_dir.then_some("goose")
        }
        "python.exe" | "python3.exe" | "pythonw.exe" => {
            if cmdline.contains("aider") {
                Some("aider")
            } else {
                None
            }
        }
        _ => TOOLS.iter().find(|t| t.processes.contains(&name)).map(|t| t.id),
    }
}

/// Tool of the MSIX package folder in a lowercase image path under WindowsApps,
/// e.g. "c:\\program files\\windowsapps\\openai.codex_26.1.0.0_x64__2p2nqsd0c76g0\\app\\chatgpt.exe".
pub fn appx_tool(path: &str) -> Option<&'static str> {
    let (_, rest) = path.split_once("\\windowsapps\\")?;
    let package = rest.split('\\').next().filter(|p| p.contains('_'))?;
    TOOLS.iter().find(|t| t.appx.iter().any(|a| package.starts_with(a))).map(|t| t.id)
}

/// Extension of a lowercase folder name such as "openai.chatgpt-26.1215.61830-win32-x64":
/// (tool id, name, version). The version must follow the prefix, so
/// "github.copilot-chat-0.30.0" is Copilot Chat and not Copilot.
pub fn extension_id(folder: &str) -> Option<(&'static str, &'static str, &str)> {
    EXTENSIONS.iter().find_map(|(prefix, id, name)| {
        let version = folder.strip_prefix(prefix)?.strip_prefix('-')?;
        version.starts_with(|c: char| c.is_ascii_digit()).then(|| (*id, *name, version.split('-').next().unwrap_or(version)))
    })
}

/// Agent tool of the editor extension folder in a lowercase image path, e.g.
/// "c:\\users\\a\\.vscode\\extensions\\openai.chatgpt-26.1.0-win32-x64\\bin\\windows-x86_64\\codex.exe".
/// Only extensions with an entry in TOOLS count: those run an agent of their own.
pub fn extension_tool(path: &str) -> Option<&'static str> {
    let (dir, rest) = path.split_once("\\extensions\\")?;
    if !EXTENSION_DIRS.iter().any(|(rel, _)| dir.ends_with(rel.split('\\').next().unwrap_or(rel))) {
        return None;
    }
    let (id, _, _) = extension_id(rest.split('\\').next()?)?;
    tool(id).map(|t| t.id)
}

fn classify_script(cmdline: &str) -> Option<&'static str> {
    const SCRIPTS: &[(&str, &str)] = &[
        ("@anthropic-ai\\claude-code", "claude-code"),
        ("@anthropic-ai/claude-code", "claude-code"),
        ("@openai\\codex", "codex-cli"),
        ("@openai/codex", "codex-cli"),
        ("@google\\gemini-cli", "gemini-cli"),
        ("@google/gemini-cli", "gemini-cli"),
        ("@github\\copilot", "copilot-cli"),
        ("@github/copilot", "copilot-cli"),
        ("@qwen-code", "qwen-code"),
        ("opencode-ai", "opencode"),
    ];
    SCRIPTS.iter().find(|(pat, _)| cmdline.contains(pat)).map(|(_, id)| *id)
}

/// Executable names whose identity depends on path or command line.
pub fn needs_details(name: &str) -> bool {
    matches!(
        name,
        "claude.exe" | "codex.exe" | "chatgpt.exe" | "copilot.exe" | "goose.exe" | "node.exe" | "bun.exe" | "deno.exe" | "python.exe" | "python3.exe" | "pythonw.exe"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODEX_APP: &str = "c:\\program files\\windowsapps\\openai.codex_26.1.2.0_x64__2p2nqsd0c76g0\\app";
    const CHATGPT_APP: &str = "c:\\program files\\windowsapps\\openai.chatgpt-desktop_1.2026.1.0_x64__2p2nqsd0c76g0\\app";

    #[test]
    fn app_packages_and_paths_decide_the_tool() {
        // chatgpt.exe and codex.exe from the OpenAI.Codex package are Codex Desktop.
        assert_eq!(classify_process("chatgpt.exe", &format!("{CODEX_APP}\\chatgpt.exe"), ""), Some("codex-desktop"));
        assert_eq!(classify_process("codex.exe", &format!("{CODEX_APP}\\resources\\codex.exe"), ""), Some("codex-desktop"));
        // The ChatGPT app keeps its own id, also for a codex.exe it ships.
        assert_eq!(classify_process("chatgpt.exe", &format!("{CHATGPT_APP}\\chatgpt.exe"), ""), Some("chatgpt-desktop"));
        assert_eq!(classify_process("codex.exe", &format!("{CHATGPT_APP}\\resources\\codex.exe"), ""), Some("chatgpt-desktop"));
        assert_eq!(classify_process("chatgpt.exe", "c:\\users\\a\\appdata\\local\\programs\\chatgpt\\chatgpt.exe", ""), Some("chatgpt-desktop"));
        // Without a path (process already gone) the name decides, as before.
        assert_eq!(classify_process("chatgpt.exe", "", ""), Some("chatgpt-desktop"));
        assert_eq!(classify_process("codex.exe", "", ""), Some("codex-cli"));
        assert_eq!(classify_process("codex.exe", "c:\\users\\a\\appdata\\roaming\\npm\\node_modules\\@openai\\codex\\bin\\codex.exe", ""), Some("codex-cli"));
        // Agents shipped inside an editor extension are the extension (VM and dev station paths).
        let ext = "c:\\users\\a\\.vscode\\extensions";
        assert_eq!(classify_process("codex.exe", &format!("{ext}\\openai.chatgpt-26.1215.61830-win32-x64\\bin\\windows-x86_64\\codex.exe"), ""), Some("ext-codex"));
        assert_eq!(classify_process("codex.exe", "c:\\users\\a\\.cursor\\extensions\\openai.chatgpt-0.4.0-universal\\bin\\windows-x86_64\\codex.exe", ""), Some("ext-codex"));
        assert_eq!(classify_process("claude.exe", &format!("{ext}\\anthropic.claude-code-2.1.358-win32-x64\\resources\\native-binary\\claude.exe"), ""), Some("ext-claude-code"));
        // An extension without an agent of its own does not claim a process,
        // nor does a folder that only looks like one.
        assert_eq!(extension_tool(&format!("{ext}\\github.copilot-chat-0.30.0\\node.exe")), None);
        assert_eq!(classify_process("codex.exe", "d:\\extensions\\openai.chatgpt-1.0.0\\codex.exe", ""), Some("codex-cli"));
        assert_eq!(extension_id("github.copilot-chat-0.30.0"), Some(("ext-copilot-chat", "GitHub Copilot Chat", "0.30.0")));
        assert_eq!(extension_id("github.copilot-1.2.3"), Some(("ext-copilot", "GitHub Copilot", "1.2.3")));
        assert_eq!(extension_id("openai.chatgpt-26.1215.61830-win32-x64"), Some(("ext-codex", "OpenAI Codex (rozšíření)", "26.1215.61830")));
        assert_eq!(extension_id("openai.chatgpt-insiders"), None);
        // Node shipped inside the Codex package is part of the app.
        assert_eq!(classify_process("node.exe", &format!("{CODEX_APP}\\resources\\node.exe"), ""), Some("codex-desktop"));
        // Claude Desktop from its MSIX package, Claude Code from the profile.
        assert_eq!(classify_process("claude.exe", "c:\\program files\\windowsapps\\claude_1.0.0.0_x64__pzs8sxrjxfjjc\\app\\claude.exe", ""), Some("claude-desktop"));
        assert_eq!(classify_process("claude.exe", "c:\\users\\a\\.local\\bin\\claude.exe", ""), Some("claude-code"));
    }

    #[test]
    fn new_tools_are_recognised_without_collisions() {
        // Goose desktop and CLI, but not the database migration tool of the same name.
        assert_eq!(classify_process("goose.exe", "c:\\users\\a\\appdata\\local\\programs\\goose\\goose.exe", ""), Some("goose"));
        assert_eq!(classify_process("goose.exe", "c:\\users\\a\\.local\\bin\\goose.exe", ""), Some("goose"));
        assert_eq!(classify_process("goose.exe", "c:\\users\\a\\goose\\goose.exe", ""), Some("goose"));
        assert_eq!(classify_process("goose.exe", "c:\\users\\a\\go\\bin\\goose.exe", ""), None);
        assert_eq!(classify_process("goose.exe", "", ""), None);
        assert_eq!(classify_process("crush.exe", "", ""), Some("crush"));
        assert_eq!(classify_process("kiro-cli.exe", "", ""), Some("kiro-cli"));
        assert_eq!(classify_process("kiro.exe", "", ""), Some("kiro"));
        assert_eq!(classify_process("zed.exe", "", ""), Some("zed"));
        assert_eq!(classify_process("warp.exe", "", ""), Some("warp"));
        // Cloudflare WARP is not Warp.
        assert_eq!(classify_process("warp-svc.exe", "", ""), None);
        assert_eq!(classify_process("cloudflare warp.exe", "", ""), None);
        // Generic runtimes stay unclaimed, also with a path outside a known package.
        for name in ["node.exe", "python.exe", "pwsh.exe", "cmd.exe", "git.exe", "docker.exe"] {
            assert_eq!(classify_process(name, "", "node server.js"), None, "{name}");
        }
        assert_eq!(classify_process("node.exe", "c:\\program files\\nodejs\\node.exe", "node server.js"), None);
        assert_eq!(appx_tool("c:\\program files\\windowsapps\\microsoft.windowsterminal_1.22.0.0_x64__8wekyb3d8bbwe\\pwsh.exe"), None);
        assert_eq!(appx_tool("c:\\windows\\system32\\cmd.exe"), None);
        assert_eq!(appx_tool(""), None);
    }

    #[test]
    fn process_names_and_profile_paths_belong_to_one_tool() {
        let mut names = std::collections::HashSet::new();
        let mut paths = std::collections::HashSet::new();
        for t in TOOLS {
            for p in t.processes {
                assert!(names.insert(*p), "{p} is listed twice");
                assert!(!needs_details(p) || matches!(*p, "chatgpt.exe" | "codex.exe"), "{p} is resolved by path, not by the list");
            }
            for p in t.profile_paths {
                assert!(paths.insert(p.to_lowercase()), "{p} is listed twice");
            }
            assert!(proto::TOOL_NAMES.iter().any(|(id, _)| *id == t.id) || t.category == "host", "{} has no display name", t.id);
        }
    }
}
