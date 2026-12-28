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
    tool!("aider", "Aider", "cli", un: [], prof: [".local\\bin\\aider.exe", "pipx\\venvs\\aider-chat"], mach: [], appx: [], proc: ["aider.exe"], Watch::All),
    // AI editors
    tool!("cursor", "Cursor", "ide", un: ["cursor"], prof: ["AppData\\Local\\Programs\\cursor"], mach: [], appx: [], proc: ["cursor.exe"], Watch::Risky),
    tool!("windsurf", "Windsurf", "ide", un: ["windsurf"], prof: ["AppData\\Local\\Programs\\Windsurf"], mach: [], appx: [], proc: ["windsurf.exe"], Watch::Risky),
    tool!("kiro", "Kiro", "ide", un: ["kiro"], prof: ["AppData\\Local\\Programs\\Kiro"], mach: [], appx: [], proc: ["kiro.exe"], Watch::Risky),
    tool!("antigravity", "Google Antigravity", "ide", un: ["antigravity"], prof: ["AppData\\Local\\Programs\\Antigravity"], mach: [], appx: [], proc: ["antigravity.exe"], Watch::Risky),
    tool!("trae", "Trae", "ide", un: ["trae"], prof: ["AppData\\Local\\Programs\\Trae"], mach: [], appx: [], proc: ["trae.exe"], Watch::Risky),
    // Local models
    tool!("ollama", "Ollama", "local-llm", un: ["ollama"], prof: ["AppData\\Local\\Programs\\Ollama"], mach: [], appx: [], proc: ["ollama.exe", "ollama app.exe"], Watch::No),
    tool!("lm-studio", "LM Studio", "local-llm", un: ["lm studio"], prof: ["AppData\\Local\\Programs\\LM Studio", "AppData\\Local\\Programs\\lm-studio"], mach: [], appx: [], proc: ["lm studio.exe"], Watch::All),
    tool!("jan", "Jan", "local-llm", un: ["jan"], prof: ["AppData\\Local\\Programs\\jan"], mach: [], appx: [], proc: ["jan.exe"], Watch::No),
    tool!("gpt4all", "GPT4All", "local-llm", un: ["gpt4all"], prof: [], mach: [], appx: [], proc: [], Watch::No),
    tool!("anythingllm", "AnythingLLM", "local-llm", un: ["anythingllm"], prof: ["AppData\\Local\\Programs\\AnythingLLM"], mach: [], appx: [], proc: ["anythingllm.exe"], Watch::No),
    tool!("msty", "Msty", "local-llm", un: ["msty"], prof: ["AppData\\Local\\Programs\\Msty"], mach: [], appx: [], proc: ["msty.exe"], Watch::No),
    // Hosts that run AI extensions but are not AI tools themselves.
    tool!("vscode", "Visual Studio Code", "host", un: [], prof: [], mach: [], appx: [], proc: ["code.exe", "code - insiders.exe"], Watch::Risky),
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
    if needs_details(name) {
        if let Some(id) = appx_tool(path) {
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
        "claude.exe" | "codex.exe" | "chatgpt.exe" | "copilot.exe" | "node.exe" | "bun.exe" | "deno.exe" | "python.exe" | "python3.exe" | "pythonw.exe"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODEX_APP: &str = "c:\\program files\\windowsapps\\openai.codex_26.1.2.0_x64__2p2nqsd0c76g0\\app";
    const CHATGPT_APP: &str = "c:\\program files\\windowsapps\\openai.chatgpt-desktop_1.2026.1.0_x64__2p2nqsd0c76g0\\app";

    #[test]
    fn codex_app_package_is_one_tool() {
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
    }

    #[test]
    fn other_packages_and_paths_are_not_claimed() {
        assert_eq!(appx_tool("c:\\program files\\windowsapps\\microsoft.windowsterminal_1.22.0.0_x64__8wekyb3d8bbwe\\pwsh.exe"), None);
        assert_eq!(appx_tool("c:\\windows\\system32\\cmd.exe"), None);
        assert_eq!(appx_tool(""), None);
        // Generic runtimes stay unattributed without a known package or script.
        assert_eq!(classify_process("node.exe", "c:\\program files\\nodejs\\node.exe", "node server.js"), None);
        assert_eq!(classify_process("pwsh.exe", "", ""), None);
        // Node shipped inside the Codex package is part of the app.
        assert_eq!(classify_process("node.exe", &format!("{CODEX_APP}\\resources\\node.exe"), ""), Some("codex-desktop"));
        // Claude Desktop from its MSIX package, Claude Code from the profile.
        assert_eq!(classify_process("claude.exe", "c:\\program files\\windowsapps\\claude_1.0.0.0_x64__pzs8sxrjxfjjc\\app\\claude.exe", ""), Some("claude-desktop"));
        assert_eq!(classify_process("claude.exe", "c:\\users\\a\\.local\\bin\\claude.exe", ""), Some("claude-code"));
    }
}
