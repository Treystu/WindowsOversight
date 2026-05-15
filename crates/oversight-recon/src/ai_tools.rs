use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct AiToolInfo {
    pub found_tools: Vec<String>,
    pub ollama: Option<AiToolDetail>,
    pub claude_code: Option<AiToolDetail>,
    pub antigravity: Option<AiToolDetail>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiToolDetail {
    pub name: String,
    pub installed: bool,
    pub executable_path: Option<String>,
    pub version: Option<String>,
    pub service_running: bool,
}

pub fn gather_ai_tool_info() -> AiToolInfo {
    let ollama = detect_ollama();
    let claude = detect_claude_code();
    let antigravity = detect_antigravity();

    let mut found = Vec::new();
    if ollama.installed {
        found.push("Ollama".to_string());
    }
    if claude.installed {
        found.push("Claude Code".to_string());
    }
    if antigravity.installed {
        found.push("Antigravity".to_string());
    }

    AiToolInfo {
        found_tools: found,
        ollama: Some(ollama),
        claude_code: Some(claude),
        antigravity: Some(antigravity),
    }
}

fn detect_ollama() -> AiToolDetail {
    let mut detail = AiToolDetail {
        name: "Ollama".to_string(),
        installed: false,
        executable_path: None,
        version: None,
        service_running: false,
    };

    // Check common install paths
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let paths = [
        format!("{}\\AppData\\Local\\Programs\\Ollama\\ollama.exe", home),
        "C:\\Program Files\\Ollama\\ollama.exe".to_string(),
    ];

    for p in &paths {
        if Path::new(p).exists() {
            detail.installed = true;
            detail.executable_path = Some(p.clone());
            break;
        }
    }

    // Also check via where command
    if !detail.installed {
        if let Ok(output) = std::process::Command::new("where").arg("ollama").output() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() && Path::new(&path).exists() {
                detail.installed = true;
                detail.executable_path = Some(path);
            }
        }
    }

    // Get version
    if detail.installed {
        if let Ok(output) = std::process::Command::new("ollama")
            .arg("--version")
            .output()
        {
            detail.version = Some(String::from_utf8_lossy(&output.stdout).trim().to_string());
        }
    }

    // Check if service/process is running
    if let Ok(output) = std::process::Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq ollama.exe", "/NH"])
        .output()
    {
        detail.service_running = String::from_utf8_lossy(&output.stdout).contains("ollama.exe");
    }

    detail
}

fn detect_claude_code() -> AiToolDetail {
    let mut detail = AiToolDetail {
        name: "Claude Code".to_string(),
        installed: false,
        executable_path: None,
        version: None,
        service_running: false,
    };

    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let claude_dir = format!("{}\\.claude", home);
    if Path::new(&claude_dir).exists() {
        detail.installed = true;
        detail.executable_path = Some(claude_dir);
    }

    // Check via npm global
    if let Ok(output) = std::process::Command::new("where").arg("claude").output() {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !path.is_empty() {
            detail.installed = true;
            if detail.executable_path.is_none() {
                detail.executable_path = Some(path);
            }
        }
    }

    detail
}

fn detect_antigravity() -> AiToolDetail {
    let mut detail = AiToolDetail {
        name: "Antigravity".to_string(),
        installed: false,
        executable_path: None,
        version: None,
        service_running: false,
    };

    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let ag_dir = format!("{}\\.gemini\\antigravity", home);
    if Path::new(&ag_dir).exists() {
        detail.installed = true;
        detail.executable_path = Some(ag_dir);
    }

    detail
}
