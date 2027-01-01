use cfg_aliases::cfg_aliases;
use std::env;

struct WindowsBuild {}

impl WindowsBuild {
    pub fn check_for_win() {
        // add third_party dir to link search path
        let target = std::env::var("TARGET").unwrap_or_default();
        let variant = if target.contains("x86_64") {
            "x86_64"
        } else if target.contains("i686") {
            "i686"
        } else if target.contains("aarch64") {
            "arm64"
        } else {
            return;
        };

        let mut path = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        path.push("third_party");
        path.push(variant);
        println!("cargo:rustc-link-search=native={}", path.to_str().unwrap());
    }
}

fn workdir() -> Option<String> {
    if let Ok(cargo_manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        return Some(cargo_manifest_dir);
    }

    let dest = std::env::var("OUT_DIR");
    if dest.is_err() {
        return None;
    }
    let dest = dest.unwrap();

    let seperator = regex::Regex::new(r"(/target/(.+?)/build/)|(\\target\\(.+?)\\build\\)")
        .expect("Invalid regex");
    let parts = seperator.split(dest.as_str()).collect::<Vec<_>>();

    if parts.len() >= 2 {
        return Some(parts[0].to_string());
    }

    None
}

fn check_locale() {
    let workdir = workdir().unwrap_or("./".to_string());

    let locale_path = format!("{workdir}/**/locales/**/*");
    if let Ok(globs) = globwalk::glob(locale_path) {
        for entry in globs {
            if let Err(e) = entry {
                println!("cargo:i18n-error={e}");
                continue;
            }

            let entry = entry.unwrap().into_path();
            println!("cargo:rerun-if-changed={}", entry.display());
        }
    }
}

fn git_output(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git")
        .args(args)
        .env("TZ", "UTC")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_string())
}

fn set_git_commit_date() {
    let suffix = git_output(&["log", "-1", "--format=%cd", "--date=format-local:%Y%m%d"])
        .map(|date| format!("-{date}"))
        .unwrap_or_default();
    println!("cargo:rustc-env=VELA_COMMIT_DATE={suffix}");

    // Refresh the date even when a new commit does not change package sources.
    let args = [
        "rev-parse",
        "--git-path",
        "HEAD",
        "--git-path",
        "refs",
        "--git-path",
        "packed-refs",
    ];
    if let Some(paths) = git_output(&args) {
        for path in paths.lines() {
            if std::path::Path::new(path).exists() {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    cfg_aliases! {
        mobile: {
            any(
                target_os = "android",
                target_os = "ios",
                all(target_os = "macos", feature = "macos-ne"),
                target_env = "ohos"
            )
        }
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    // enable thunk-rs when target os is windows and arch is x86_64 or i686
    if target_os == "windows" && (target_arch == "x86" || target_arch == "x86_64") {
        thunk::thunk();
    }

    // Build scripts run on the host: cfg(target_os) would incorrectly skip
    // Windows import libraries when cross-compiling from Linux or macOS.
    if target_os == "windows" {
        WindowsBuild::check_for_win();
    }

    check_locale();
    set_git_commit_date();
    generate_local_proxy_ui_assets()?;
    Ok(())
}

fn fnv1a_128_etag(bytes: &[u8]) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for &b in bytes {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 = h2.wrapping_mul(0x100000001b3);
        h2 ^= u64::from(b);
    }
    format!("\"{h1:016x}{h2:016x}\"")
}

fn ui_content_type(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("webp") => "image/webp",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn collect_dir_files_recursive(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> std::io::Result<()> {
    let mut entries: Vec<std::fs::DirEntry> =
        std::fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        println!("cargo:rerun-if-changed={}", path.display());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_dir_files_recursive(root, &path, out)?;
        } else if file_type.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let web_path = format!(
                    "/{}",
                    rel.components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/")
                );
                out.push((web_path, path));
            }
        }
    }
    Ok(())
}

fn generate_local_proxy_ui_assets() -> Result<(), Box<dyn std::error::Error>> {
    use std::fmt::Write as _;

    let manifest_dir = std::path::PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let out_dir = std::path::PathBuf::from(env::var("OUT_DIR")?);
    let dist_dir = manifest_dir.join("../vela-proxy-ui/dist");

    println!("cargo:rerun-if-changed=../vela-proxy-ui/dist");
    println!("cargo:rerun-if-changed=../vela-proxy-ui/dist/index.html");

    let mut code = String::new();
    writeln!(code, "#[allow(dead_code)]")?;
    writeln!(code, "pub struct EmbeddedUiAsset {{")?;
    writeln!(code, "    pub content_type: &'static str,")?;
    writeln!(code, "    pub raw: &'static [u8],")?;
    writeln!(code, "    pub gzip: Option<&'static [u8]>,")?;
    writeln!(code, "    pub etag: &'static str,")?;
    writeln!(code, "    pub immutable: bool,")?;
    writeln!(code, "}}")?;
    writeln!(code)?;

    let index_html = dist_dir.join("index.html");
    if index_html.is_file() {
        let canonical_dist = std::fs::canonicalize(&dist_dir).unwrap_or(dist_dir);
        let mut files = Vec::new();
        collect_dir_files_recursive(&canonical_dist, &canonical_dist, &mut files)?;

        writeln!(code, "#[allow(dead_code)]")?;
        writeln!(
            code,
            "pub fn lookup_embedded_ui_asset(path: &str) -> Option<EmbeddedUiAsset> {{"
        )?;
        writeln!(
            code,
            "    let key = if path.is_empty() || path == \"/\" {{ \"/index.html\" }} else {{ path }};"
        )?;
        writeln!(code, "    match key {{")?;

        for (web_path, full_path) in &files {
            if web_path.ends_with(".gz") {
                continue;
            }
            let raw_bytes = std::fs::read(full_path)?;
            let etag = fnv1a_128_etag(&raw_bytes);
            let content_type = ui_content_type(full_path);
            let immutable = web_path.starts_with("/assets/");

            let mut gz_os = full_path.as_os_str().to_os_string();
            gz_os.push(".gz");
            let gz_path = std::path::PathBuf::from(gz_os);
            let raw_path_str = full_path.to_string_lossy().into_owned();
            let gzip_expr = if gz_path.is_file() {
                let gz_path_str = gz_path.to_string_lossy().into_owned();
                format!("Some(include_bytes!({gz_path_str:?}))")
            } else {
                "None".to_owned()
            };

            writeln!(code, "        {web_path:?} => Some(EmbeddedUiAsset {{")?;
            writeln!(code, "            content_type: {content_type:?},")?;
            writeln!(code, "            raw: include_bytes!({raw_path_str:?}),")?;
            writeln!(code, "            gzip: {gzip_expr},")?;
            writeln!(code, "            etag: {etag:?},")?;
            writeln!(code, "            immutable: {immutable},")?;
            writeln!(code, "        }}),")?;
        }

        writeln!(code, "        _ => None,")?;
        writeln!(code, "    }}")?;
        writeln!(code, "}}")?;
    } else {
        const FALLBACK_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Vela Local Proxy</title>
<style>
  body { margin: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f5f7fa; color: #1f2937; display: flex; align-items: center; justify-content: center; min-height: 100vh; }
  .card { max-width: 520px; width: calc(100% - 32px); background: rgba(255,255,255,0.88); backdrop-filter: blur(12px); border: 1px solid #e5e7eb; border-radius: 16px; padding: 28px; box-shadow: 0 12px 32px rgba(15,23,42,0.06); }
  h1 { margin: 0 0 8px; font-size: 20px; font-weight: 600; color: #111827; }
  p { margin: 0 0 12px; font-size: 14px; line-height: 1.6; color: #4b5563; }
  code { background: #eef2ff; color: #3730a3; padding: 2px 6px; border-radius: 6px; font-size: 12px; }
</style>
</head>
<body>
  <main class="card">
    <h1>Vela Local Proxy Console</h1>
    <p>The local proxy API is active at <code>/api/v1/local/*</code>, but the <code>vela-proxy-ui/dist</code> frontend bundle was not embedded in this build.</p>
    <p>Build <code>vela-proxy-ui</code> and recompile <code>vela-core</code> to serve the full console.</p>
  </main>
</body>
</html>
"#;
        let etag = fnv1a_128_etag(FALLBACK_HTML.as_bytes());
        writeln!(
            code,
            "const FALLBACK_INDEX_HTML: &[u8] = {FALLBACK_HTML:?}.as_bytes();"
        )?;
        writeln!(code)?;
        writeln!(code, "#[allow(dead_code)]")?;
        writeln!(
            code,
            "pub fn lookup_embedded_ui_asset(path: &str) -> Option<EmbeddedUiAsset> {{"
        )?;
        writeln!(code, "    match path {{")?;
        writeln!(
            code,
            "        \"\" | \"/\" | \"/index.html\" => Some(EmbeddedUiAsset {{"
        )?;
        writeln!(
            code,
            "            content_type: \"text/html; charset=utf-8\","
        )?;
        writeln!(code, "            raw: FALLBACK_INDEX_HTML,")?;
        writeln!(code, "            gzip: None,")?;
        writeln!(code, "            etag: {etag:?},")?;
        writeln!(code, "            immutable: false,")?;
        writeln!(code, "        }}),")?;
        writeln!(code, "        _ => None,")?;
        writeln!(code, "    }}")?;
        writeln!(code, "}}")?;
    }

    let out_path = out_dir.join("local_proxy_ui_assets.rs");
    let unchanged = std::fs::read_to_string(&out_path)
        .ok()
        .is_some_and(|existing| existing == code);
    if !unchanged {
        std::fs::write(&out_path, code)?;
    }
    Ok(())
}
