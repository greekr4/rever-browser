//! rever-compat: shoot each site in rever and in headless Chrome at a fixed
//! viewport, then rank the sites by how differently rever renders them. The
//! point is triage: the worst scores are where rever's CSS/layout bugs live, so
//! they can be batched instead of chased one at a time.
//!
//!   cargo run -p rever-compat -- compat/sites.txt
//!
//! rever is driven through its own `--self-check` capture (it opens the URL,
//! waits ~8s, writes a frame PNG, quits). REVER_SELFCHECK_VIEWPORT pins that
//! capture to the viewport below at scale 1 so it matches Chrome's screenshot.
//! Our rever instance uses its own data dir, so it never collides with another
//! rever the owner is running from the same binary.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Both browsers capture at exactly this, scale 1, so a per-pixel diff is meaningful.
const VIEWPORT_W: u32 = 1280;
const VIEWPORT_H: u32 = 800;
/// The diff is scored on images downscaled to this (keeps the 1.6 aspect, so no distortion).
const DIFF_W: u32 = 320;
const DIFF_H: u32 = 200;

struct SiteResult {
    url: String,
    slug: String,
    /// Mean per-channel difference, 0.0 (identical) to 1.0; `None` when a capture failed.
    score: Option<f64>,
    note: String,
}

fn main() -> ExitCode {
    let sites_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "compat/sites.txt".into());
    let rever_bin = std::env::var("REVER_BIN").unwrap_or_else(|_| "target/debug/rever".into());
    let chrome_bin = std::env::var("CHROME_BIN")
        .unwrap_or_else(|_| "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());

    let urls = match read_sites(&sites_path) {
        Ok(urls) if !urls.is_empty() => urls,
        Ok(_) => {
            eprintln!("no URLs in {sites_path}");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("cannot read {sites_path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let date = today();
    let out_dir = PathBuf::from("compat/out").join(&date);
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("cannot create {}: {e}", out_dir.display());
        return ExitCode::FAILURE;
    }
    let tmp = std::env::temp_dir().join("rever-compat");
    let _ = std::fs::create_dir_all(&tmp);

    let mut results = Vec::new();
    for (i, url) in urls.iter().enumerate() {
        let slug = slugify(url);
        eprintln!("[{}/{}] {url}", i + 1, urls.len());
        let rever_png = out_dir.join(format!("{slug}.rever.png"));
        let chrome_png = out_dir.join(format!("{slug}.chrome.png"));
        let diff_png = out_dir.join(format!("{slug}.diff.png"));

        let rever = capture_rever(&rever_bin, url, &tmp.join(&slug), &rever_png);
        let chrome = capture_chrome(
            &chrome_bin,
            url,
            &chrome_png,
            &tmp.join(format!("{slug}-chrome")),
        );

        let (score, note) = match (rever, chrome) {
            (Ok(()), Ok(())) => match diff_images(&rever_png, &chrome_png, &diff_png) {
                Ok(score) => (Some(score), String::new()),
                Err(e) => (None, format!("diff failed: {e}")),
            },
            (Err(e), _) => (None, format!("rever capture failed: {e}")),
            (_, Err(e)) => (None, format!("chrome capture failed: {e}")),
        };
        if let Some(s) = score {
            eprintln!("    diff {:.1}%", s * 100.0);
        } else {
            eprintln!("    {note}");
        }
        results.push(SiteResult {
            url: url.clone(),
            slug,
            score,
            note,
        });
    }

    // Worst first; captures that failed sink to the bottom.
    results.sort_by(|a, b| {
        b.score
            .unwrap_or(-1.0)
            .partial_cmp(&a.score.unwrap_or(-1.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let report = out_dir.join("report.html");
    if let Err(e) = std::fs::write(&report, render_report(&date, &results)) {
        eprintln!("cannot write {}: {e}", report.display());
        return ExitCode::FAILURE;
    }

    println!(
        "\nrever vs Chrome, {} sites, viewport {VIEWPORT_W}x{VIEWPORT_H}",
        results.len()
    );
    println!("{:>6}  {:<7}  site", "rank", "score");
    for (i, r) in results.iter().enumerate() {
        let score = match r.score {
            Some(s) => format!("{:.1}%", s * 100.0),
            None => "n/a".into(),
        };
        println!("{:>6}  {:<7}  {}", i + 1, score, r.url);
    }
    println!("\nreport: {}", report.display());
    ExitCode::SUCCESS
}

/// One URL per line; blank lines and `#` comments ignored.
fn read_sites(path: &str) -> std::io::Result<Vec<String>> {
    let text = std::fs::read_to_string(path)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect())
}

/// `date +%Y-%m-%d`, falling back to a fixed name if it is somehow unavailable.
fn today() -> String {
    Command::new("date")
        .args(["+%Y-%m-%d"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "run".into())
}

/// A filesystem-safe, readable name for a URL.
fn slugify(url: &str) -> String {
    let stripped = url
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let mut s: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = s.trim_matches('-');
    s.chars().take(60).collect()
}

/// Drive rever's `--self-check` to write the page PNG, then move it to `dest`.
fn capture_rever(bin: &str, url: &str, work: &Path, dest: &Path) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work).map_err(|e| e.to_string())?;
    let data_dir = work.join("data");
    std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;

    let status = Command::new(bin)
        .arg(format!("--self-check={}", work.display()))
        .arg(url)
        .env(
            "REVER_SELFCHECK_VIEWPORT",
            format!("{VIEWPORT_W}x{VIEWPORT_H}"),
        )
        .env("REVER_USER_DATA_DIR", &data_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("could not start {bin}: {e}"))?;
    if !status.success() {
        return Err(format!("rever exited with {status}"));
    }
    let frame = work.join("frame.png");
    if !frame.exists() {
        return Err("rever wrote no frame.png (page may not have painted)".into());
    }
    std::fs::rename(&frame, dest)
        .or_else(|_| std::fs::copy(&frame, dest).map(|_| ()))
        .map_err(|e| e.to_string())
}

/// Headless Chrome screenshot straight to `dest`. Its own throwaway profile.
fn capture_chrome(bin: &str, url: &str, dest: &Path, profile: &Path) -> Result<(), String> {
    let _ = std::fs::remove_file(dest);
    let _ = std::fs::remove_dir_all(profile);
    std::fs::create_dir_all(profile).map_err(|e| e.to_string())?;

    let status = Command::new(bin)
        .args([
            "--headless=new",
            // No --disable-gpu: it turns off WebGL in headless, so canvas/WebGL sites would
            // show an error instead of their content. New headless renders them in software.
            "--hide-scrollbars",
            "--force-device-scale-factor=1",
            // Let the page settle for ~8s before the shot, matching rever's self-check wait,
            // so an SPA is compared loaded, not mid-spinner.
            "--virtual-time-budget=8000",
            &format!("--window-size={VIEWPORT_W},{VIEWPORT_H}"),
        ])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(format!("--screenshot={}", dest.display()))
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("could not start Chrome ({bin}): {e}"))?;
    if !status.success() {
        return Err(format!("Chrome exited with {status}"));
    }
    if !dest.exists() {
        return Err("Chrome wrote no screenshot".into());
    }
    Ok(())
}

/// Mean per-channel difference of the two PNGs (0..1), writing a grayscale diff image.
fn diff_images(a: &Path, b: &Path, diff_out: &Path) -> Result<f64, String> {
    let a = load_rgb(a)?;
    let b = load_rgb(b)?;
    let (score, diff) = score_and_diff(&a, &b);
    diff.save(diff_out).map_err(|e| e.to_string())?;
    Ok(score)
}

fn load_rgb(path: &Path) -> Result<image::RgbImage, String> {
    let img = image::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(img
        .resize_exact(DIFF_W, DIFF_H, image::imageops::FilterType::Triangle)
        .to_rgb8())
}

/// The pixel math, split out so a test can check it without touching the disk.
fn score_and_diff(a: &image::RgbImage, b: &image::RgbImage) -> (f64, image::GrayImage) {
    let (w, h) = a.dimensions();
    let mut diff = image::GrayImage::new(w, h);
    let mut total: u64 = 0;
    for y in 0..h {
        for x in 0..w {
            let pa = a.get_pixel(x, y).0;
            let pb = b.get_pixel(x, y).0;
            let d: u32 = (0..3).map(|c| pa[c].abs_diff(pb[c]) as u32).sum();
            total += d as u64;
            diff.put_pixel(x, y, image::Luma([(d / 3) as u8]));
        }
    }
    let score = total as f64 / (w as f64 * h as f64 * 3.0 * 255.0);
    (score, diff)
}

fn render_report(date: &str, results: &[SiteResult]) -> String {
    let mut rows = String::new();
    for (i, r) in results.iter().enumerate() {
        let (score, cells) = match r.score {
            Some(s) => (
                format!("{:.1}%", s * 100.0),
                format!(
                    "<td><img src=\"{slug}.rever.png\" width=\"320\" loading=\"lazy\"></td>\
                     <td><img src=\"{slug}.chrome.png\" width=\"320\" loading=\"lazy\"></td>\
                     <td><img src=\"{slug}.diff.png\" width=\"320\" loading=\"lazy\"></td>",
                    slug = r.slug
                ),
            ),
            None => (
                "n/a".into(),
                format!("<td colspan=\"3\" class=\"fail\">{}</td>", escape(&r.note)),
            ),
        };
        rows.push_str(&format!(
            "<tr><td class=\"rank\">{rank}</td><td class=\"score\">{score}</td>\
             <td class=\"url\">{url}</td></tr><tr class=\"shots\">{cells}</tr>",
            rank = i + 1,
            url = escape(&r.url),
        ));
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>rever vs Chrome {date}</title><style>\
body{{font:14px system-ui,sans-serif;margin:24px;color:#222;background:#fff}}\
h1{{font-size:18px}}p{{color:#555}}table{{border-collapse:collapse;width:100%}}\
td{{padding:6px;border-bottom:1px solid #eee;vertical-align:top}}\
.rank{{font-weight:600;width:40px}}.score{{font-weight:600;width:70px}}\
.url{{font-family:monospace}}.shots td{{text-align:center;color:#888;font-size:12px}}\
.shots img{{border:1px solid #ddd}}.fail{{color:#b00}}\
tr.shots td:nth-child(1):before{{content:\"rever\"}}\
tr.shots td:nth-child(2):before{{content:\"chrome\"}}\
tr.shots td:nth-child(3):before{{content:\"diff\"}}\
tr.shots td:before{{display:block;margin-bottom:4px}}\
</style></head><body>\
<h1>rever vs Chrome: {date}</h1>\
<p>Mean per-pixel difference at {VIEWPORT_W}x{VIEWPORT_H}, scale 1, worst first. \
Higher means rever renders the site more differently from Chrome. \
The diff image is white where the two differ.</p>\
<table>{rows}</table></body></html>"
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugify_is_filesystem_safe_and_readable() {
        assert_eq!(
            slugify("https://en.wikipedia.org/wiki/Main_Page"),
            "en-wikipedia-org-wiki-main-page"
        );
        assert_eq!(slugify("https://www.naver.com"), "www-naver-com");
        assert!(!slugify("http://a.com/////b").contains("--"));
    }

    #[test]
    fn identical_images_score_zero() {
        let img = image::RgbImage::from_pixel(4, 4, image::Rgb([120, 130, 140]));
        let (score, diff) = score_and_diff(&img, &img);
        assert_eq!(score, 0.0);
        assert!(diff.pixels().all(|p| p.0[0] == 0));
    }

    #[test]
    fn opposite_images_score_one() {
        let black = image::RgbImage::from_pixel(4, 4, image::Rgb([0, 0, 0]));
        let white = image::RgbImage::from_pixel(4, 4, image::Rgb([255, 255, 255]));
        let (score, diff) = score_and_diff(&black, &white);
        assert!((score - 1.0).abs() < 1e-9);
        assert!(diff.pixels().all(|p| p.0[0] == 255));
    }

    #[test]
    fn half_channel_difference_scores_proportionally() {
        // One of three channels differs by the full range: score ≈ 1/3.
        let a = image::RgbImage::from_pixel(2, 2, image::Rgb([0, 0, 0]));
        let b = image::RgbImage::from_pixel(2, 2, image::Rgb([255, 0, 0]));
        let (score, _) = score_and_diff(&a, &b);
        assert!((score - 1.0 / 3.0).abs() < 1e-9, "got {score}");
    }
}
