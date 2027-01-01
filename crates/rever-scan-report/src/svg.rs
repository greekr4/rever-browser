//! The API map, on the coordinates the app's tree map uses. Links and nodes are inline
//! SVG; the endpoint rows are HTML laid over it, because Servo paints inline SVG as one
//! picture whose text cannot be selected, copied or clicked.
//! SVG colors, widths and the font are attributes: Servo ignores `fill`, `stroke` and
//! `font-family` from CSS on SVG.

use std::collections::HashMap;

use rever_core::traffic::status_text;
use rever_ui_apimap::tree_layout::{Leaf, NodeKind, RowKind, curve, layout};
use rever_ui_kit::i18n::Lang;

use crate::{Badge, EndpointRow, count, esc, method_color, say};

const WIDTH: f32 = 1100.0;
/// `layout` opens every branch once each endpoint has this much height.
const ROW: f32 = 28.0;
const PAD: f32 = 16.0;
const CHAR_W: f32 = 7.22;
const PATH_CHARS: usize = 32;
const BAR_W: f32 = 48.0;

pub(crate) fn map(
    out: &mut String,
    root: &str,
    endpoints: &[EndpointRow],
    badges: &[Badge],
    lang: Lang,
) {
    let leaves: Vec<Leaf> = endpoints
        .iter()
        .enumerate()
        // A framework file stays off the map; its card keeps its index.
        .filter(|(_, e)| !e.framework)
        .map(|(id, e)| Leaf {
            id,
            host: e.host.clone(),
            method: e.method.clone(),
            path: e.path.clone(),
            operation: String::new(),
            endpoint: id,
            count: e.calls,
            statuses: e.statuses.clone(),
        })
        .collect();
    let height = PAD + ROW * leaves.len().max(1) as f32;
    let lay = layout(&leaves, root, &HashMap::new(), WIDTH, height);
    let h = lay.content_height;
    // The svg scales to the page width; the rows laid over it are placed in percent of
    // its drawn size so they follow it.
    out.push_str(&format!(
        "<div class=\"mapbox\">\n\
         <svg xmlns=\"http://www.w3.org/2000/svg\" font-family=\"Menlo, Consolas, monospace\" font-size=\"12\" viewBox=\"0 0 {WIDTH} {h:.0}\" role=\"img\" aria-label=\"{}\">\n",
        say(lang, "report.map.label", &[("site", &esc(root))]),
    ));
    for link in &lay.links {
        let [a, c1, c2, b] = curve(link.from, link.to);
        let stroke = if link.to_node.is_some() {
            "#b8bfca"
        } else {
            "#cfd4db"
        };
        let dash = if link.dashed {
            " stroke-dasharray=\"4 3\""
        } else {
            ""
        };
        out.push_str(&format!(
            "<path fill=\"none\" stroke=\"{stroke}\" stroke-width=\"{:.1}\"{dash} d=\"M{:.0} {:.0} C{:.0} {:.0} {:.0} {:.0} {:.0} {:.0}\"/>\n",
            link.width, a.0, a.1, c1.0, c1.1, c2.0, c2.1, b.0, b.1
        ));
    }
    for n in &lay.nodes {
        let root = n.kind == NodeKind::Root;
        let (fill, stroke) = if root {
            ("#eef3fd", "#9db9ea")
        } else {
            ("#f6f7f9", "#cfd4db")
        };
        let count = if root {
            String::new()
        } else {
            n.endpoints.to_string()
        };
        let room = ((n.w - 22.0) / CHAR_W) as usize;
        let label = clip(
            &n.label,
            room.saturating_sub(count.len() + usize::from(!root)),
        );
        out.push_str(&format!(
            "<g><rect x=\"{:.0}\" y=\"{:.0}\" width=\"{:.0}\" height=\"26\" rx=\"7\" fill=\"{fill}\" stroke=\"{stroke}\"/><text x=\"{:.0}\" y=\"{:.0}\">{}</text>",
            n.x,
            n.y - 13.0,
            n.w,
            n.x + 11.0,
            n.y + 4.0,
            esc(&label)
        ));
        if !root {
            out.push_str(&format!(
                "<text fill=\"#6b7280\" x=\"{:.0}\" y=\"{:.0}\" text-anchor=\"end\">{count}</text>",
                n.x + n.w - 9.0,
                n.y + 4.0
            ));
        }
        out.push_str("</g>\n");
    }
    out.push_str("</svg>\n");
    let max = endpoints.iter().map(|e| e.calls).max().unwrap_or(0).max(1) as f32;
    let bar_x = WIDTH - 200.0;
    for r in &lay.rows {
        // Every branch is open, so a folded summary row never appears.
        let RowKind::Leaf { leaf, prefix_chars } = r.kind else {
            continue;
        };
        let (ep, badge) = (&endpoints[leaf], badges[leaf]);
        let x = lay.leaf_x;
        // Offsets inside the row, in percent of the row's width.
        let of_row = |v: f32| pct(v, WIDTH - x);
        let split = ep
            .path
            .char_indices()
            .nth(prefix_chars)
            .map_or(ep.path.len(), |(i, _)| i);
        let (prefix, rest) = ep.path.split_at(split);
        let held = lang.t("status.held");
        let codes = ep.statuses.iter().take(3);
        let codes: Vec<String> = codes.map(|code| status_text(*code, held)).collect();
        let code_color = if ep.statuses.iter().any(|s| *s >= 400) {
            "#e5484d"
        } else {
            "#4a8fff"
        };
        let color = method_color(&ep.method);
        // The pieces and the rows sit apart with no-break spaces: Servo drops plain
        // spaces and line breaks between positioned boxes from a copy.
        // Only the method is a link: releasing a drag over the path then selects it
        // instead of jumping away.
        out.push_str(&format!(
            "<div class=\"row\" style=\"left:{};top:{};width:{}\">\
             <a class=\"m\" href=\"#ep-{leaf}\" style=\"color:{color}\">{}</a>&nbsp;\
             <span class=\"p\" style=\"left:{};max-width:{}\" title=\"{}\"><span class=\"pre\">{}</span>{}</span>",
            pct(x, WIDTH),
            pct(r.y, h),
            pct(WIDTH - x, WIDTH),
            esc(&ep.method),
            of_row(56.0),
            of_row(PATH_CHARS as f32 * CHAR_W),
            esc(&ep.path),
            esc(prefix),
            esc(rest),
        ));
        if badge.issues > 0 {
            out.push_str(&format!(
                "&nbsp;<span class=\"issues\" style=\"right:{}\">{}</span>",
                of_row(WIDTH - bar_x + 8.0),
                count(lang, badge.issues, ["report.finding", "report.findings"])
            ));
        }
        out.push_str(&format!(
            "<span class=\"bar\" style=\"left:{};width:{};background:{color}\"></span>&nbsp;\
             <span class=\"n\" style=\"right:{}\">{}</span>&nbsp;\
             <span class=\"codes\" style=\"right:{};color:{code_color}\">{}</span>&nbsp;</div>\n",
            of_row(bar_x - x),
            of_row((BAR_W * ep.calls as f32 / max).max(2.0)),
            of_row(116.0),
            ep.calls,
            of_row(12.0),
            codes.join(" "),
        ));
    }
    out.push_str("</div>\n");
}

/// `part` as a percentage of `whole`, for a CSS length.
fn pct(part: f32, whole: f32) -> String {
    format!("{:.3}%", 100.0 * part / whole)
}

/// The first `max` characters, ending in an ellipsis when cut.
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}
