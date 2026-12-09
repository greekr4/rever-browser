//! The API map as inline SVG, on the coordinates the app's tree map uses.
//! Colors, widths and the font are attributes: Servo ignores `fill`, `stroke` and
//! `font-family` from CSS on SVG.

use std::collections::HashMap;

use rever_ui_apimap::tree_layout::{Leaf, NodeKind, RowKind, curve, layout};

use crate::{Badge, EndpointRow, esc, method_color};

const WIDTH: f32 = 1100.0;
/// `layout` opens every branch once each endpoint has this much height.
const ROW: f32 = 28.0;
const PAD: f32 = 16.0;
const CHAR_W: f32 = 7.22;
const PATH_CHARS: usize = 32;
const BAR_W: f32 = 48.0;

pub(crate) fn map(out: &mut String, root: &str, endpoints: &[EndpointRow], badges: &[Badge]) {
    let leaves: Vec<Leaf> = endpoints
        .iter()
        .enumerate()
        .map(|(id, e)| Leaf {
            id,
            host: e.host.clone(),
            method: e.method.clone(),
            path: e.path.clone(),
            count: e.calls,
            statuses: e.statuses.clone(),
        })
        .collect();
    let height = PAD + ROW * leaves.len().max(1) as f32;
    let lay = layout(&leaves, root, &HashMap::new(), WIDTH, height);
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" font-family=\"Menlo, Consolas, monospace\" font-size=\"12\" viewBox=\"0 0 {WIDTH} {:.0}\" role=\"img\" aria-label=\"API map of {}\">\n",
        lay.content_height,
        esc(root)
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
    let max = endpoints.iter().map(|e| e.calls).max().unwrap_or(0).max(1) as f32;
    let bar_x = WIDTH - 200.0;
    for r in &lay.rows {
        // Every branch is open, so a folded summary row never appears.
        let RowKind::Leaf { leaf, prefix_chars } = r.kind else {
            continue;
        };
        let (ep, badge) = (&endpoints[leaf], badges[leaf]);
        let (x, y) = (lay.leaf_x, r.y + 4.0);
        let split = ep
            .path
            .char_indices()
            .nth(prefix_chars)
            .map_or(ep.path.len(), |(i, _)| i);
        let (prefix, rest) = ep.path.split_at(split);
        let rest = clip(rest, PATH_CHARS.saturating_sub(prefix_chars));
        let codes: Vec<String> = ep.statuses.iter().take(3).map(u16::to_string).collect();
        let code_fill = if ep.statuses.iter().any(|s| *s >= 400) {
            "#e5484d"
        } else {
            "#4a8fff"
        };
        out.push_str(&format!(
            "<a class=\"row\" href=\"#ep-{leaf}\"><title>{} {}</title>\
             <text fill=\"{}\" font-weight=\"700\" x=\"{x:.0}\" y=\"{y:.0}\">{}</text>\
             <text x=\"{:.0}\" y=\"{y:.0}\"><tspan fill=\"#9aa1ab\">{}</tspan><tspan class=\"path\" fill=\"#1c1c1e\">{}</tspan></text>\
             <rect x=\"{bar_x:.0}\" y=\"{:.0}\" width=\"{:.0}\" height=\"12\" rx=\"3\" fill=\"{}\"/>\
             <text fill=\"#6b7280\" x=\"{:.0}\" y=\"{y:.0}\" text-anchor=\"end\">{}</text>\
             <text fill=\"{code_fill}\" x=\"{:.0}\" y=\"{y:.0}\" text-anchor=\"end\">{}</text>",
            esc(&ep.method),
            esc(&ep.path),
            method_color(&ep.method),
            esc(&ep.method),
            x + 56.0,
            esc(prefix),
            esc(&rest),
            r.y - 6.0,
            (BAR_W * ep.calls as f32 / max).max(2.0),
            method_color(&ep.method),
            WIDTH - 116.0,
            ep.calls,
            WIDTH - 12.0,
            codes.join(" "),
        ));
        if badge.issues > 0 {
            let word = if badge.issues == 1 {
                "finding"
            } else {
                "findings"
            };
            out.push_str(&format!(
                "<text fill=\"#c81e1e\" font-weight=\"700\" x=\"{:.0}\" y=\"{y:.0}\" text-anchor=\"end\">{} {word}</text>",
                bar_x - 8.0,
                badge.issues
            ));
        }
        out.push_str("</a>\n");
    }
    out.push_str("</svg>\n");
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
