//! Pure layout for the API map Flow view: host slab, endpoint rows and status slab joined by ribbons.

#[derive(Debug, Clone, PartialEq)]
pub struct Leaf {
    pub id: usize,
    /// "host:port"
    pub host: String,
    pub method: String,
    pub path: String,
    /// what its calls do, where the address takes many operations
    pub operation: String,
    pub count: usize,
    /// calls per status code
    pub status_counts: Vec<(u16, usize)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostNode {
    pub key: String,
    pub label: String,
    pub x: f32,
    /// top
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub calls: usize,
    pub endpoints: usize,
    /// hosts folded into this one "N more hosts" slab, 0 for a real host
    pub folded: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub key: String,
    /// one Leaf.id, or several for a folded "N more" row
    pub leaves: Vec<usize>,
    pub more: bool,
    /// index into hosts
    pub host: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub calls: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StatusNode {
    pub key: String,
    /// a code, or 200/300/400/500 when classes are folded
    pub code: u16,
    pub class_only: bool,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub calls: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    HostToRow,
    RowToStatus,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ribbon {
    pub stage: Stage,
    /// x, top y, bottom y
    pub from: (f32, f32, f32),
    pub to: (f32, f32, f32),
    pub calls: usize,
    pub host: usize,
    pub row: usize,
    /// index into statuses for RowToStatus
    pub status: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FlowLayout {
    /// px per call
    pub k: f32,
    /// room for a 20px column header
    pub header: bool,
    pub hosts: Vec<HostNode>,
    pub rows: Vec<Row>,
    pub statuses: Vec<StatusNode>,
    pub ribbons: Vec<Ribbon>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hover {
    Host(usize),
    Row(usize),
    Status(usize),
}

const HEADER: f32 = 20.0;
const PAD: f32 = 12.0;
const HOST_W: f32 = 170.0;
const ROWS_W: f32 = 430.0;
const ROWS_MIN_W: f32 = 260.0;
const STATUS_W: f32 = 74.0;
const GAP_IN: f32 = 120.0;
const GAP_OUT: f32 = 110.0;
const GAP_MIN: f32 = 40.0;
const ROW_MIN: f32 = 16.0;
const HOST_MIN: f32 = 22.0;
const STATUS_MIN: f32 = 20.0;
const ROW_GAP: f32 = 6.0;
const NODE_GAP: f32 = 4.0;
const CLASS_GAP: f32 = 10.0;
const MAX_ROW: f32 = 56.0;
const EPS: f32 = 0.01;
const MORE_HOSTS_KEY: &str = "h:*";

/// x of the row column, its width, and x of the status column.
fn columns(width: f32) -> (f32, f32, f32) {
    let inner = width - 2.0 * PAD - HOST_W - STATUS_W;
    let rows_w = if width >= 1020.0 {
        ROWS_W + (width - 1020.0) / 2.0
    } else {
        (inner - 2.0 * GAP_MIN).clamp(ROWS_MIN_W, ROWS_W)
    };
    let gaps = (inner - rows_w).max(0.0);
    // 120 and 110 only add up at 928 wide, so the gaps share whatever is left in that ratio
    let gap_in = gaps * GAP_IN / (GAP_IN + GAP_OUT);
    let rows_x = PAD + HOST_W + gap_in;
    (rows_x, rows_w, rows_x + rows_w + gaps - gap_in)
}

fn row_budget(flow_h: f32, slabs: usize) -> usize {
    // 15% stays free so busy rows can grow thicker than one text line
    let b = ((flow_h - ROW_GAP * (slabs as f32 - 1.0)) * 0.85 / ROW_MIN).floor();
    (b.max(0.0) as usize).max(slabs)
}

// a status recorded before its count still needs room on both sides of the row
fn calls_of(l: &Leaf) -> usize {
    l.count.max(l.status_counts.iter().map(|s| s.1).sum())
}

fn bump<K: PartialEq>(list: &mut Vec<(K, usize)>, key: K, n: usize) {
    match list.iter_mut().find(|e| e.0 == key) {
        Some(e) => e.1 += n,
        None => list.push((key, n)),
    }
}

fn column_h(min: f32, k: f32, calls: impl Iterator<Item = usize>) -> f32 {
    calls.map(|c| min.max(k * c as f32)).sum()
}

/// The class of `code`. One below 100 is no code of a site and stays by itself.
pub(crate) fn class_of(code: u16) -> u16 {
    if code < 100 { code } else { code / 100 * 100 }
}

/// Gap above each status node: 4px inside a class, `class_gap` where the class changes.
fn status_gaps(nodes: &[(u16, usize)], class_gap: f32) -> Vec<f32> {
    (0..nodes.len())
        .map(|i| match i {
            0 => 0.0,
            _ if class_of(nodes[i].0) != class_of(nodes[i - 1].0) => class_gap,
            _ => NODE_GAP,
        })
        .collect()
}

pub fn layout(leaves: &[Leaf], width: f32, height: f32) -> FlowLayout {
    let header = height >= 200.0;
    let top = if header { HEADER } else { 0.0 } + 4.0;
    let bottom = height - 6.0;
    let flow_h = bottom - top;
    let mut live: Vec<&Leaf> = leaves.iter().filter(|l| calls_of(l) > 0).collect();
    if live.is_empty() {
        return FlowLayout {
            header,
            ..Default::default()
        };
    }
    live.sort_by(|a, b| calls_of(b).cmp(&calls_of(a)).then(a.id.cmp(&b.id)));

    let mut host_calls: Vec<(&str, usize)> = Vec::new();
    for l in &live {
        bump(&mut host_calls, l.host.as_str(), calls_of(l));
    }
    host_calls.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    // hosts that cannot get a 22px slab of their own share the last one
    let max_slabs = ((flow_h + NODE_GAP) / (HOST_MIN + NODE_GAP))
        .floor()
        .max(1.0) as usize;
    let slabs = host_calls.len().min(max_slabs);
    let folded_hosts = if host_calls.len() > slabs {
        host_calls.len() - slabs + 1
    } else {
        0
    };
    let more_slab = (folded_hosts > 0).then_some(slabs - 1);
    let mut groups: Vec<Vec<(usize, &Leaf)>> = vec![Vec::new(); slabs];
    for (rank, l) in live.iter().enumerate() {
        let slab = host_calls
            .iter()
            .position(|h| h.0 == l.host)
            .unwrap_or(0)
            .min(slabs - 1);
        groups[slab].push((rank, l));
    }
    let mut hosts: Vec<HostNode> = groups
        .iter()
        .enumerate()
        .map(|(g, list)| {
            let folded = if more_slab == Some(g) {
                folded_hosts
            } else {
                0
            };
            let (key, label) = match folded {
                0 => (
                    format!("h:{}", host_calls[g].0),
                    host_calls[g].0.to_string(),
                ),
                n => (MORE_HOSTS_KEY.to_string(), format!("{n}+ hosts")),
            };
            let calls = list.iter().map(|(_, l)| calls_of(l)).sum();
            HostNode {
                key,
                label,
                x: PAD,
                y: 0.0,
                w: HOST_W,
                h: 0.0,
                calls,
                endpoints: list.len(),
                folded,
            }
        })
        .collect();

    let mut codes: Vec<(u16, usize)> = Vec::new();
    for l in &live {
        for &(code, n) in l.status_counts.iter().filter(|s| s.1 > 0) {
            bump(&mut codes, code, n);
        }
    }
    codes.sort_unstable();
    let fits_min = |nodes: &[(u16, usize)], gaps: &[f32]| {
        nodes.len() as f32 * STATUS_MIN + gaps.iter().sum::<f32>() <= flow_h + EPS
    };
    let mut nodes = codes.clone();
    let mut gaps = status_gaps(&nodes, CLASS_GAP);
    let class_only = !fits_min(&nodes, &gaps);
    if class_only {
        let mut classes = Vec::new();
        for &(code, n) in &codes {
            bump(&mut classes, class_of(code), n);
        }
        nodes = classes;
        gaps = status_gaps(&nodes, CLASS_GAP);
        if !fits_min(&nodes, &gaps) {
            gaps = status_gaps(&nodes, NODE_GAP);
        }
    }
    let status_of = |code: u16| {
        let code = if class_only { class_of(code) } else { code };
        nodes.iter().position(|n| n.0 == code)
    };

    // how many of each host's busiest leaves get a row: the largest cut whose rows fit the budget
    let keep_for = |cut: usize| -> Vec<usize> {
        groups
            .iter()
            .enumerate()
            .map(|(g, list)| {
                if more_slab == Some(g) {
                    return 0;
                }
                let kept = list.partition_point(|(rank, _)| *rank < cut);
                // a fold of one is the same single line as the row itself
                if list.len() - kept == 1 {
                    list.len()
                } else {
                    kept
                }
            })
            .collect()
    };
    let rows_for = |keep: &[usize]| -> usize {
        keep.iter()
            .zip(&groups)
            .map(|(&k, list)| k + usize::from(k < list.len()))
            .sum()
    };
    let budget = row_budget(flow_h, slabs);
    let keep = (0..=live.len())
        .rev()
        .map(keep_for)
        .find(|keep| rows_for(keep) <= budget)
        .unwrap_or_else(|| keep_for(0));

    let (rows_x, rows_w, status_x) = columns(width);
    let mut rows: Vec<Row> = Vec::new();
    let mut flows: Vec<Vec<(usize, usize)>> = Vec::new();
    for (g, list) in groups.iter().enumerate() {
        let (shown, rest) = list.split_at(keep[g]);
        let mut chunks: Vec<(&[(usize, &Leaf)], bool)> =
            shown.chunks(1).map(|c| (c, false)).collect();
        if !rest.is_empty() {
            chunks.push((rest, true));
        }
        for (chunk, more) in chunks {
            let key = match (more, chunk[0].1) {
                (true, _) => format!("m:{}", hosts[g].key),
                (false, l) if l.operation.is_empty() => {
                    format!("r:{} {}{}", l.method, l.host, l.path)
                }
                (false, l) => {
                    format!("r:{} {}{} {}", l.method, l.host, l.path, l.operation)
                }
            };
            let mut flow = Vec::new();
            for (_, l) in chunk {
                for &(code, n) in l.status_counts.iter().filter(|s| s.1 > 0) {
                    if let Some(s) = status_of(code) {
                        bump(&mut flow, s, n);
                    }
                }
            }
            flow.sort_unstable();
            flows.push(flow);
            rows.push(Row {
                key,
                leaves: chunk.iter().map(|(_, l)| l.id).collect(),
                more,
                host: g,
                x: rows_x,
                y: 0.0,
                w: rows_w,
                h: 0.0,
                calls: chunk.iter().map(|(_, l)| calls_of(l)).sum(),
            });
        }
    }

    let slab_gaps = (slabs - 1) as f32;
    let status_gap: f32 = gaps.iter().sum();
    let fits = |k: f32| {
        column_h(ROW_MIN, k, rows.iter().map(|r| r.calls)) + ROW_GAP * slab_gaps <= flow_h + EPS
            && column_h(HOST_MIN, k, hosts.iter().map(|h| h.calls)) + NODE_GAP * slab_gaps
                <= flow_h + EPS
            && column_h(STATUS_MIN, k, nodes.iter().map(|n| n.1)) + status_gap <= flow_h + EPS
    };
    let k_max = MAX_ROW / rows.iter().map(|r| r.calls).max().unwrap_or(1).max(1) as f32;
    let k = if fits(k_max) {
        k_max
    } else {
        let (mut lo, mut hi) = (0.0, k_max);
        for _ in 0..30 {
            let mid = (lo + hi) / 2.0;
            if fits(mid) { lo = mid } else { hi = mid }
        }
        lo
    };
    let size = |min: f32, calls: usize| min.max(k * calls as f32);

    let mut y = 0.0;
    for i in 0..rows.len() {
        if i > 0 && rows[i].host != rows[i - 1].host {
            y += ROW_GAP;
        }
        rows[i].h = size(ROW_MIN, rows[i].calls);
        rows[i].y = y;
        y += rows[i].h;
    }
    let offset = top + ((flow_h - y) / 2.0).max(0.0);
    for r in &mut rows {
        r.y += offset;
    }

    for (g, h) in hosts.iter_mut().enumerate() {
        h.h = size(HOST_MIN, h.calls);
        let first = rows.iter().position(|r| r.host == g).unwrap_or(0);
        let last = rows.iter().rposition(|r| r.host == g).unwrap_or(0);
        h.y = (rows[first].y + rows[last].y + rows[last].h - h.h) / 2.0;
    }
    let mut floor = top;
    for h in hosts.iter_mut() {
        h.y = h.y.max(floor);
        floor = h.y + h.h + NODE_GAP;
    }
    let mut ceil = bottom;
    for h in hosts.iter_mut().rev() {
        h.y = h.y.min(ceil - h.h);
        ceil = h.y - NODE_GAP;
    }

    let stack: f32 = column_h(STATUS_MIN, k, nodes.iter().map(|n| n.1)) + status_gap;
    let mut y = top + ((flow_h - stack) / 2.0).max(0.0);
    let statuses: Vec<StatusNode> = nodes
        .iter()
        .zip(&gaps)
        .map(|(&(code, calls), gap)| {
            y += gap;
            let key = match code {
                100.. if class_only => format!("s:{}xx", code / 100),
                _ => format!("s:{code}"),
            };
            let node = StatusNode {
                key,
                code,
                class_only,
                x: status_x,
                y,
                w: STATUS_W,
                h: size(STATUS_MIN, calls),
                calls,
            };
            y += node.h;
            node
        })
        .collect();

    // every edge stacks its bands in the y order of the far end, which is index order here
    let band = |calls: usize| k * calls as f32;
    let mut ribbons = Vec::new();
    let mut host_edge: Vec<f32> = hosts
        .iter()
        .map(|h| h.y + (h.h - band(h.calls)) / 2.0)
        .collect();
    for (r, row) in rows.iter().enumerate() {
        let (h, t) = (&hosts[row.host], band(row.calls));
        let (y0, y1) = (host_edge[row.host], row.y + (row.h - t) / 2.0);
        host_edge[row.host] += t;
        ribbons.push(Ribbon {
            stage: Stage::HostToRow,
            from: (h.x + h.w, y0, y0 + t),
            to: (row.x, y1, y1 + t),
            calls: row.calls,
            host: row.host,
            row: r,
            status: None,
        });
    }
    let mut status_edge: Vec<f32> = statuses
        .iter()
        .map(|s| s.y + (s.h - band(s.calls)) / 2.0)
        .collect();
    for (r, row) in rows.iter().enumerate() {
        let mut y0 = row.y + (row.h - band(flows[r].iter().map(|f| f.1).sum())) / 2.0;
        for &(s, calls) in &flows[r] {
            let (t, y1) = (band(calls), status_edge[s]);
            status_edge[s] += t;
            ribbons.push(Ribbon {
                stage: Stage::RowToStatus,
                from: (row.x + row.w, y0, y0 + t),
                to: (statuses[s].x, y1, y1 + t),
                calls,
                host: row.host,
                row: r,
                status: Some(s),
            });
            y0 += t;
        }
    }

    FlowLayout {
        k,
        header,
        hosts,
        rows,
        statuses,
        ribbons,
    }
}

/// One cubic per ribbon the call rides, through the band centres with control points at the mid x.
pub fn particle_path(
    layout: &FlowLayout,
    leaf: usize,
    status: Option<u16>,
) -> Vec<[(f32, f32); 4]> {
    let Some(row) = layout.rows.iter().position(|r| r.leaves.contains(&leaf)) else {
        return Vec::new();
    };
    let curve = |r: &Ribbon| {
        let (a, b) = (
            (r.from.0, (r.from.1 + r.from.2) / 2.0),
            (r.to.0, (r.to.1 + r.to.2) / 2.0),
        );
        let mid = (a.0 + b.0) / 2.0;
        [a, (mid, a.1), (mid, b.1), b]
    };
    let node = status.and_then(|code| {
        layout
            .statuses
            .iter()
            .position(|s| s.code == if s.class_only { class_of(code) } else { code })
    });
    let host = layout
        .ribbons
        .iter()
        .find(|r| r.stage == Stage::HostToRow && r.row == row);
    let out = node.and_then(|s| {
        layout
            .ribbons
            .iter()
            .find(|r| r.row == row && r.status == Some(s))
    });
    host.into_iter().chain(out).map(curve).collect()
}

/// Ribbon indices and node keys that carry flows through the hovered node.
pub fn related(layout: &FlowLayout, hover: &Hover) -> (Vec<usize>, Vec<String>) {
    let through = |r: &Ribbon| match *hover {
        Hover::Host(h) => r.host == h,
        Hover::Row(row) => r.row == row,
        Hover::Status(s) => {
            r.status == Some(s)
                || (r.stage == Stage::HostToRow
                    && layout
                        .ribbons
                        .iter()
                        .any(|o| o.row == r.row && o.status == Some(s)))
        }
    };
    let lit: Vec<usize> = (0..layout.ribbons.len())
        .filter(|&i| through(&layout.ribbons[i]))
        .collect();
    let hovered = match *hover {
        Hover::Host(h) => layout.hosts.get(h).map(|n| &n.key),
        Hover::Row(r) => layout.rows.get(r).map(|n| &n.key),
        Hover::Status(s) => layout.statuses.get(s).map(|n| &n.key),
    };
    let mut keys: Vec<String> = hovered.into_iter().cloned().collect();
    for r in lit.iter().map(|&i| &layout.ribbons[i]) {
        keys.push(layout.hosts[r.host].key.clone());
        keys.push(layout.rows[r.row].key.clone());
        keys.extend(r.status.map(|s| layout.statuses[s].key.clone()));
    }
    keys.sort_unstable();
    keys.dedup();
    (lit, keys)
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::HELD;

    use super::*;

    const COMBOS: [(usize, usize); 4] = [(3, 1), (24, 3), (30, 4), (120, 12)];
    const HEIGHTS: [f32; 4] = [128.0, 288.0, 528.0, 868.0];
    const WIDTHS: [f32; 3] = [640.0, 1020.0, 1400.0];

    fn leaf(
        id: usize,
        host: &str,
        path: &str,
        count: usize,
        status_counts: &[(u16, usize)],
    ) -> Leaf {
        Leaf {
            id,
            host: host.to_string(),
            method: "GET".to_string(),
            path: path.to_string(),
            operation: String::new(),
            count,
            status_counts: status_counts.to_vec(),
        }
    }

    /// Deterministic traffic whose status counts always add up to the call count.
    fn fixture(n: usize, hosts: usize) -> Vec<Leaf> {
        const SIDE: [u16; 8] = [201, 204, 301, 401, 403, 404, 500, 503];
        let mut seed = 0x2545_f491_u64;
        let mut next = move |m: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % m
        };
        (0..n)
            .map(|id| {
                let count = 1 + (next(160) / (1 + next(4))) as usize;
                let side = count / (2 + next(4) as usize);
                let mut statuses = vec![(200, count - side)];
                if side > 0 {
                    statuses.push((SIDE[next(8) as usize], side));
                }
                let host = format!("h{}.shop.test:443", next(hosts as u64));
                leaf(id, &host, &format!("/v1/e{id}"), count, &statuses)
            })
            .collect()
    }

    fn every_layout() -> Vec<(FlowLayout, f32)> {
        let mut all = Vec::new();
        for (n, hosts) in COMBOS {
            let leaves = fixture(n, hosts);
            for h in HEIGHTS {
                for w in WIDTHS {
                    all.push((layout(&leaves, w, h), h));
                }
            }
        }
        all
    }

    fn assert_stacked(spans: &[(f32, f32)], what: &str) {
        for pair in spans.windows(2) {
            assert!(
                pair[1].0 >= pair[0].0 + pair[0].1 - EPS,
                "{what} overlap: {pair:?}"
            );
        }
    }

    #[test]
    fn each_operation_of_an_address_has_a_row_key_of_its_own() {
        let ok = [(200, 1)];
        let mut leaves = vec![leaf(0, "h", "/gql", 1, &ok), leaf(1, "h", "/gql", 1, &ok)];
        leaves[1].operation = "Live".into();
        let keys = layout(&leaves, 1020.0, 288.0).rows.into_iter();
        let keys: Vec<String> = keys.map(|row| row.key).collect();
        assert_eq!(keys, ["r:GET h/gql", "r:GET h/gql Live"]);
    }

    #[test]
    fn rows_never_overlap_in_any_column() {
        for (l, height) in every_layout() {
            assert!(!l.rows.is_empty(), "no rows at {height}");
            assert_stacked(
                &l.hosts.iter().map(|n| (n.y, n.h)).collect::<Vec<_>>(),
                "host",
            );
            assert_stacked(
                &l.rows.iter().map(|n| (n.y, n.h)).collect::<Vec<_>>(),
                "row",
            );
            assert_stacked(
                &l.statuses.iter().map(|n| (n.y, n.h)).collect::<Vec<_>>(),
                "status",
            );
            for r in &l.rows {
                assert!(r.h >= ROW_MIN - EPS);
            }
        }
    }

    #[test]
    fn flow_area_is_never_exceeded() {
        for (l, height) in every_layout() {
            let top = if l.header { 24.0 } else { 4.0 };
            assert_eq!(l.header, height >= 200.0);
            let spans = l
                .hosts
                .iter()
                .map(|n| (n.y, n.h))
                .chain(l.rows.iter().map(|n| (n.y, n.h)));
            for (y, h) in spans.chain(l.statuses.iter().map(|n| (n.y, n.h))) {
                assert!(
                    y >= top - EPS && y + h <= height - 6.0 + EPS,
                    "{y} {h} outside {top}..{height}"
                );
            }
            let busiest = l.rows.iter().map(|r| r.calls).max().unwrap();
            assert!(l.k * busiest as f32 <= MAX_ROW + EPS);
        }
    }

    #[test]
    fn ribbons_in_equal_out_for_every_row() {
        for (l, _) in every_layout() {
            for (i, row) in l.rows.iter().enumerate() {
                let ins: Vec<&Ribbon> = l
                    .ribbons
                    .iter()
                    .filter(|r| r.stage == Stage::HostToRow && r.row == i)
                    .collect();
                let outs: Vec<&Ribbon> = l
                    .ribbons
                    .iter()
                    .filter(|r| r.stage == Stage::RowToStatus && r.row == i)
                    .collect();
                assert_eq!(ins.len(), 1);
                assert_eq!(ins[0].calls, row.calls);
                assert_eq!(outs.iter().map(|r| r.calls).sum::<usize>(), row.calls);
                let out_band: f32 = outs.iter().map(|r| r.from.2 - r.from.1).sum();
                assert!((ins[0].to.2 - ins[0].to.1 - out_band).abs() < EPS);
                assert!(ins[0].to.1 >= row.y - EPS && ins[0].to.2 <= row.y + row.h + EPS);
            }
        }
    }

    #[test]
    fn single_leftover_is_not_folded() {
        let leaves = vec![
            leaf(0, "a.test", "/a1", 100, &[(200, 100)]),
            leaf(1, "a.test", "/a2", 90, &[(200, 90)]),
            leaf(2, "a.test", "/a3", 80, &[(200, 80)]),
            leaf(3, "a.test", "/a4", 12, &[(200, 12)]),
            leaf(4, "a.test", "/a5", 10, &[(200, 10)]),
            leaf(5, "b.test", "/b1", 95, &[(200, 95)]),
            leaf(6, "b.test", "/b2", 5, &[(404, 5)]),
        ];
        assert_eq!(row_budget(130.0, 2), 6);
        let l = layout(&leaves, 1020.0, 140.0);
        let ids: Vec<(Vec<usize>, bool)> =
            l.rows.iter().map(|r| (r.leaves.clone(), r.more)).collect();
        assert_eq!(
            ids,
            vec![
                (vec![0], false),
                (vec![1], false),
                (vec![2], false),
                (vec![3, 4], true),
                (vec![5], false),
                (vec![6], false),
            ]
        );
        for h in HEIGHTS {
            for (n, hosts) in COMBOS {
                let l = layout(&fixture(n, hosts), 1020.0, h);
                assert!(l.rows.iter().all(|r| r.more == (r.leaves.len() > 1)));
            }
        }
    }

    #[test]
    fn folded_row_keeps_its_leaves() {
        let leaves = fixture(120, 3);
        let l = layout(&leaves, 1020.0, 288.0);
        let calls = |id: usize| calls_of(&leaves[id]);
        let mut seen: Vec<usize> = l.rows.iter().flat_map(|r| r.leaves.clone()).collect();
        seen.sort_unstable();
        assert_eq!(seen, (0..120).collect::<Vec<_>>());
        let folds: Vec<&Row> = l.rows.iter().filter(|r| r.more).collect();
        assert!(!folds.is_empty());
        for fold in folds {
            assert_eq!(
                fold.calls,
                fold.leaves.iter().map(|&id| calls(id)).sum::<usize>()
            );
            assert!(
                fold.leaves
                    .iter()
                    .all(|&id| leaves[id].host == l.hosts[fold.host].label)
            );
            let quietest_row = l
                .rows
                .iter()
                .filter(|r| r.host == fold.host && !r.more)
                .map(|r| r.calls)
                .min();
            let busiest_folded = fold.leaves.iter().map(|&id| calls(id)).max().unwrap();
            assert!(quietest_row.is_none_or(|q| q >= busiest_folded));
        }
    }

    #[test]
    fn statuses_fold_to_classes_when_tight() {
        let codes = [
            200, 201, 202, 204, 301, 302, 304, 400, 401, 403, 404, 500, 502, 503,
        ];
        let leaves: Vec<Leaf> = codes
            .iter()
            .enumerate()
            .map(|(i, &c)| leaf(i, "a.test", &format!("/{c}"), 3, &[(c, 3)]))
            .collect();
        let tight = layout(&leaves, 1020.0, 128.0);
        assert!(tight.statuses.iter().all(|s| s.class_only));
        assert_eq!(
            tight.statuses.iter().map(|s| s.code).collect::<Vec<_>>(),
            vec![200, 300, 400, 500]
        );
        assert_eq!(tight.statuses[2].key, "s:4xx");
        assert_eq!(tight.statuses[2].calls, 12);
        // A held call and one that failed are no `0xx` together.
        let mut other = leaves.clone();
        other.extend([0, HELD].map(|c| leaf(c.into(), "a.test", &format!("/{c}"), 1, &[(c, 1)])));
        let keys = layout(&other, 1020.0, 128.0).statuses;
        let keys: Vec<_> = keys.into_iter().take(3).map(|s| (s.key, s.calls)).collect();
        assert_eq!(
            keys,
            [("s:0", 1), ("s:1", 1), ("s:2xx", 12)].map(|(k, n)| (k.to_owned(), n))
        );
        let roomy = layout(&leaves, 1020.0, 868.0);
        assert!(roomy.statuses.iter().all(|s| !s.class_only));
        assert_eq!(roomy.statuses.len(), codes.len());
    }

    #[test]
    fn particle_path_starts_at_host_and_ends_at_status() {
        let leaves = vec![
            leaf(1, "api.test", "/a", 10, &[(200, 7), (404, 3)]),
            leaf(2, "api.test", "/b", 4, &[(200, 4)]),
            leaf(3, "cdn.test", "/c", 2, &[(500, 2)]),
        ];
        let l = layout(&leaves, 1020.0, 288.0);
        let path = particle_path(&l, 1, Some(404));
        assert_eq!(path.len(), 2);
        let (host, row) = (&l.hosts[0], &l.rows[0]);
        let status = l.statuses.iter().find(|s| s.code == 404).unwrap();
        let (start, end) = (path[0][0], path[1][3]);
        assert_eq!(start.0, host.x + host.w);
        assert!(start.1 > host.y && start.1 < host.y + host.h);
        assert_eq!(path[0][3].0, row.x);
        assert_eq!(path[1][0].0, row.x + row.w);
        assert_eq!(end.0, status.x);
        assert!(end.1 > status.y && end.1 < status.y + status.h);
        assert_eq!(particle_path(&l, 1, None).len(), 1);
        assert_eq!(particle_path(&l, 1, Some(503)).len(), 1);
        assert_eq!(particle_path(&l, 2, Some(404)).len(), 1);
        assert!(particle_path(&l, 99, Some(200)).is_empty());
    }

    #[test]
    fn related_lights_only_flows_through_the_hovered_status() {
        let l = layout(&fixture(24, 3), 1020.0, 288.0);
        let s = l.statuses.iter().position(|n| n.code >= 400).unwrap();
        let (lit, keys) = related(&l, &Hover::Status(s));
        let reaching: Vec<usize> = (0..l.rows.len())
            .filter(|&r| l.ribbons.iter().any(|x| x.row == r && x.status == Some(s)))
            .collect();
        assert!(!reaching.is_empty());
        for (i, r) in l.ribbons.iter().enumerate() {
            let expected = match r.stage {
                Stage::RowToStatus => r.status == Some(s),
                Stage::HostToRow => reaching.contains(&r.row),
            };
            assert_eq!(lit.contains(&i), expected, "ribbon {i}");
        }
        for (i, node) in l.statuses.iter().enumerate() {
            assert_eq!(keys.contains(&node.key), i == s);
        }
        for r in &reaching {
            assert!(keys.contains(&l.rows[*r].key));
        }
        let (row_lit, _) = related(&l, &Hover::Row(0));
        assert!(row_lit.iter().all(|&i| l.ribbons[i].row == 0));
    }

    #[test]
    fn columns_fill_the_width_between_margins() {
        let leaves = fixture(24, 3);
        for (w, rows_w) in [(1020.0, 430.0), (1400.0, 620.0)] {
            let l = layout(&leaves, w, 288.0);
            assert_eq!(l.hosts[0].x, PAD);
            assert_eq!(l.rows[0].w, rows_w);
            let s = &l.statuses[0];
            assert!((s.x + s.w - (w - PAD)).abs() < EPS);
        }
        let narrow = layout(&leaves, 640.0, 288.0);
        assert!(narrow.rows[0].w >= ROWS_MIN_W && narrow.rows[0].w < ROWS_W);
        assert!((narrow.statuses[0].x + STATUS_W - (640.0 - PAD)).abs() < EPS);
    }

    #[test]
    fn few_endpoints_cap_at_56px_and_sit_centred() {
        let l = layout(&fixture(3, 1), 1020.0, 868.0);
        assert!((l.rows.iter().map(|r| r.h).fold(0.0, f32::max) - MAX_ROW).abs() < EPS);
        let (first, last) = (&l.rows[0], &l.rows[l.rows.len() - 1]);
        assert!(((first.y - 24.0) - (862.0 - last.y - last.h)).abs() < EPS);
        assert!(layout(&[], 1020.0, 288.0).rows.is_empty());
    }
}
