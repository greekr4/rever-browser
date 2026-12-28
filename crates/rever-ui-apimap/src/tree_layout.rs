//! Tidy tree layout for the API map: site > host > path branches > endpoint rows.

use std::collections::HashMap;

const CHAR_W: f32 = 7.22;
const PILL_PAD: f32 = 22.0;
const PAD_Y: f32 = 8.0;
const ROW_MIN: f32 = 20.0;
const ROW_MAX: f32 = 28.0;
const BASE_W: f32 = 1020.0;
const COL_X: [f32; 4] = [12.0, 128.0, 320.0, 436.0];
const COL_CAP: [f32; 4] = [108.0, 170.0, 96.0, 112.0];
const METHOD_ORDER: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

#[derive(Clone, Debug, PartialEq)]
pub struct Leaf {
    pub id: usize,
    pub host: String,
    pub method: String,
    pub path: String,
    /// What its calls do, where the address takes many operations.
    pub operation: String,
    /// The endpoint it belongs to: its operations are leaves of their own.
    pub endpoint: usize,
    pub count: usize,
    pub statuses: Vec<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Root,
    Host,
    Branch,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub key: String,
    pub kind: NodeKind,
    pub label: String,
    /// Left edge of the pill.
    pub x: f32,
    /// Centre of the pill.
    pub y: f32,
    pub w: f32,
    /// The endpoints under it, or the operations when the branch is the address of one.
    pub endpoints: usize,
    pub calls: usize,
    pub folded: bool,
    /// 0 root, 1 host, 2 first segment, 3 second segment.
    pub column: usize,
    /// Index of the parent in `TreeLayout::nodes`.
    pub parent: Option<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Leaf {
        leaf: usize,
        prefix_chars: usize,
    },
    Summary {
        node: String,
        leaves: Vec<usize>,
        methods: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub y: f32,
    pub kind: RowKind,
    pub calls: usize,
    pub statuses: Vec<u16>,
    /// Index in `TreeLayout::nodes` of the pill this row hangs from.
    pub owner: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub from: (f32, f32),
    pub to: (f32, f32),
    pub width: f32,
    pub dashed: bool,
    pub to_node: Option<String>,
    pub to_row: Option<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TreeLayout {
    pub row_height: f32,
    pub content_height: f32,
    pub leaf_x: f32,
    /// Width of the leaf column (width minus 12 minus `leaf_x`).
    pub leaf_w: f32,
    pub nodes: Vec<Node>,
    pub rows: Vec<Row>,
    pub links: Vec<Link>,
}

#[derive(Clone, Copy)]
enum Child {
    Node(usize),
    Leaf(usize),
}

struct TNode {
    key: String,
    kind: NodeKind,
    label: String,
    path: String,
    plen: usize,
    column: usize,
    parent: usize,
    children: Vec<Child>,
    leaves: Vec<usize>,
    calls: usize,
}

fn tnode(
    key: String,
    kind: NodeKind,
    label: String,
    path: String,
    plen: usize,
    column: usize,
    parent: usize,
) -> TNode {
    TNode {
        key,
        kind,
        label,
        path,
        plen,
        column,
        parent,
        children: Vec::new(),
        leaves: Vec::new(),
        calls: 0,
    }
}

fn method_rank(m: &str) -> usize {
    METHOD_ORDER
        .iter()
        .position(|o| o.eq_ignore_ascii_case(m))
        .unwrap_or(METHOD_ORDER.len())
}

#[derive(Default)]
struct Placed {
    nodes: Vec<Node>,
    spans: Vec<Option<(usize, usize)>>,
    rows: Vec<Row>,
}

struct Tree<'a> {
    leaves: &'a [Leaf],
    segs: Vec<Vec<&'a str>>,
    max_seg: usize,
    nodes: Vec<TNode>,
}

impl<'a> Tree<'a> {
    fn build(leaves: &'a [Leaf], root_label: &str, max_seg: usize) -> Self {
        let segs = leaves
            .iter()
            .map(|l| l.path.split('/').filter(|s| !s.is_empty()).collect())
            .collect();
        let root = tnode(
            "root".into(),
            NodeKind::Root,
            root_label.into(),
            String::new(),
            0,
            0,
            0,
        );
        let mut tree = Tree {
            leaves,
            segs,
            max_seg,
            nodes: vec![root],
        };
        let mut by_host: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, l) in leaves.iter().enumerate() {
            by_host.entry(l.host.as_str()).or_default().push(i);
        }
        let mut hosts: Vec<_> = by_host.into_iter().collect();
        hosts.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
        for (host, list) in hosts {
            let at = tree.nodes.len();
            tree.nodes.push(tnode(
                format!("h:{host}"),
                NodeKind::Host,
                host.into(),
                String::new(),
                0,
                1,
                0,
            ));
            tree.nodes[0].children.push(Child::Node(at));
            tree.grow(at, host, list);
        }
        tree.collect(0);
        tree
    }

    fn grow(&mut self, at: usize, host: &str, list: Vec<usize>) {
        let (plen, depth) = (self.nodes[at].plen, self.nodes[at].column - 1);
        let mut children = Vec::new();
        let mut buckets: Vec<(&'a str, Vec<usize>)> = Vec::new();
        for i in list {
            let s = &self.segs[i];
            if s.len() == plen || depth >= self.max_seg {
                children.push(Child::Leaf(i));
                continue;
            }
            match buckets.iter_mut().find(|(k, _)| *k == s[plen]) {
                Some((_, b)) => b.push(i),
                None => buckets.push((s[plen], vec![i])),
            }
        }
        for (_, b) in buckets {
            // a branch needs two endpoints under it, else its one endpoint hangs from the parent
            if b.len() < 2 {
                children.push(Child::Leaf(b[0]));
                continue;
            }
            let first = &self.segs[b[0]];
            let mut n = plen + 1;
            while first.len() > n && b.iter().all(|&i| self.segs[i].get(n) == Some(&first[n])) {
                n += 1;
            }
            let path = format!("/{}", first[..n].join("/"));
            let label = format!("/{}", first[plen..n].join("/"));
            let child = self.nodes.len();
            self.nodes.push(tnode(
                format!("b:{host}{path}"),
                NodeKind::Branch,
                label,
                path,
                n,
                depth + 2,
                at,
            ));
            self.grow(child, host, b);
            children.push(Child::Node(child));
        }
        children.sort_by_cached_key(|c| match *c {
            Child::Node(n) => (self.nodes[n].path.clone(), 0, String::new(), String::new()),
            Child::Leaf(i) => {
                let l = &self.leaves[i];
                (
                    l.path.clone(),
                    1 + method_rank(&l.method),
                    l.method.clone(),
                    l.operation.clone(),
                )
            }
        });
        self.nodes[at].children = children;
    }

    fn collect(&mut self, at: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for c in self.nodes[at].children.clone() {
            match c {
                Child::Leaf(i) => out.push(i),
                Child::Node(n) => out.extend(self.collect(n)),
            }
        }
        self.nodes[at].calls = out.iter().map(|&i| self.leaves[i].count).sum();
        self.nodes[at].leaves = out.clone();
        out
    }

    fn rows(&self, at: usize, open: &[bool]) -> usize {
        if !open[at] {
            return 1;
        }
        let kids = &self.nodes[at].children;
        kids.iter()
            .map(|c| {
                if let Child::Node(n) = *c {
                    self.rows(n, open)
                } else {
                    1
                }
            })
            .sum()
    }

    fn fit(&self, overrides: &HashMap<String, bool>, cap: usize) -> Vec<bool> {
        let said = |n: usize| overrides.get(&self.nodes[n].key).copied();
        let mut open = vec![false; self.nodes.len()];
        open[0] = true;
        for n in 1..self.nodes.len() {
            if said(n) != Some(true) {
                continue;
            }
            let chain: Vec<usize> =
                std::iter::successors(Some(n), |&a| (a != 0).then(|| self.nodes[a].parent))
                    .collect();
            // a user fold higher up wins over a user open below it
            if chain.iter().any(|&a| a != 0 && said(a) == Some(false)) {
                continue;
            }
            for a in chain {
                open[a] = true;
            }
        }
        let mut rows = self.rows(0, &open);
        let mut tried = vec![false; self.nodes.len()];
        while let Some(n) = (1..self.nodes.len())
            .filter(|&n| {
                !open[n] && !tried[n] && open[self.nodes[n].parent] && said(n) != Some(false)
            })
            .max_by(|&a, &b| {
                self.nodes[a]
                    .calls
                    .cmp(&self.nodes[b].calls)
                    .then_with(|| self.nodes[b].key.cmp(&self.nodes[a].key))
            })
        {
            tried[n] = true;
            let delta = self.nodes[n].children.len().saturating_sub(1);
            if delta == 0 || rows + delta <= cap {
                open[n] = true;
                rows += delta;
            }
        }
        open
    }

    fn statuses(&self, idx: &[usize]) -> Vec<u16> {
        let mut out: Vec<u16> = idx
            .iter()
            .flat_map(|&i| self.leaves[i].statuses.iter().copied())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn place(
        &self,
        at: usize,
        parent: Option<usize>,
        open: &[bool],
        cols: &[f32; 4],
        out: &mut Placed,
    ) -> Option<(usize, usize)> {
        let t = &self.nodes[at];
        let folded = at != 0 && !open[at];
        let mut of: Vec<usize> = t.leaves.iter().map(|&i| self.leaves[i].endpoint).collect();
        of.sort_unstable();
        of.dedup();
        let endpoints = match (t.kind, of.len()) {
            // One address: its operations, without the row of the calls that name none.
            (NodeKind::Branch, 1) => {
                let named = |&&i: &&usize| !self.leaves[i].operation.is_empty();
                t.leaves.iter().filter(named).count()
            }
            (_, endpoints) => endpoints,
        };
        let digits = if at == 0 {
            0
        } else {
            1 + endpoints.to_string().len()
        };
        let chars = t.label.chars().count() + digits;
        let me = out.nodes.len();
        out.nodes.push(Node {
            key: t.key.clone(),
            kind: t.kind,
            label: t.label.clone(),
            x: cols[t.column],
            y: 0.0,
            w: (chars as f32 * CHAR_W + PILL_PAD)
                .ceil()
                .min(COL_CAP[t.column]),
            endpoints,
            calls: t.calls,
            folded,
            column: t.column,
            parent,
        });
        out.spans.push(None);
        let start = out.rows.len();
        if folded {
            let mut methods: Vec<&str> = t
                .leaves
                .iter()
                .map(|&i| self.leaves[i].method.as_str())
                .collect();
            methods.sort_by_key(|m| (method_rank(m), *m));
            methods.dedup();
            methods.truncate(4);
            out.rows.push(Row {
                y: 0.0,
                kind: RowKind::Summary {
                    node: t.key.clone(),
                    leaves: t.leaves.iter().map(|&i| self.leaves[i].id).collect(),
                    methods: methods.into_iter().map(String::from).collect(),
                },
                calls: t.calls,
                statuses: self.statuses(&t.leaves),
                owner: me,
            });
        } else {
            for c in &t.children {
                match *c {
                    Child::Node(n) => {
                        self.place(n, Some(me), open, cols, out);
                    }
                    Child::Leaf(i) => {
                        let l = &self.leaves[i];
                        let prefix_chars = match t.kind {
                            NodeKind::Branch if l.path == t.path => {
                                t.path[..t.path.rfind('/').unwrap_or(0)].chars().count()
                            }
                            NodeKind::Branch => t.path.chars().count(),
                            _ => 0,
                        };
                        out.rows.push(Row {
                            y: 0.0,
                            kind: RowKind::Leaf {
                                leaf: l.id,
                                prefix_chars,
                            },
                            calls: l.count,
                            statuses: self.statuses(&[i]),
                            owner: me,
                        });
                    }
                }
            }
        }
        let span = (start < out.rows.len()).then(|| (start, out.rows.len() - 1));
        out.spans[me] = span;
        span
    }
}

pub fn layout(
    leaves: &[Leaf],
    root_label: &str,
    overrides: &HashMap<String, bool>,
    width: f32,
    height: f32,
) -> TreeLayout {
    let (max_seg, base_leaf_x) = if width < 760.0 {
        (0, 338.0)
    } else if width < 1000.0 {
        (1, 454.0)
    } else {
        (2, 570.0)
    };
    // the tree gets 40% of the spare width spread over its four column gaps; the leaf column keeps the rest
    let gap = (width - BASE_W).max(0.0) * 0.4 / 4.0;
    let cols = [
        COL_X[0],
        COL_X[1] + gap,
        COL_X[2] + 2.0 * gap,
        COL_X[3] + 3.0 * gap,
    ];
    let leaf_x = base_leaf_x + 4.0 * gap;

    let tree = Tree::build(leaves, root_label, max_seg);
    let cap = ((height - 2.0 * PAD_Y) / ROW_MIN).floor().max(0.0) as usize;
    let open = tree.fit(overrides, cap);
    let mut out = Placed::default();
    tree.place(0, None, &open, &cols, &mut out);

    let n = out.rows.len();
    let row_height = ((height - 2.0 * PAD_Y) / n.max(1) as f32)
        .floor()
        .clamp(ROW_MIN, ROW_MAX);
    let used = n as f32 * row_height;
    let top = PAD_Y + ((height - 2.0 * PAD_Y - used) / 2.0).max(0.0);
    for (i, r) in out.rows.iter_mut().enumerate() {
        r.y = top + (i as f32 + 0.5) * row_height;
    }
    for (node, span) in out.nodes.iter_mut().zip(&out.spans) {
        node.y = match *span {
            Some((a, b)) => (out.rows[a].y + out.rows[b].y) / 2.0,
            None => height / 2.0,
        };
    }

    let total = leaves.iter().map(|l| l.count).sum::<usize>().max(1) as f32;
    let max = leaves.iter().map(|l| l.count).max().unwrap_or(0).max(1) as f32;
    let inner = |calls: usize| 1.2 + 2.6 * (calls as f32 / total).sqrt();
    let right = |n: &Node| (n.x + n.w, n.y);
    let mut links = Vec::new();
    for n in &out.nodes {
        if let Some(p) = n.parent {
            let to = (n.x, n.y);
            links.push(Link {
                from: right(&out.nodes[p]),
                to,
                width: inner(n.calls),
                dashed: false,
                to_node: Some(n.key.clone()),
                to_row: None,
            });
        }
    }
    for (i, r) in out.rows.iter().enumerate() {
        let (w, dashed) = match r.kind {
            RowKind::Leaf { .. } => (1.0 + 1.6 * (r.calls as f32 / max).sqrt(), false),
            RowKind::Summary { .. } => (inner(r.calls), true),
        };
        links.push(Link {
            from: right(&out.nodes[r.owner]),
            to: (leaf_x, r.y),
            width: w,
            dashed,
            to_node: None,
            to_row: Some(i),
        });
    }

    TreeLayout {
        row_height,
        content_height: height.max(top + used + PAD_Y),
        leaf_x,
        leaf_w: (width - 12.0 - leaf_x).max(0.0),
        nodes: out.nodes,
        rows: out.rows,
        links,
    }
}

/// The link curve: control points sit halfway across in x at each end's y.
pub fn curve(from: (f32, f32), to: (f32, f32)) -> [(f32, f32); 4] {
    let dx = (to.0 - from.0) / 2.0;
    [from, (from.0 + dx, from.1), (to.0 - dx, to.1), to]
}

/// The drawn link: the [`curve`] while it stays shallow. A link that climbs more than
/// twice its run turns into a rounded elbow whose upright sits halfway across, so the
/// links of one parent to a far column share one trunk instead of a band of S curves.
pub fn link_path(from: (f32, f32), to: (f32, f32)) -> Vec<[(f32, f32); 4]> {
    let (dx, dy) = (to.0 - from.0, to.1 - from.1);
    if dx <= 0.0 || dy.abs() <= 2.0 * dx {
        return vec![curve(from, to)];
    }
    let (xm, s) = (from.0 + dx / 2.0, dy.signum());
    let r = (dx / 2.0).min(8.0);
    // 0.55 r places a cubic's control points on a quarter circle
    let k = 0.55 * r;
    let (a, b) = ((xm, from.1 + s * r), (xm, to.1 - s * r));
    vec![
        straight(from, (xm - r, from.1)),
        [(xm - r, from.1), (xm - r + k, from.1), (xm, a.1 - s * k), a],
        straight(a, b),
        [b, (xm, b.1 + s * k), (xm + r - k, to.1), (xm + r, to.1)],
        straight((xm + r, to.1), to),
    ]
}

fn straight(from: (f32, f32), to: (f32, f32)) -> [(f32, f32); 4] {
    let at = |k: f32| (from.0 + (to.0 - from.0) * k, from.1 + (to.1 - from.1) * k);
    [from, at(1.0 / 3.0), at(2.0 / 3.0), to]
}

pub fn chain(layout: &TreeLayout, row: usize) -> Vec<[(f32, f32); 4]> {
    let Some(r) = layout.rows.get(row) else {
        return Vec::new();
    };
    let mut path: Vec<usize> =
        std::iter::successors(Some(r.owner), |&n| layout.nodes[n].parent).collect();
    path.reverse();
    let mut out = Vec::new();
    let mut prev: Option<(f32, f32)> = None;
    for &i in &path {
        let n = &layout.nodes[i];
        let (left, right) = ((n.x, n.y), (n.x + n.w, n.y));
        if let Some(p) = prev {
            out.extend(link_path(p, left));
            out.push(straight(left, right));
        }
        prev = Some(right);
    }
    if let Some(p) = prev {
        out.extend(link_path(p, (layout.leaf_x, r.y)));
    }
    out
}

pub fn row_of_leaf(layout: &TreeLayout, leaf: usize) -> Option<usize> {
    layout.rows.iter().position(|r| match &r.kind {
        RowKind::Leaf { leaf: l, .. } => *l == leaf,
        RowKind::Summary { leaves, .. } => leaves.contains(&leaf),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const PILL_H: f32 = 18.0;

    fn leaves(spec: &[(&str, &str, &str, usize)]) -> Vec<Leaf> {
        spec.iter()
            .enumerate()
            .map(|(i, &(host, method, path, count))| Leaf {
                id: 100 + i,
                host: host.into(),
                method: method.into(),
                path: path.into(),
                operation: String::new(),
                endpoint: i,
                count,
                statuses: vec![200],
            })
            .collect()
    }

    fn none() -> HashMap<String, bool> {
        HashMap::new()
    }

    fn node<'a>(l: &'a TreeLayout, key: &str) -> Option<&'a Node> {
        l.nodes.iter().find(|n| n.key == key)
    }

    fn row_for(l: &TreeLayout, id: usize) -> &Row {
        &l.rows[row_of_leaf(l, id).expect("leaf has a row")]
    }

    fn shop() -> Vec<Leaf> {
        leaves(&[
            ("api.shop.test", "GET", "/v1/products", 140),
            ("api.shop.test", "GET", "/v1/products/:id", 96),
            ("api.shop.test", "GET", "/v1/products/:id/reviews", 38),
            ("api.shop.test", "GET", "/v1/cart", 54),
            ("api.shop.test", "POST", "/v1/cart/items", 21),
            ("api.shop.test", "GET", "/v1/search", 72),
            ("cdn.shop.test:8443", "GET", "/img/:id", 61),
        ])
    }

    fn two_branches() -> Vec<Leaf> {
        leaves(&[
            ("api.test", "GET", "/a/x", 1),
            ("api.test", "GET", "/a/y", 1),
            ("api.test", "GET", "/a/z", 1),
            ("api.test", "GET", "/b/x", 50),
            ("api.test", "GET", "/b/y", 50),
            ("api.test", "GET", "/b/z", 50),
        ])
    }

    struct Lcg(u64);

    impl Lcg {
        fn pick(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) % n as u64) as usize
        }
    }

    fn random_leaves(rng: &mut Lcg) -> Vec<Leaf> {
        const HOSTS: [&str; 5] = [
            "api.shop.test",
            "cdn.shop.test:8443",
            "cdn.shop.test",
            "auth.shop.test",
            "127.0.0.1:8779",
        ];
        const WORDS: [&str; 10] = [
            "v1", "v2", "users", "me", "cart", "items", ":id", "products", "search", "graphql",
        ];
        const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
        const CODES: [u16; 8] = [200, 201, 204, 301, 401, 403, 404, 500];
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for _ in 0..1 + rng.pick(120) {
            let host = HOSTS[rng.pick(HOSTS.len())];
            let method = METHODS[rng.pick(METHODS.len())];
            let depth = rng.pick(5);
            let path = format!(
                "/{}",
                (0..depth)
                    .map(|_| WORDS[rng.pick(WORDS.len())])
                    .collect::<Vec<_>>()
                    .join("/")
            );
            if seen.insert((host, method, path.clone())) {
                let statuses = (0..1 + rng.pick(3))
                    .map(|_| CODES[rng.pick(CODES.len())])
                    .collect();
                let count = 1 + rng.pick(200);
                out.push(Leaf {
                    id: 1000 + out.len(),
                    host: host.into(),
                    method: method.into(),
                    path,
                    operation: String::new(),
                    endpoint: out.len(),
                    count,
                    statuses,
                });
            }
        }
        out
    }

    #[test]
    fn single_endpoint_hangs_on_parent() {
        let data = leaves(&[
            ("h", "GET", "/v1/a", 1),
            ("h", "GET", "/v1/b", 1),
            ("h", "GET", "/other", 1),
        ]);
        let l = layout(&data, "site", &none(), 1020.0, 320.0);
        assert!(node(&l, "b:h/other").is_none());
        assert!(node(&l, "b:h/v1").is_some());
        let row = row_for(&l, 102);
        assert_eq!(l.nodes[row.owner].key, "h:h");
        assert_eq!(
            row.kind,
            RowKind::Leaf {
                leaf: 102,
                prefix_chars: 0
            }
        );
    }

    #[test]
    fn an_address_with_several_operations_is_a_branch() {
        let mut data = leaves(&[
            ("h", "POST", "/api/gql", 1),
            ("h", "POST", "/api/gql", 9),
            ("h", "POST", "/rpc", 1),
            ("h", "POST", "/api/gql", 2),
        ]);
        for (leaf, name) in data.iter_mut().zip(["Shell", "Live", "pay", ""]) {
            leaf.operation = name.into();
        }
        data[1].endpoint = data[0].endpoint;
        data[3].endpoint = data[0].endpoint;
        let l = layout(&data, "site", &none(), 1020.0, 320.0);
        let branch = node(&l, "b:h/api/gql").expect("a branch");
        // Its calls without a name have a row and are no operation.
        assert_eq!((branch.label.as_str(), branch.endpoints), ("/api/gql", 2));
        // The host counts addresses.
        assert_eq!(node(&l, "h:h").unwrap().endpoints, 2);
        // By name, and an address with one operation is one row of its parent.
        let order: Vec<usize> = [103, 101, 100, 102]
            .map(|id| row_of_leaf(&l, id).expect("a row"))
            .to_vec();
        assert_eq!(order, [0, 1, 2, 3]);
        assert_eq!(l.nodes[row_for(&l, 102).owner].key, "h:h");
    }

    #[test]
    fn single_child_chain_is_compressed() {
        let data = leaves(&[
            ("h", "GET", "/users/me/profile", 1),
            ("h", "PUT", "/users/me/settings", 1),
        ]);
        let l = layout(&data, "site", &none(), 1020.0, 320.0);
        assert!(node(&l, "b:h/users").is_none());
        assert_eq!(
            node(&l, "b:h/users/me").expect("compressed branch").label,
            "/users/me"
        );
        assert_eq!(
            row_for(&l, 100).kind,
            RowKind::Leaf {
                leaf: 100,
                prefix_chars: 9
            }
        );
    }

    #[test]
    fn ports_stay_separate_hosts() {
        let data = leaves(&[
            ("cdn.test:8443", "GET", "/a", 1),
            ("cdn.test", "GET", "/a", 1),
            ("cdn.test", "GET", "/b", 1),
        ]);
        let l = layout(&data, "cdn.test", &none(), 1020.0, 320.0);
        let hosts: Vec<&str> = l
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Host)
            .map(|n| n.key.as_str())
            .collect();
        assert_eq!(hosts, ["h:cdn.test", "h:cdn.test:8443"]);
    }

    #[test]
    fn children_sort_by_path_then_method_order() {
        let data = leaves(&[
            ("h", "OPTIONS", "/x", 1),
            ("h", "DELETE", "/x", 1),
            ("h", "POST", "/x", 1),
            ("h", "GET", "/x/y", 1),
            ("h", "GET", "/x", 1),
        ]);
        let l = layout(&data, "site", &none(), 1020.0, 320.0);
        let order: Vec<usize> = l
            .rows
            .iter()
            .map(|r| {
                if let RowKind::Leaf { leaf, .. } = r.kind {
                    leaf
                } else {
                    0
                }
            })
            .collect();
        assert_eq!(order, [104, 102, 101, 100, 103]);
    }

    #[test]
    fn fit_opens_busiest_branch_first() {
        // capacity 5: host plus one branch of three fits, the second branch does not
        let l = layout(&two_branches(), "site", &none(), 1020.0, 116.0);
        assert!(!node(&l, "b:api.test/b").unwrap().folded);
        assert!(node(&l, "b:api.test/a").unwrap().folded);
        assert_eq!(l.rows.len(), 4);
    }

    #[test]
    fn fit_never_exceeds_capacity_without_overrides() {
        let mut rng = Lcg(7);
        for _ in 0..300 {
            let data = random_leaves(&mut rng);
            let height = 60.0 + rng.pick(900) as f32;
            let width = [700.0, 900.0, 1020.0, 1400.0][rng.pick(4)];
            let l = layout(&data, "site", &none(), width, height);
            let cap = ((height - 16.0) / 20.0).floor() as usize;
            let hosts = l.nodes.iter().filter(|n| n.kind == NodeKind::Host).count();
            assert!(
                l.rows.len() <= cap.max(hosts),
                "{} rows for cap {cap} and {hosts} hosts",
                l.rows.len()
            );
        }
    }

    #[test]
    fn fit_keeps_user_overrides() {
        let data = two_branches();
        let fold_b = HashMap::from([("b:api.test/b".to_string(), false)]);
        let l = layout(&data, "site", &fold_b, 1020.0, 116.0);
        assert!(node(&l, "b:api.test/b").unwrap().folded);
        assert!(!node(&l, "b:api.test/a").unwrap().folded);

        let open_a = HashMap::from([("b:api.test/a".to_string(), true)]);
        let l = layout(&data, "site", &open_a, 1020.0, 60.0);
        assert!(!node(&l, "b:api.test/a").unwrap().folded);
        assert!(node(&l, "b:api.test/b").unwrap().folded);
        assert_eq!(l.rows.len(), 4);

        let fold_host = HashMap::from([
            ("b:api.test/a".to_string(), true),
            ("h:api.test".to_string(), false),
        ]);
        let l = layout(&data, "site", &fold_host, 1020.0, 560.0);
        assert!(node(&l, "h:api.test").unwrap().folded);
        assert_eq!(l.rows.len(), 1);
    }

    #[test]
    fn nodes_in_a_column_never_overlap() {
        let mut rng = Lcg(42);
        for _ in 0..300 {
            let data = random_leaves(&mut rng);
            let width = [700.0, 900.0, 1020.0, 1500.0][rng.pick(4)];
            let height = 128.0 + rng.pick(800) as f32;
            let first = layout(&data, "site.test", &none(), width, height);
            let mut overrides = HashMap::new();
            for n in &first.nodes {
                if rng.pick(4) == 0 {
                    overrides.insert(n.key.clone(), rng.pick(2) == 0);
                }
            }
            let l = layout(&data, "site.test", &overrides, width, height);
            for col in 0..4 {
                let mut ys: Vec<f32> = l
                    .nodes
                    .iter()
                    .filter(|n| n.column == col)
                    .map(|n| n.y)
                    .collect();
                ys.sort_by(f32::total_cmp);
                assert!(
                    ys.windows(2).all(|w| w[1] - w[0] >= PILL_H),
                    "column {col} overlaps: {ys:?}"
                );
            }
            for n in &l.nodes {
                assert!(n.x + n.w < l.leaf_x, "{} runs into the leaf column", n.key);
                assert!(
                    l.nodes
                        .iter()
                        .filter(|m| m.column == n.column + 1)
                        .all(|m| n.x + n.w < m.x)
                );
                assert!(n.y > 0.0 && n.y < l.content_height);
            }
            assert!(
                l.rows
                    .windows(2)
                    .all(|w| (w[1].y - w[0].y - l.row_height).abs() < 1e-3)
            );
            assert!(
                l.rows
                    .last()
                    .is_none_or(|r| r.y + l.row_height / 2.0 <= l.content_height)
            );
        }
    }

    #[test]
    fn few_rows_are_tall_and_centred() {
        let data = leaves(&[
            ("h", "GET", "/a", 1),
            ("h", "GET", "/b", 1),
            ("h", "GET", "/c", 1),
        ]);
        let l = layout(&data, "site", &none(), 1020.0, 320.0);
        assert_eq!(l.row_height, 28.0);
        assert_eq!(l.rows[0].y, 132.0);
        assert_eq!(node(&l, "h:h").unwrap().y, 160.0);
        assert_eq!(l.content_height, 320.0);
    }

    #[test]
    fn chain_runs_from_root_to_row() {
        let l = layout(&shop(), "shop.test", &none(), 1020.0, 560.0);
        let row = row_of_leaf(&l, 102).unwrap();
        assert_eq!(
            l.nodes[l.rows[row].owner].key,
            "b:api.shop.test/v1/products"
        );
        let segs = chain(&l, row);
        // root to host, host to /v1, /v1 to /products each add a curve and a run through the pill
        assert_eq!(segs.len(), 7);
        let root = &l.nodes[0];
        assert_eq!(segs[0][0], (root.x + root.w, root.y));
        assert_eq!(segs[6][3], (l.leaf_x, l.rows[row].y));
        assert!(segs.windows(2).all(|w| w[0][3] == w[1][0]));
        assert!(chain(&l, l.rows.len()).is_empty());
    }

    #[test]
    fn steep_links_of_one_parent_share_one_upright() {
        let from = (100.0, 500.0);
        assert_eq!(
            link_path(from, (140.0, 520.0)),
            vec![curve(from, (140.0, 520.0))]
        );
        let (up, down) = (
            link_path(from, (140.0, 100.0)),
            link_path(from, (140.0, 900.0)),
        );
        for segs in [&up, &down] {
            assert_eq!(segs.len(), 5);
            assert!(segs.windows(2).all(|w| w[0][3] == w[1][0]));
            // the upright runs at x 120, halfway across
            assert!(segs[2].iter().all(|p| p.0 == 120.0));
        }
        assert_eq!((up[0][0], up[4][3]), (from, (140.0, 100.0)));
        assert_eq!((down[0][0], down[4][3]), (from, (140.0, 900.0)));
    }

    #[test]
    fn row_of_leaf_finds_summary_row() {
        let fold = HashMap::from([("b:api.shop.test/v1/products".to_string(), false)]);
        let l = layout(&shop(), "shop.test", &fold, 1020.0, 560.0);
        let row = row_for(&l, 101);
        let RowKind::Summary {
            node,
            leaves,
            methods,
        } = &row.kind
        else {
            panic!("expected a summary row")
        };
        assert_eq!(node, "b:api.shop.test/v1/products");
        assert_eq!(leaves, &[100, 101, 102]);
        assert_eq!(methods, &["GET"]);
        assert_eq!(row.calls, 274);
        assert_eq!(
            row_for(&l, 105).kind,
            RowKind::Leaf {
                leaf: 105,
                prefix_chars: 3
            }
        );
        assert_eq!(row_of_leaf(&l, 99), None);
    }

    #[test]
    fn summary_links_are_dashed_and_busy_leaves_are_thick() {
        let fold = HashMap::from([("b:api.shop.test/v1/products".to_string(), false)]);
        let l = layout(&shop(), "shop.test", &fold, 1020.0, 560.0);
        let summary = row_of_leaf(&l, 100).unwrap();
        for link in l.links.iter().filter(|k| k.to_row.is_some()) {
            assert_eq!(link.dashed, link.to_row == Some(summary));
            assert_eq!(link.to.0, l.leaf_x);
        }
        let l = layout(&shop(), "shop.test", &none(), 1020.0, 560.0);
        let busiest = row_of_leaf(&l, 100).unwrap();
        let link = l.links.iter().find(|k| k.to_row == Some(busiest)).unwrap();
        assert!((link.width - 2.6).abs() < 1e-4);
    }

    #[test]
    fn narrow_width_drops_segment_columns() {
        let l = layout(&shop(), "shop.test", &none(), 900.0, 560.0);
        assert_eq!(l.leaf_x, 454.0);
        assert!(node(&l, "b:api.shop.test/v1").is_some());
        assert!(l.nodes.iter().all(|n| n.column < 3));
        assert_eq!(
            row_for(&l, 102).kind,
            RowKind::Leaf {
                leaf: 102,
                prefix_chars: 3
            }
        );

        let l = layout(&shop(), "shop.test", &none(), 700.0, 560.0);
        assert_eq!(l.leaf_x, 338.0);
        assert!(l.nodes.iter().all(|n| n.kind != NodeKind::Branch));
    }

    #[test]
    fn wide_width_gives_spare_to_columns() {
        let l = layout(&shop(), "shop.test", &none(), 1520.0, 560.0);
        assert_eq!(l.leaf_x, 770.0);
        assert_eq!(l.leaf_w, 738.0);
        assert_eq!(node(&l, "h:api.shop.test").unwrap().x, 178.0);
    }
}
