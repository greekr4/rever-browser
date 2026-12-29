//! What a ref stands for, so that it keeps its number only as long as a click on it still
//! does the same.
//!
//! The element alone does not tell: a page that sorts its list anew, or drops a row, can use
//! the elements of the first row for another one, and a page that draws its list anew has
//! other elements for the same rows. So a ref goes by the role and the name of its control,
//! and where the page has another of that role and name (a "Delete" in each row) by the words
//! of its row too. A change there costs the holder of the old ref an error, never a click in
//! the wrong row.
//!
//! What moves by itself is no word of a row ([`Word::loose`]), and a number of a clock counts no
//! more ([`Numbers::ticks`]). What is out of view or covered is a word: the names of a table that
//! is scrolled to the side still tell its rows apart.
//!
//! shortcut: a control that is alone in its role and name in its part of the page, and in no
//! row or list item, keeps its ref when only the text around it changes. The answer shows
//! that text.

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::iter::successors;
use std::ops::Range;
use std::sync::Arc;

use crate::snapshot::{
    ACTIONABLE_ROLES, AxNode, LABEL_ONLY_SUBTREE, MAX_WALK_DEPTH, first_text, text_of,
};

/// The words on each side of a control that tell its row. What is farther away in a large
/// place is hardly about it.
const NEAR: usize = 40;

/// The numbers a node can get back: "Save", "Saving...", "Saved", "Save".
const PAST: usize = 5;

/// By how much a time goes on in the second between two looks, also when the page is slow. The
/// times of two records are seldom that close: slots are five minutes apart or more.
const MOST_TICKS: u32 = 4;

/// The nodes with a number. With more, those the page does not have any more are let go of.
const MOST_KEPT: usize = 2_000;

/// The numbers that refs keep from one outline of a tab to the next.
#[derive(Debug, Default)]
pub(crate) struct Numbers {
    /// The last one given out. It only grows, so no number ever names a second control.
    last: usize,
    kept: HashMap<u64, Known>,
    /// The nodes of `kept` that the page at hand does not have, by where they were and by
    /// their role and name.
    gone: HashMap<(u64, u64), Vec<u64>>,
    /// What each node of the page at hand stands for ([`meanings`]).
    now: HashMap<u64, Meaning>,
    /// A node keeps its number whatever it stands for. That is only noted, to be compared with
    /// when the ref is used ([`Self::still`]).
    by_node: bool,
}

/// What is known of a node.
#[derive(Debug, Default)]
struct Known {
    /// The numbers it has had, each with what its ref stood for, the newest last.
    numbers: Vec<(usize, Meaning)>,
    /// The spots in its name and around it where a clock is ([`Numbers::ticks`]).
    clocks: Vec<u32>,
}

/// What a ref stood for when it was given out.
pub(crate) struct Stood {
    pub node: u64,
    pub meaning: Meaning,
    clocks: Vec<u32>,
}

/// A node at which numbers changed since its ref was given out, and nothing else. That is a clock
/// or the number of another record.
pub(crate) struct Moved {
    node: u64,
    now: Meaning,
    /// The spots of those numbers.
    spots: Vec<u32>,
}

/// Why a ref is taken for the one that is meant by an old one.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Meant {
    /// It stands for the same.
    Same,
    /// For the same but for a number in its name.
    Counted,
    /// It is the same element, with another name or with other numbers in its row, at these
    /// spots.
    Element(Vec<u32>),
}

impl Numbers {
    /// The page was read, to be outlined next.
    pub(crate) fn read(&mut self, now: HashMap<u64, Meaning>) {
        self.by_node = false;
        if self.kept.len() > MOST_KEPT {
            self.kept.retain(|node, _| now.contains_key(node));
        }
        self.gone.clear();
        for (&node, known) in &self.kept {
            if now.contains_key(&node) {
                continue;
            }
            let stood = known.numbers.iter().map(|(_, stood)| stood);
            for stood in stood.filter(|stood| stood.is_known()) {
                let place = (stood.way, stood.key);
                self.gone.entry(place).or_default().push(node);
            }
        }
        self.now = now;
    }

    /// The same for refs that go by their nodes alone. `same_page`: the last outline was of this
    /// document, whose nodes no other one has.
    pub(crate) fn read_by_node(&mut self, now: HashMap<u64, Meaning>, same_page: bool) {
        self.by_node = true;
        for known in self.kept.values_mut() {
            if !same_page {
                known.clocks.clear();
            }
            // Nobody goes by what the next outline does not show.
            for (_, stood) in &mut known.numbers {
                *stood = Meaning::default();
            }
        }
        self.now = now;
    }

    /// The page is outlined.
    pub(crate) fn done(&mut self) {
        self.now = HashMap::new();
        self.gone = HashMap::new();
    }

    pub(crate) fn number(&mut self, node: u64) -> usize {
        let meaning = self.now.get(&node).map(Meaning::cut);
        let meaning = meaning.unwrap_or_default();
        let own = match self.by_node {
            true => self
                .kept
                .get_mut(&node)
                .and_then(|known| known.numbers.pop()),
            false => None,
        };
        let number = own
            .map(|(number, _)| number)
            .or_else(|| self.had(node, &meaning))
            .or_else(|| {
                // The page drew the same anew, with other elements.
                let gone = self.gone.get(&(meaning.way, meaning.key))?.iter();
                let had = gone.filter_map(|gone| {
                    let mut had = self.kept.get(gone)?.numbers.iter();
                    let had = had.rfind(|(_, stood)| meaning.redraws(stood))?;
                    Some((had.0, *gone))
                });
                let (_, gone) = had.max()?;
                self.had(gone, &meaning)
            })
            .unwrap_or_else(|| {
                self.last += 1;
                self.last
            });
        let had = &mut self.kept.entry(node).or_default().numbers;
        if had.len() == PAST {
            had.remove(0);
        }
        had.push((number, meaning));
        number
    }

    /// Take the number that `node` had while it stood for `meaning`. It is never at two nodes.
    fn had(&mut self, node: u64, meaning: &Meaning) -> Option<usize> {
        let Known { numbers, clocks } = self.kept.get_mut(&node)?;
        let is = |(_, stood): &(usize, Meaning)| stood.same_but(meaning, clocks);
        let at = numbers.iter().rposition(is)?;
        Some(numbers.remove(at).0)
    }

    /// The nodes are of another document, or somebody else's refs came in between.
    pub(crate) fn start_over(&mut self) {
        self.kept.clear();
    }

    /// Whether `r` was a ref of an earlier outline.
    pub(crate) fn gave(&self, r: &str) -> bool {
        number_of(r).is_some_and(|number| (1..=self.last).contains(&number))
    }

    /// What the ref `r` stood for, at the node that had it last.
    pub(crate) fn stood(&self, r: &str) -> Option<Stood> {
        let number = number_of(r)?;
        self.kept.iter().find_map(|(&node, known)| {
            let mut had = known.numbers.iter();
            let (_, meaning) = had.find(|(had, stood)| *had == number && stood.is_known())?;
            Some(Stood {
                node,
                meaning: meaning.clone(),
                clocks: known.clocks.clone(),
            })
        })
    }

    /// What `node` stood for in the last outline.
    pub(crate) fn now(&self, node: u64) -> Option<&Meaning> {
        let (_, now) = self.kept.get(&node)?.numbers.last()?;
        now.is_known().then_some(now)
    }

    /// Which one of the nodes `shown` the ref `r` most likely means now that it is gone.
    /// `None` when there is no such node, or a second one.
    pub(crate) fn meant(&self, r: &str, shown: &[u64]) -> Option<(u64, Meant)> {
        let Stood {
            node,
            meaning: stood,
            clocks,
        } = self.stood(r)?;
        let only = |how: Meant, is: &dyn Fn(u64, &Meaning) -> bool| {
            let shown = shown.iter().copied();
            let mut found = shown.filter(|&at| self.now(at).is_some_and(|now| is(at, now)));
            let first = found.next()?;
            found.next().is_none().then_some((first, how))
        };
        only(Meant::Same, &|at, now| match at == node {
            true => now.same_but(&stood, &clocks),
            false => now.same(&stood),
        })
        .or_else(|| {
            // Of the pages 1, 2 and 3 none is the other.
            only(Meant::Counted, &|_, now| {
                stood.only && now.only && now.but_numbers == stood.but_numbers
            })
        })
        .or_else(|| {
            let now = self.now(node).filter(|_| shown.contains(&node))?;
            // Where a name is what the control leads to, another one is another control.
            let named = now.named.counted(&stood.named);
            let named = named.is_some_and(|moved| moved.iter().all(|spot| clocks.contains(spot)));
            let alike = named || (now.toggles && now.role == stood.role);
            let mut moved = now.differ(&stood, false).filter(|_| alike)?;
            moved.retain(|spot| !clocks.contains(spot));
            let moved_up = !moved.is_empty() && self.was_at_another(node, now);
            (!moved_up).then_some((node, Meant::Element(moved)))
        })
    }

    /// Whether another element than `node` stood for `now`: its row moved into this one.
    fn was_at_another(&self, node: u64, now: &Meaning) -> bool {
        let mut others = self.kept.iter().filter(|(at, _)| **at != node);
        others.any(|(_, known)| known.numbers.iter().any(|(_, was)| was.same(now)))
    }

    /// Whether the node of a ref still stands for what it `stood`, `now` being what the page has
    /// there. When not, and only numbers changed, somebody has to look once more ([`Self::ticks`]).
    pub(crate) fn still(
        &self,
        stood: &Stood,
        now: Option<&Meaning>,
    ) -> Result<(), Option<Box<Moved>>> {
        let Some(now) = now.map(Meaning::cut) else {
            return Err(None);
        };
        let spots = match now.counted(&stood.meaning, &stood.clocks) {
            None => return Err(None),
            Some(spots) if spots.is_empty() => return Ok(()),
            Some(spots) => spots,
        };
        let node = stood.node;
        let moved_up = self.was_at_another(node, &now);
        Err((!moved_up).then(|| Box::new(Moved { node, now, spots })))
    }

    /// The numbers that changed at the node of `r` since that was given out, by the last outline.
    pub(crate) fn moved(&self, r: &str) -> Option<Box<Moved>> {
        let stood = self.stood(r)?;
        self.still(&stood, self.now(stood.node)).err()?
    }

    /// Whether there is a clock among the numbers that `moved`: one that changed again until
    /// `page`, which was read about a second later. It counts no more, or it would refuse every
    /// press. The number of another record stays what it is until the next one comes, and a list
    /// that is filled anew each second has the old one in another element by then.
    /// Beside a time that runs, the row of the next record is found in no other element. So of
    /// several numbers only a time is a clock, and only when it went on by about that second.
    /// shortcut: not told from a clock is a place that shows one record after the other, a new one
    /// each second, with nothing but their numbers to tell them apart. Two rows with the same words
    /// and a clock each are not told apart either.
    pub(crate) fn ticks(&mut self, moved: &Moved, page: &HashMap<u64, Meaning>) -> bool {
        let Moved { node, now, spots } = moved;
        let known = self.kept.get(node).map(|known| known.clocks.as_slice());
        let known = known.unwrap_or_default();
        let next = page.get(node).map(Meaning::cut);
        let again = next.and_then(|next| {
            let mut again = next.counted(now, known)?;
            let mut others = page.iter().filter(|(at, _)| *at != node);
            let went_on = others.any(|(_, other)| now.same_but(other, known));
            // A clock that is known moves along.
            let alone = known.is_empty() && spots.len() == 1 && again == *spots;
            let runs = |spot: &u32| {
                let times = now.time_at(*spot).zip(next.time_at(*spot));
                times.is_some_and(|(was, is)| was.abs_diff(is) <= MOST_TICKS)
            };
            again.retain(|spot| spots.contains(spot) && (alone || runs(spot)));
            (!went_on && !self.was_at_another(*node, &next)).then_some(again)
        });
        let clocks = again.unwrap_or_default();
        let found = !clocks.is_empty();
        self.kept.entry(*node).or_default().clocks.extend(clocks);
        found
    }

    /// Whether the refs go by their nodes alone.
    pub(crate) fn go_by_node(&self) -> bool {
        self.by_node
    }
}

fn number_of(r: &str) -> Option<usize> {
    r.strip_prefix('r')?.parse().ok()
}

/// What a control stands for. The default is that of one nobody was shown.
#[derive(Clone, Debug, Default)]
pub(crate) struct Meaning {
    /// Its role and name.
    key: u64,
    /// The same as a word.
    named: Word,
    role: u64,
    /// The way to it from the root of its document.
    way: u64,
    /// The words of its document, or those near it alone ([`Self::cut`]).
    words: Arc<[Word]>,
    /// Its own name in `words`.
    name: Range<usize>,
    /// How many of the words before its name and behind it are its row. None when it is told
    /// by its name.
    row_words: [usize; 2],
    /// The same among all the controls that have its name but for the numbers in it. That is its
    /// row once such a number does not tell it any more.
    bare_row: [usize; 2],
    /// The element of its row.
    pub(crate) row: u64,
    /// The element of the place that is read to see whether it still means the same.
    pub(crate) look: u64,
    /// Its role, its name without the numbers in it, and its row.
    but_numbers: u64,
    /// The page has no other control with the same `but_numbers`.
    only: bool,
    /// Its name says what a press does and may change with one, as that of a button.
    toggles: bool,
}

/// What a node says, hashed.
#[derive(Clone, Debug, Default)]
struct Word {
    says: u32,
    /// The same without the numbers in it.
    but_numbers: u32,
    /// Each hashed, and as a time ([`time`]).
    numbers: Arc<[(u32, Option<u32>)]>,
    /// Where it stands ([`Document::settle`]).
    place: u32,
    /// It moves by itself, or the outline does not print it: it may change, come and go.
    loose: bool,
}

impl Word {
    fn new(role: &str, text: &str, loose: bool) -> Self {
        let (bare, numbers) = apart(text);
        Self {
            says: hash((role, text)) as u32,
            but_numbers: hash((role, bare)) as u32,
            numbers: numbers.into(),
            place: 0,
            loose,
        }
    }

    /// Where its numbers stand.
    fn spots(&self) -> impl Iterator<Item = u32> {
        (0..self.numbers.len()).map(|nth| hash((self.place, nth)) as u32)
    }

    /// The spots of the numbers in which both differ, when that is by numbers alone.
    fn counted(&self, other: &Self) -> Option<Vec<u32>> {
        if self.says == other.says {
            return Some(Vec::new());
        }
        let alike = self.but_numbers == other.but_numbers;
        (alike && self.numbers.len() == other.numbers.len()).then(|| {
            let numbers = self.numbers.iter().zip(&*other.numbers);
            let spots = self.spots().zip(numbers);
            spots
                .filter(|(_, (a, b))| a != b)
                .map(|(at, _)| at)
                .collect()
        })
    }
}

impl Meaning {
    fn is_known(&self) -> bool {
        self.key != 0
    }

    fn same(&self, other: &Self) -> bool {
        self.named.says == other.named.says && self.same_but(other, &[])
    }

    /// The same but for the `clocks` in it.
    fn same_but(&self, other: &Self, clocks: &[u32]) -> bool {
        let moved = self.counted(other, clocks);
        moved.is_some_and(|moved| moved.is_empty())
    }

    /// The spots of the numbers in which the names and the rows of both differ, when that is by
    /// numbers alone. The `clocks` do not count.
    fn counted(&self, other: &Self, clocks: &[u32]) -> Option<Vec<u32>> {
        let mut moved = self.named.counted(&other.named)?;
        let ticks = self.named.spots().any(|spot| clocks.contains(&spot));
        let bare = ticks || !moved.is_empty();
        moved.extend(self.differ(other, bare)?);
        moved.retain(|spot| !clocks.contains(spot));
        Some(moved)
    }

    /// The time that is written at a spot.
    fn time_at(&self, spot: u32) -> Option<u32> {
        let mut words = self.words.iter().chain([&self.named]);
        words.find_map(|word| {
            let nth = word.spots().position(|at| at == spot)?;
            word.numbers[nth].1
        })
    }

    /// Whether a new element that stands for this is the `gone` one drawn anew. Without a row
    /// it takes the words before it too, but for their numbers: a page can show the next order
    /// in the place of the last one.
    fn redraws(&self, gone: &Self) -> bool {
        let before = |of: &Self| -> Vec<u32> {
            let firm = of.side(0, 0).into_iter().filter(|word| !word.loose);
            firm.take(10).map(|word| word.but_numbers).collect()
        };
        let alone = [self, gone].iter().all(|of| of.row_words == [0; 2]);
        self.same(gone) && (!alone || before(self) == before(gone))
    }

    /// The words before its name (0) or behind it (1), the nearest first, with all of the `row`.
    fn side(&self, nth: usize, row: usize) -> Vec<&Word> {
        let most = row.max(NEAR);
        match nth {
            0 => self.words[..self.name.start]
                .iter()
                .rev()
                .take(most)
                .collect(),
            _ => self.words[self.name.end..].iter().take(most).collect(),
        }
    }

    /// The same with the words near it alone.
    fn cut(&self) -> Self {
        let [before, after] = [0, 1].map(|nth| {
            let row = self.row_words[nth].max(self.bare_row[nth]);
            self.side(nth, row).len()
        });
        Self {
            words: self.words[self.name.start - before..self.name.end + after].into(),
            name: before..before + self.name.len(),
            ..self.clone()
        }
    }

    /// The spots of the numbers in which the rows of both differ, when that is by numbers
    /// alone. The larger row counts: a control gets a row when a second one of its name comes.
    /// `bare`: the numbers in its name do not tell it.
    fn differ(&self, other: &Self, bare: bool) -> Option<Vec<u32>> {
        let rows = [self, other].map(|of| if bare { of.bare_row } else { of.row_words });
        let mut moved = Vec::new();
        for nth in [0, 1] {
            let [in_a, in_b] = rows.map(|row| row[nth]);
            let (a, b) = (self.side(nth, in_a), other.side(nth, in_b));
            let (mut i, mut j) = (0, 0);
            while i < in_a || j < in_b {
                match (a.get(i), b.get(j)) {
                    (Some(x), Some(y)) if x.says == y.says => (i, j) = (i + 1, j + 1),
                    (Some(x), _) if x.loose => i += 1,
                    (_, Some(y)) if y.loose => j += 1,
                    (Some(x), Some(y)) => {
                        moved.extend(x.counted(y)?);
                        (i, j) = (i + 1, j + 1);
                    }
                    // One is at its end, where both were cut.
                    _ if a.len() == NEAR && b.len() == NEAR => break,
                    _ => return None,
                }
            }
        }
        Some(moved)
    }
}

/// What the layout knows of a node.
#[derive(Clone, Copy, Default)]
pub(crate) struct Laid {
    /// The click scan found it.
    pub clickable: bool,
    /// A style hides it.
    pub hidden: bool,
}

/// What each node that may get a ref stands for, by the script's number for it. `documents`
/// are the page and its frames, each with the id of its first node.
pub(crate) fn meanings<'a>(
    documents: impl IntoIterator<Item = (&'a HashMap<String, AxNode>, &'a str)>,
    laid: &dyn Fn(u64) -> Laid,
) -> HashMap<u64, Meaning> {
    let mut found = HashMap::new();
    for (nodes, root) in documents {
        Document::read(nodes, root, laid, None).tell_apart(&mut found);
    }
    let mut times = HashMap::new();
    for meaning in found.values() {
        *times.entry(meaning.but_numbers).or_insert(0) += 1;
    }
    for meaning in found.values_mut() {
        meaning.only = times[&meaning.but_numbers] == 1;
    }
    found
}

/// A place of the page that was read alone.
pub(crate) struct Part {
    nodes: HashMap<String, AxNode>,
    root: String,
}

impl Part {
    /// The first one of the nodes is a root around the place.
    pub(crate) fn new(nodes: Vec<AxNode>) -> Option<Self> {
        Some(Self {
            root: nodes.first()?.node_id.clone(),
            nodes: nodes.into_iter().map(|n| (n.node_id.clone(), n)).collect(),
        })
    }

    /// Whether the control in it that `stood` for something still does, by all that the place
    /// says. When not, it may still be the same: only the page tells whether a control is
    /// alone.
    pub(crate) fn still(&self, stood: &Stood) -> bool {
        let laid = |at| Laid {
            clickable: at == stood.node,
            hidden: false,
        };
        let document = Document::read(&self.nodes, &self.root, &laid, None);
        let words: Arc<[Word]> = document.words.as_slice().into();
        let rows = [stood.meaning.row_words, stood.meaning.bare_row];
        let whole = rows.iter().flatten().any(|&words| words > NEAR);
        let row = Row {
            place: Some(0),
            most: if whole { usize::MAX } else { NEAR },
            look: 0,
        };
        let mut twins = document.twins.values().flatten();
        let twin = twins.find(|twin| twin.node == stood.node);
        twin.is_some_and(|twin| {
            let now = document.meaning(twin, [row, row], &words);
            now.same_but(&stood.meaning, &stood.clocks)
        })
    }

    /// What it says around the control `node` in one line, from where the first word with a number
    /// at one of the spots `moved` is still among the first `most` UTF-16 units.
    /// shortcut: with a text that has no opacity, which the outline leaves out. Read the layout
    /// of the place too if that ever misleads.
    pub(crate) fn says(&self, node: u64, moved: &[u32], most: usize) -> String {
        let laid = |at| Laid {
            clickable: at == node,
            hidden: false,
        };
        let document = Document::read(&self.nodes, &self.root, &laid, Some(Vec::new()));
        let said = document.said.unwrap_or_default();
        let mut line: Vec<&str> = Vec::new();
        let mut found = false;
        for (word, said) in document.words.iter().zip(&said) {
            if word.loose {
                continue;
            }
            line.push(said);
            if !found && word.spots().any(|spot| moved.contains(&spot)) {
                found = true;
                while line.len() > 1 && line.join(" ").encode_utf16().count() > most {
                    line.remove(0);
                }
            }
        }
        line.join(" ")
    }
}

/// The row of a control.
#[derive(Clone, Copy)]
struct Row {
    /// `None` for one that is told by its name.
    place: Option<usize>,
    /// How many of its words count on each side of the control.
    most: usize,
    look: usize,
}

/// A node, in the order of the document.
struct Place {
    /// The script's number for its element.
    node: Option<u64>,
    /// The place around it; the first place is its own.
    parent: usize,
    /// Which child of that it is.
    nth: usize,
    /// Behind the last place inside it.
    end: usize,
    /// The words of it and of all in it.
    words: Range<usize>,
    /// The first of them is its own name.
    says: bool,
    way: u64,
    part: u64,
    /// A row of a table.
    row: bool,
    /// An item of a list.
    item: bool,
}

/// A place that can get a ref. The other ones of its role and name are its twins.
struct Twin {
    at: usize,
    node: u64,
    /// Its role and name, hashed and as a word.
    key: u64,
    named: Word,
    role: u64,
    /// Its role and name without the numbers in it.
    but_numbers: u64,
    toggles: bool,
}

/// What the places around a node say of it.
#[derive(Clone, Copy, Default)]
struct Within {
    way: u64,
    /// The dialog it is in, or the outermost part of the page, by its role: a page has one
    /// menu and one main part. Two of a kind are parts of rows. 0: none.
    part: u64,
    told: bool,
    loose: bool,
    /// The nearest name. A text that repeats it is not printed.
    name: u64,
    /// Which child of the place around it is next.
    nth: usize,
}

struct Document<'a> {
    nodes: &'a HashMap<String, AxNode>,
    laid: &'a dyn Fn(u64) -> Laid,
    places: Vec<Place>,
    words: Vec<Word>,
    /// What the words say, when somebody asks for that.
    said: Option<Vec<String>>,
    /// The main part, the head and the foot of the page.
    parts: Vec<usize>,
    /// The places that can get a ref, by role and name, in their order.
    twins: HashMap<u64, Vec<Twin>>,
    visited: HashSet<&'a str>,
}

/// Roles that have the name of all that is in them.
const NAMED_BY_CONTENT: [&str; 6] = [
    "cell",
    "gridcell",
    "rowheader",
    "columnheader",
    "heading",
    "term",
];

impl<'a> Document<'a> {
    fn read(
        nodes: &'a HashMap<String, AxNode>,
        root: &str,
        laid: &'a dyn Fn(u64) -> Laid,
        said: Option<Vec<String>>,
    ) -> Self {
        let mut document = Self {
            nodes,
            laid,
            places: Vec::new(),
            words: Vec::new(),
            said,
            parts: Vec::new(),
            twins: HashMap::new(),
            visited: HashSet::new(),
        };
        let within = Within {
            way: hash(root),
            ..Within::default()
        };
        document.add(root, 0, within, 0);
        document.settle();
        document
    }

    /// Where each word stands: an element with a control in it goes by its number, and what is
    /// in none by the way from there. A clock can draw its digits with new elements each
    /// second.
    fn settle(&mut self) {
        let mut holds = vec![false; self.places.len()];
        for twin in self.twins.values().flatten() {
            for up in self.up(twin.at) {
                if std::mem::replace(&mut holds[up], true) {
                    break;
                }
            }
        }
        let mut stands: Vec<u64> = Vec::with_capacity(self.places.len());
        for (at, place) in self.places.iter().enumerate() {
            stands.push(match place.node.filter(|_| holds[at]) {
                Some(node) => hash(node),
                None => hash((stands.get(place.parent), place.nth)),
            });
            let next = self.places.get(at + 1);
            let own = place.words.start..next.map_or(self.words.len(), |next| next.words.start);
            for word in &mut self.words[own] {
                word.place = stands[at] as u32;
            }
        }
    }

    fn say(&mut self, word: Word, text: &str) {
        self.words.push(word);
        if let Some(said) = &mut self.said {
            said.push(text.to_owned());
        }
    }

    fn add(&mut self, id: &str, parent: usize, within: Within, level: usize) {
        let Some((id, node)) = self.nodes.get_key_value(id) else {
            return;
        };
        if level > MAX_WALK_DEPTH || !self.visited.insert(id) {
            return;
        }
        let at = self.places.len();
        let (role, name) = (node.role(), node.name());
        let role = role.as_str();
        let control = ACTIONABLE_ROLES.contains(&role);
        let laid = node.backend_dom_node_id.map(self.laid).unwrap_or_default();
        // What a field held before an agent typed, or what it holds, or when a time is. What
        // is chosen in a select is a state, as a tick is.
        let choice = role == "combobox";
        let value = node.before.as_ref().or(node.value.as_ref());
        let value = value.filter(|_| !choice);

        // A bar and a countdown never tell a row.
        let bar = matches!(role, "progressbar" | "meter" | "timer");
        let told = within.told || bar;
        let moves = node.moves || role == "status" || is_age(&name);
        let loose = within.loose || laid.hidden || moves;

        // The place of an item in a list is no word of it, and the title is none of the page.
        let mute = told
            || matches!(role, "ListMarker" | "RootWebArea")
            || role == "StaticText" && hash(&name) == within.name;
        let first = self.words.len();
        let says = !mute && (control || !shown(&name).is_empty());
        if says {
            self.say(Word::new(role, shown(&name), loose), shown(&name));
        }
        let text = text_of(value);
        if !mute && !shown(&text).is_empty() {
            let word = Word::new("value", shown(&text), loose);
            self.say(word, &text_of(node.value.as_ref().or(value)));
        }

        if matches!(role, "main" | "banner" | "contentinfo") {
            self.parts.push(at);
        }
        let part = match role {
            "dialog" | "alertdialog" => hash("dialog"),
            "main" | "banner" | "contentinfo" | "navigation" | "complementary" | "search"
                if within.part == 0 =>
            {
                hash(role)
            }
            _ => within.part,
        };
        self.places.push(Place {
            node: node.backend_dom_node_id,
            parent,
            nth: within.nth,
            end: at + 1,
            words: first..self.words.len(),
            says,
            way: within.way,
            part,
            row: role == "row",
            item: role == "listitem",
        });
        if let Some(number) = node.backend_dom_node_id
            && (control || laid.clickable)
        {
            let role = if control { role } else { "clickable" };
            let label = match name.is_empty() && !control {
                true => first_text(node, self.nodes, 0),
                false => name.clone(),
            };
            let key = hash((role, &label));
            let named = Word {
                place: hash(number) as u32,
                ..Word::new(role, &label, false)
            };
            self.twins.entry(key).or_default().push(Twin {
                at,
                node: number,
                key,
                named,
                role: hash(role),
                but_numbers: hash((role, apart(&label).0)),
                toggles: !matches!(role, "link" | "option" | "clickable"),
            });
        }

        let inside = self.words.len();
        let within = Within {
            way: 0,
            part,
            // Inside a field the text of it stands again, or the choices.
            told: told || choice || value.is_some(),
            // Of a button the outline prints the name alone.
            loose: loose || LABEL_ONLY_SUBTREE.contains(&role),
            name: if name.is_empty() {
                within.name
            } else {
                hash(&name)
            },
            nth: 0,
        };
        let way = self.places[at].way;
        for (nth, child) in node.child_ids.iter().enumerate() {
            let within = Within {
                way: hash((way, nth)),
                nth,
                ..within
            };
            self.add(child, at, within, level + 1);
        }
        // A name of several texts says what they say.
        if says && self.words.len() > inside && NAMED_BY_CONTENT.contains(&role) {
            self.words[first].loose = true;
        }
        self.places[at].end = self.places.len();
        self.places[at].words.end = self.words.len();
    }

    fn tell_apart(self, found: &mut HashMap<u64, Meaning>) {
        let words: Arc<[Word]> = self.words.as_slice().into();
        // The controls whose names are the same but for the numbers in them.
        let mut alike: HashMap<u64, Vec<&Twin>> = HashMap::new();
        for twin in self.twins.values().flatten() {
            alike.entry(twin.but_numbers).or_default().push(twin);
        }
        let mut bare = HashMap::new();
        for twins in alike.values_mut() {
            if twins.iter().any(|twin| twin.key != twins[0].key) {
                twins.sort_by_key(|twin| twin.at);
                let rows = self.rows(twins);
                bare.extend(twins.iter().map(|twin| twin.node).zip(rows));
            }
        }
        for twins in self.twins.values() {
            let twins: Vec<&Twin> = twins.iter().collect();
            for (twin, row) in twins.iter().zip(self.rows(&twins)) {
                let rows = [row, bare.get(&twin.node).copied().unwrap_or(row)];
                found.insert(twin.node, self.meaning(twin, rows, &words));
            }
        }
    }

    /// The row of each of the twins, which are in the order of the document.
    fn rows(&self, twins: &[&Twin]) -> Vec<Row> {
        let mut parts = HashMap::new();
        for twin in twins {
            *parts.entry(self.places[twin.at].part).or_insert(0) += 1;
        }
        // The other ones are in rows, which have to tell them apart.
        let mut rows = vec![None; twins.len()];
        let mut near = HashMap::new();
        for (i, twin) in twins.iter().enumerate() {
            if parts[&self.places[twin.at].part] > 1 {
                let row = self.row(twins, i);
                let text = self.near(row, twin.at, NEAR);
                *near.entry(text).or_insert(0) += 1;
                rows[i] = Some((row, text));
            }
        }
        let far = |twin: &Twin, row| self.near(row, twin.at, usize::MAX);
        let mut all = HashMap::new();
        for (twin, row) in twins.iter().zip(&rows) {
            if let Some((row, text)) = row
                && near[text] > 1
            {
                *all.entry(far(twin, *row)).or_insert(0) += 1;
            }
        }
        let mut around = HashMap::new();
        let row_of = |(twin, row): (&&Twin, Option<(usize, u64)>)| {
            let of = |place, most| Row {
                place: Some(place),
                most,
                look: place,
            };
            let Some((row, text)) = row else {
                let record = self.record(twin.at);
                return Row {
                    place: record,
                    most: NEAR,
                    look: self.surroundings(record, twin.at),
                };
            };
            if near[&text] == 1 {
                return of(row, NEAR);
            }
            let text = far(twin, row);
            // Only what is farther away tells it from the next one.
            if all[&text] == 1 {
                return of(row, usize::MAX);
            }
            // Rows that say the same are told apart by nothing, so what is around them counts.
            let place = around.entry((self.places[row].parent, text));
            of(*place.or_insert_with(|| self.wider(row, row)), NEAR)
        };
        twins.iter().zip(rows).map(row_of).collect()
    }

    /// `rows`: its row among the controls of its name, and among those that have it but for the
    /// numbers in it.
    fn meaning(&self, twin: &Twin, rows: [Row; 2], words: &Arc<[Word]>) -> Meaning {
        let element = |at: usize| self.places[at].node.unwrap_or(twin.node);
        let name = self.name(twin.at);
        let [row_words, bare_row] = rows.map(|row| match row.place {
            None => [0; 2],
            Some(place) => {
                let all = &self.places[place].words;
                let sides = [name.start - all.start, all.end - name.end];
                sides.map(|n| n.min(row.most))
            }
        });
        let [row, bare] = rows;
        let near = row.place.map_or(0, |place| self.near(place, twin.at, NEAR));
        Meaning {
            key: twin.key,
            named: twin.named.clone(),
            role: twin.role,
            way: self.places[twin.at].way,
            words: words.clone(),
            name,
            row_words,
            bare_row,
            row: element(row.place.unwrap_or(twin.at)),
            // The outer one of the two: both are around the control.
            look: element(row.look.min(bare.look)),
            but_numbers: hash((twin.but_numbers, near)),
            only: false,
            toggles: twin.toggles,
        }
    }

    /// The places around `at`, itself first.
    fn up(&self, at: usize) -> impl Iterator<Item = usize> {
        successors(Some(at), move |&at| {
            (at > 0).then(|| self.places[at].parent)
        })
    }

    /// The row or list item of a control that has no twin in its part of the page.
    fn record(&self, at: usize) -> Option<usize> {
        let is_record = |up: &usize| self.places[*up].row || self.places[*up].item;
        let record = self.up(at).find(is_record)?;
        self.says_more(record, at).then_some(record)
    }

    /// The row of the twin `i`: the largest place around it that holds no other one, and not
    /// the main part of the page beside the menu it is in. A row of a table ends it as well,
    /// but no list item and no form: the buttons of a card can be in one, below its title.
    fn row(&self, twins: &[&Twin], i: usize) -> usize {
        let at = twins[i].at;
        let others = [i.checked_sub(1), Some(i + 1)].map(|i| twins.get(i?).map(|twin| twin.at));
        let holds = |place: usize, at: usize| (place..self.places[place].end).contains(&at);
        let beside = self.parts.iter().filter(|&&part| !holds(part, at));
        let mut row = at;
        for up in self.up(at) {
            let mut others = others.iter().flatten().chain(beside.clone());
            if others.any(|&other| holds(up, other)) {
                break;
            }
            if self.places[up].node.is_some() {
                row = up;
            }
            if self.places[up].row && self.says_more(up, at) {
                break;
            }
        }
        row
    }

    /// What is read to see whether a control without a twin still has none that matters: all
    /// around it that says [`NEAR`] words on each side at most. Another row in its element is
    /// in there, also below a part of the row that is in each of them.
    /// shortcut: not the title of a card with more words than that, unless it stands nearest.
    fn surroundings(&self, record: Option<usize>, at: usize) -> usize {
        let mut place = self.wider(record.unwrap_or(at), at);
        for up in self.up(place) {
            if self.places[up].words.len() > 2 * NEAR {
                break;
            }
            if self.places[up].node.is_some() {
                place = up;
            }
        }
        place
    }

    /// The nearest place from `from` on outward that says anything `than` does not.
    fn wider(&self, from: usize, than: usize) -> usize {
        let more = |&up: &usize| self.places[up].node.is_some() && self.says_more(up, than);
        self.up(from).find(more).unwrap_or(0)
    }

    fn says_more(&self, place: usize, than: usize) -> bool {
        let own: HashSet<u32> = self.firm(than).collect();
        self.firm(place).any(|says| !own.contains(&says))
    }

    /// What tells a place from others.
    fn firm(&self, at: usize) -> impl Iterator<Item = u32> {
        let words = self.words[self.places[at].words.clone()].iter();
        words.filter(|word| !word.loose).map(|word| word.says)
    }

    /// The word that is the name of the place.
    fn name(&self, at: usize) -> Range<usize> {
        let start = self.places[at].words.start;
        start..start + usize::from(self.places[at].says)
    }

    /// The firm ones of the words in a place that are next to the control at `at`, hashed: `most`
    /// on each side.
    fn near(&self, place: usize, at: usize, most: usize) -> u64 {
        let (all, name) = (&self.places[place].words, self.name(at));
        let before = self.words[all.start..name.start].iter().rev().take(most);
        let after = self.words[name.end..all.end].iter().take(most);
        let says = |word: &Word| (!word.loose).then_some(word.says);
        let before: Vec<u32> = before.filter_map(says).collect();
        hash((before, after.filter_map(says).collect::<Vec<_>>()))
    }
}

/// Whether a text says how long ago something was: "3 s ago", "just now".
/// shortcut: English alone, and no hours, which move too seldom to matter. In a row with
/// another one a button has a new ref after each minute.
fn is_age(text: &str) -> bool {
    let text = text.trim();
    let Some(age) = text.strip_suffix(" ago") else {
        return text.eq_ignore_ascii_case("just now");
    };
    let unit = age.trim_start_matches(|c: char| c.is_ascii_digit());
    let units = [
        "s", "sec", "secs", "second", "seconds", "m", "min", "mins", "minute", "minutes",
    ];
    unit.len() < age.len() && units.contains(&unit.trim_start())
}

/// A text without a masked one: how long that is changes with every key of the user.
fn shown(text: &str) -> &str {
    if text.chars().all(|c| c == '•') {
        ""
    } else {
        text
    }
}

/// A text without the numbers in it, and those, hashed and as a [`time`]. A time of day is one
/// number.
fn apart(text: &str) -> (String, Vec<(u32, Option<u32>)>) {
    let (mut bare, mut numbers) = (String::new(), Vec::new());
    let mut rest = text;
    while let Some(start) = rest.find(char::is_numeric) {
        let (before, from) = rest.split_at(start);
        let ends = |c: char| !(c.is_numeric() || matches!(c, '.' | ',' | ':'));
        let (number, behind) = from.split_at(from.find(ends).unwrap_or(from.len()));
        // Where the number was: "a1 b" is not "a b1".
        bare.extend([before, "\0"]);
        numbers.push((hash(number) as u32, time(number)));
        rest = behind;
    }
    bare.push_str(rest);
    (bare, numbers)
}

/// A number that is written as a time (09:45, 02:13:45), in its last unit.
fn time(number: &str) -> Option<u32> {
    let (first, rest) = number.trim_end_matches([':', '.', ',']).split_once(':')?;
    rest.split(':')
        .try_fold(first.parse().ok()?, |all: u32, part| {
            let part = part.parse().ok().filter(|_| part.len() == 2)?;
            all.checked_mul(60)?.checked_add(part)
        })
}

fn hash(of: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    of.hash(&mut hasher);
    hasher.finish()
}
