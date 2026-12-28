//! What the name of a control says about the language of its site. A control that changes it
//! gives every other one another name, and a scan takes them all for new.

/// A language: its code, its English name when that is not its own, and its own names.
type Language = (&'static str, &'static str, &'static [&'static str]);

const LANGUAGES: [Language; 37] = [
    (
        "ar",
        "arabic",
        &[
            "\u{627}\u{644}\u{639}\u{631}\u{628}\u{64a}\u{629}",
            "\u{639}\u{631}\u{628}\u{64a}",
        ],
    ),
    (
        "bg",
        "bulgarian",
        &["\u{431}\u{44a}\u{43b}\u{433}\u{430}\u{440}\u{441}\u{43a}\u{438}"],
    ),
    ("cs", "czech", &["\u{10d}e\u{161}tina", "\u{10d}esky"]),
    ("da", "danish", &["dansk"]),
    ("de", "german", &["deutsch"]),
    (
        "el",
        "greek",
        &["\u{3b5}\u{3bb}\u{3bb}\u{3b7}\u{3bd}\u{3b9}\u{3ba}\u{3ac}"],
    ),
    ("en", "", &["english"]),
    ("es", "spanish", &["espa\u{f1}ol", "castellano"]),
    ("et", "estonian", &["eesti"]),
    ("fa", "persian", &["\u{641}\u{627}\u{631}\u{633}\u{6cc}"]),
    ("fi", "finnish", &["suomi"]),
    ("fr", "french", &["fran\u{e7}ais"]),
    ("he", "hebrew", &["\u{5e2}\u{5d1}\u{5e8}\u{5d9}\u{5ea}"]),
    (
        "hi",
        "hindi",
        &[
            "\u{939}\u{93f}\u{928}\u{94d}\u{926}\u{940}",
            "\u{939}\u{93f}\u{902}\u{926}\u{940}",
        ],
    ),
    ("hr", "croatian", &["hrvatski"]),
    ("hu", "hungarian", &["magyar"]),
    ("id", "indonesian", &["bahasa"]),
    ("it", "italian", &["italiano"]),
    ("ja", "japanese", &["\u{65e5}\u{672c}\u{8a9e}"]),
    ("ko", "korean", &["\u{d55c}\u{ad6d}\u{c5b4}"]),
    ("lt", "lithuanian", &["lietuvi\u{173}"]),
    ("lv", "latvian", &["latvie\u{161}u"]),
    ("nl", "dutch", &["nederlands"]),
    ("no", "norwegian", &["norsk", "bokm\u{e5}l"]),
    ("pl", "polish", &["polski"]),
    ("pt", "portuguese", &["portugu\u{ea}s"]),
    ("ro", "romanian", &["rom\u{e2}n\u{103}"]),
    (
        "ru",
        "russian",
        &["\u{440}\u{443}\u{441}\u{441}\u{43a}\u{438}\u{439}"],
    ),
    ("sk", "slovak", &["sloven\u{10d}ina"]),
    ("sl", "slovenian", &["sloven\u{161}\u{10d}ina"]),
    (
        "sr",
        "serbian",
        &["\u{441}\u{440}\u{43f}\u{441}\u{43a}\u{438}", "srpski"],
    ),
    ("sv", "swedish", &["svenska"]),
    (
        "th",
        "thai",
        &[
            "\u{e44}\u{e17}\u{e22}",
            "\u{e20}\u{e32}\u{e29}\u{e32}\u{e44}\u{e17}\u{e22}",
        ],
    ),
    ("tr", "turkish", &["t\u{fc}rk\u{e7}e"]),
    (
        "uk",
        "ukrainian",
        &["\u{443}\u{43a}\u{440}\u{430}\u{457}\u{43d}\u{441}\u{44c}\u{43a}\u{430}"],
    ),
    ("vi", "vietnamese", &["ti\u{1ebf}ng", "vi\u{1ec7}t"]),
    (
        "zh",
        "chinese",
        &[
            "\u{4e2d}\u{6587}",
            "\u{7b80}\u{4f53}\u{4e2d}\u{6587}",
            "\u{7e41}\u{9ad4}\u{4e2d}\u{6587}",
            "\u{7e41}\u{4f53}\u{4e2d}\u{6587}",
        ],
    ),
];

/// The word for language in some of them.
const LANGUAGE: [&str; 25] = [
    "idioma",
    "idiomas",
    "j\u{119}zyk",
    "kieli",
    "lang",
    "language",
    "languages",
    "langue",
    "langues",
    "limba",
    "lingua",
    "lingue",
    "locale",
    "nyelv",
    "sprache",
    "sprachen",
    "sprog",
    "spr\u{e5}k",
    "taal",
    "\u{43c}\u{43e}\u{432}\u{430}",
    "\u{44f}\u{437}\u{44b}\u{43a}",
    "\u{8a00}\u{8a9e}",
    "\u{8a9e}\u{8a00}",
    "\u{8bed}\u{8a00}",
    "\u{c5b8}\u{c5b4}",
];

/// What stands beside the name of a language on a control that changes to it.
const BESIDE: [&str; 23] = [
    "auf",
    "change",
    "choose",
    "current",
    "display",
    "in",
    "interface",
    "page",
    "select",
    "set",
    "show",
    "site",
    "switch",
    "the",
    "this",
    "to",
    "ui",
    "use",
    "view",
    "website",
    "w\u{e4}hlen",
    "\u{bcc0}\u{acbd}",
    "\u{c120}\u{d0dd}",
];

/// The lands behind it: `English (United Kingdom)`.
const LANDS: [&str; 27] = [
    "american",
    "argentina",
    "brasil",
    "brazil",
    "british",
    "canada",
    "espa\u{f1}a",
    "france",
    "gb",
    "indonesia",
    "international",
    "kingdom",
    "latinoam\u{e9}rica",
    "mexico",
    "m\u{e9}xico",
    "portugal",
    "schweiz",
    "simplified",
    "states",
    "traditional",
    "uk",
    "united",
    "us",
    "usa",
    "\u{7b80}\u{4f53}",
    "\u{7e41}\u{4f53}",
    "\u{7e41}\u{9ad4}",
];

/// What a control has to do with the language of the site, by its name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Tongue {
    #[default]
    Nothing,
    /// It has the name of this language, in that language itself.
    Is(&'static str),
    /// It has its code or its English name, which can be another thing: `IT`, `Polish`. It is
    /// the language beside another one ([`Self::with`]).
    Maybe(&'static str),
    /// It has several of them, or it is the list of the languages.
    All,
}

impl Tongue {
    /// Whether the control changes the language of a page that shows controls with `others`.
    pub(crate) fn with(self, others: impl IntoIterator<Item = Self>) -> bool {
        let named = |it: Self| match it {
            Self::Is(code) | Self::Maybe(code) => Some(code),
            Self::Nothing | Self::All => None,
        };
        match self {
            Self::Nothing => false,
            Self::Is(_) | Self::All => true,
            Self::Maybe(own) => {
                let mut others = others.into_iter().filter_map(named);
                others.any(|other| other != own)
            }
        }
    }

    /// Whether it is the name of the language `lang` of a page: `de` or `de-AT`.
    pub(crate) fn is_of(self, lang: &str) -> bool {
        match self {
            Self::Is(code) | Self::Maybe(code) => code == code_of(lang),
            Self::Nothing | Self::All => false,
        }
    }
}

/// The code of the language that `name` is the name of: `de` of `Deutsch`.
pub fn language_named(name: &str) -> Option<&'static str> {
    match tongue_in(name, false) {
        Tongue::Is(code) | Tongue::Maybe(code) => Some(code),
        Tongue::Nothing | Tongue::All => None,
    }
}

/// Whether the languages `a` and `b` of two pages are one: `en` and `en-US` are, `zh-CN` and
/// `zh-TW` are not.
pub(crate) fn are_one(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    let within = |a: &str, b: &str| {
        let rest = a.strip_prefix(b);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '_']))
    };
    within(&a, &b) || within(&b, &a)
}

/// `url` without the part that says its language, and that language: the shop at `/ko/cart`, at
/// `/en/cart` and at `/cart?lang=de` is one. `None` for an address that says none.
pub fn without_language(url: &str) -> Option<(String, String)> {
    // Codes that are a word of an address as well: `/it/tickets`, `/my/orders`.
    const WORDS: [&str; 9] = ["ar", "he", "hi", "id", "it", "no", "sk", "sl", "sr"];
    const NAMES: [&str; 6] = ["hl", "lang", "language", "lng", "locale", "lc"];
    let of = |part: &str| {
        let (code, land) = part.split_once(['-', '_']).unwrap_or((part, ""));
        let plain = code.len() == 2 && land.len() <= 4 && land.chars().all(char::is_alphanumeric);
        let known = LANGUAGES
            .iter()
            .any(|(known, ..)| *known == code.to_ascii_lowercase());
        (plain && known).then(|| part.to_ascii_lowercase())
    };
    let mut parsed = url::Url::parse(url).ok()?;
    let named = |name: &str| NAMES.contains(&name.to_ascii_lowercase().as_str());
    let by_name = parsed
        .query_pairs()
        .find_map(|(name, value)| named(&name).then(|| of(&value)).flatten());
    if let Some(lang) = by_name {
        let others: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(name, _)| !named(name))
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        parsed.set_query(None);
        if !others.is_empty() {
            parsed.query_pairs_mut().extend_pairs(others);
        }
        return Some((parsed.to_string(), lang));
    }
    let first = parsed
        .path()
        .split('/')
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    if let Some(lang) = of(&first).filter(|lang| !WORDS.contains(&lang.as_str())) {
        let rest = parsed.path()[1 + first.len()..].to_owned();
        parsed.set_path(if rest.is_empty() { "/" } else { &rest });
        return Some((parsed.to_string(), lang));
    }
    let host = parsed.host_str()?.to_owned();
    let (label, rest) = host.split_once('.')?;
    let lang = of(label).filter(|lang| !WORDS.contains(&lang.as_str()) && rest.contains('.'))?;
    parsed.set_host(Some(rest)).ok()?;
    Some((parsed.to_string(), lang))
}

/// The code of the language `lang` as a page names it: `de` of `de-AT`.
pub fn code_of(lang: &str) -> String {
    let code = lang.split(['-', '_']).next().unwrap_or(lang);
    match code.to_ascii_lowercase().as_str() {
        "nb" | "nn" => "no".to_owned(),
        code => code.to_owned(),
    }
}

/// What the words `name` say about the language of the site. `list`: they are the name of a
/// list to choose from.
pub(crate) fn tongue_in(name: &str, list: bool) -> Tongue {
    // A flag before the name is none of its words.
    let words = name.split(|c: char| {
        c.is_whitespace()
            || c.is_ascii_punctuation()
            || "\u{b7}\u{2022}\u{2013}\u{2014}".contains(c)
    });
    let words: Vec<&str> = words
        .filter(|word| word.chars().any(char::is_alphabetic))
        .collect();
    // More of them are a sentence.
    if words.is_empty() || words.len() > 8 {
        return Tongue::Nothing;
    }
    let (mut own, mut codes, mut says) = (false, Vec::new(), false);
    for word in &words {
        let small = word.to_lowercase();
        let small = small.trim_matches(|c: char| !c.is_alphanumeric());
        let is_code = word.len() == 2 && (words.len() == 1 || *word == word.to_uppercase());
        let language = LANGUAGES.iter().find(|(code, english, names)| {
            names.contains(&small) || *english == small || is_code && *code == small
        });
        if LANGUAGE.contains(&small) {
            says = true;
        } else if let Some((code, _, names)) = language {
            own |= names.contains(&small);
            if !codes.contains(code) {
                codes.push(*code);
            }
        } else if !BESIDE.contains(&small) && !LANDS.contains(&small) {
            return Tongue::Nothing;
        }
    }
    match codes[..] {
        [] if says && list => Tongue::All,
        [] => Tongue::Nothing,
        [code] if own || says => Tongue::Is(code),
        [code] => Tongue::Maybe(code),
        _ => Tongue::All,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_of_a_language_is_known_in_its_own_words() {
        let is = |name: &str| tongue_in(name, false);
        for (name, code) in [
            ("Deutsch", "de"),
            ("ENGLISH", "en"),
            ("English (United Kingdom)", "en"),
            ("\u{1f1eb}\u{1f1f7} Fran\u{e7}ais", "fr"),
            ("Fran\u{e7}ais \u{2014} FR", "fr"),
            ("Switch to English", "en"),
            ("Language: DE", "de"),
            ("\u{d55c}\u{ad6d}\u{c5b4}", "ko"),
            ("Portugu\u{ea}s (Brasil)", "pt"),
            ("Ti\u{1ebf}ng Vi\u{1ec7}t", "vi"),
        ] {
            assert_eq!(is(name), Tongue::Is(code), "{name}");
        }
        for (name, code) in [("DE", "de"), ("de", "de"), ("Polish", "pl"), ("IT", "it")] {
            assert_eq!(is(name), Tongue::Maybe(code), "{name}");
        }
        for name in ["EN / DE", "English | Deutsch"] {
            assert_eq!(is(name), Tongue::All, "{name}");
        }
        for name in [
            "",
            "Language",
            "Save",
            "English lessons",
            "Polish the text",
            "Go",
            "Export IT assets",
            "In",
            "United States",
            "12",
        ] {
            assert_eq!(is(name), Tongue::Nothing, "{name}");
        }
        for (name, tongue) in [
            ("Language", Tongue::All),
            ("Select language", Tongue::All),
            ("\u{c5b8}\u{c5b4}", Tongue::All),
            ("Programming language", Tongue::Nothing),
            ("Status", Tongue::Nothing),
        ] {
            assert_eq!(tongue_in(name, true), tongue, "{name}");
        }
    }

    #[test]
    fn a_word_with_another_sense_is_a_language_beside_another_one() {
        let polish = tongue_in("Polish", false);
        assert!(!polish.with([Tongue::Nothing, polish]));
        assert!(polish.with([Tongue::Nothing, Tongue::Is("en")]));
        assert!(Tongue::Is("en").with([]) && Tongue::All.with([]));
        assert!(!Tongue::Nothing.with([polish, Tongue::Is("en")]));
        assert!(polish.is_of("pl-PL") && !polish.is_of("en"));
        assert!(Tongue::Is("no").is_of("nb") && !Tongue::All.is_of("pl"));
        assert_eq!(language_named("Deutsch"), Some("de"));
        assert_eq!(language_named("All"), None);
    }

    #[test]
    fn a_page_in_two_languages_is_one_page() {
        for (url, page, lang) in [
            (
                "https://a.test/ko/cart?a=1",
                "https://a.test/cart?a=1",
                "ko",
            ),
            ("https://a.test/en-US/cart", "https://a.test/cart", "en-us"),
            ("https://a.test/de", "https://a.test/", "de"),
            (
                "https://a.test/cart?lang=ja&a=1",
                "https://a.test/cart?a=1",
                "ja",
            ),
            ("https://a.test/cart?hl=fr", "https://a.test/cart", "fr"),
            ("https://en.a.test/cart", "https://a.test/cart", "en"),
        ] {
            let found = without_language(url);
            assert_eq!(found, Some((page.to_owned(), lang.to_owned())), "{url}");
        }
        for url in [
            "https://a.test/cart",
            "https://a.test/it/tickets",
            "https://a.test/my/orders",
            "https://a.test/orders/de",
            "https://a.test/cart?lang=big",
            "http://127.0.0.1:8080/x",
        ] {
            assert_eq!(without_language(url), None, "{url}");
        }
    }

    #[test]
    fn a_land_makes_no_other_language_of_one() {
        assert!(are_one("en", "en-US") && are_one("EN-us", "en") && are_one("de", "de"));
        assert!(!are_one("zh-CN", "zh-TW") && !are_one("de", "en") && !are_one("fi", "fil"));
    }

    #[test]
    fn the_words_are_small_and_sorted_by_code() {
        assert!(LANGUAGES.is_sorted_by_key(|(code, ..)| code));
        let own = LANGUAGES.iter().flat_map(|(_, _, names)| *names);
        let words = own.chain(&LANGUAGE).chain(&BESIDE).chain(&LANDS);
        for word in words {
            assert_eq!(word.to_lowercase(), *word);
        }
    }
}
