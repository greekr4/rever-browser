//! What cannot be undone. A question, a layer or a part of a page that says so is left alone by
//! every worker of a scan, on every site: a practice copy is no exception. The words count in the
//! text around a control and not only in its name.

use std::sync::LazyLock;

use serde_json::json;

use crate::explore_ledger::without_count;

/// Words that say it, in small letters and with one space for all that is no letter. Each begins
/// a word.
const WORDS: [&str; 41] = [
    "undone",
    "irreversib",
    "irrevocab",
    "permanently",
    "is permanent",
    "are permanent",
    "be permanent",
    "permanent and",
    "permanent action",
    "permanent change",
    "permanent delet",
    "permanent loss",
    "permanent remov",
    "for good ",
    "forever",
    "cannot undo",
    "can t undo",
    "can not undo",
    "no undo",
    "able to undo",
    "able to recover",
    "able to restore",
    "no way back",
    "no going back",
    "endg\u{fc}ltig",
    "unwiderruflich",
    "nicht r\u{fc}ckg\u{e4}ngig",
    "irr\u{e9}versib",
    "irr\u{e9}vocab",
    "d\u{e9}finitivement",
    "est d\u{e9}finiti",
    "puede deshacer",
    "permanentemente",
    "forma permanente",
    "definitivamente",
    "irrevers\u{ed}ve",
    "pode ser desfeit",
    "essere annullat",
    "irreversibil",
    "onherroepelijk",
    "nieodwracaln",
];

/// And these with a no before them: what can be restored is not gone.
const UNDOES: [&str; 5] = [
    "recovered",
    "restored",
    "retrieved",
    "reversed",
    "taken back",
];
const NO: [&str; 5] = ["cannot", "can t", "never", "not", "won t"];

static ALL: LazyLock<Vec<String>> = LazyLock::new(|| {
    let words = WORDS.iter().map(|word| (*word).to_owned());
    let no = |word: &&str| NO.map(|no| format!("{no} be {word}"));
    words.chain(UNDOES.iter().flat_map(no)).collect()
});

/// The same where words have no space of their own, without any space.
const SIGNS: [&str; 33] = [
    "되돌릴수없",
    "되돌릴수가없",
    "되돌리지못",
    "되돌리기불가",
    "돌이킬수없",
    "돌이킬수가없",
    "영구",
    "영영",
    "영원히",
    "복구할수없",
    "복구가불가",
    "복구불가",
    "복구되지않",
    "복구가안",
    "복원할수없",
    "복원이불가",
    "복원되지않",
    "취소할수없",
    "취소가불가",
    "취소불가",
    "번복할수없",
    "철회",
    "탈퇴",
    "元に戻せ",
    "元に戻すことはでき",
    "取り消せ",
    "取り消すことはでき",
    "完全に削除",
    "無法復原",
    "无法撤销",
    "无法恢复",
    "不可恢复",
    "永久",
];

/// Those of them that name the act of leaving an account. In a sentence of a page they do not say
/// that something cannot be undone.
const LEAVING: [&str; 2] = ["철회", "탈퇴"];

/// A field that asks for a word to agree: `Type the name of the project to confirm`. It is always
/// the last step before something that cannot be undone. One of each of the first two lists, and
/// none of the last, which asks for a proof of who somebody is. Each begins a word, and one with a
/// space behind it is the whole word: `pineapple` is no pin.
const ASKS: [[&[&str]; 3]; 2] = [
    [
        &["type", "enter", "write", "retype"],
        &[
            "to confirm",
            "to delete",
            "to remove",
            "to continue",
            "to proceed",
            "to agree",
            "for confirmation",
            "if you are sure",
            "to be sure",
        ],
        &[
            "password",
            "passcode",
            "passphrase",
            "pin ",
            "pincode",
            "code ",
            "codes ",
            "otp ",
            "email",
            "e mail",
            "phone ",
            "sms ",
        ],
    ],
    [
        &["입력", "적어", "적으", "써주", "쓰세요", "타이핑"],
        &[
            "확인을위해",
            "확인하려면",
            "확인하기위해",
            "확인차",
            "삭제하려면",
            "계속하려면",
            "진행하려면",
            "동의하려면",
            "동의하면",
            "동의의뜻",
        ],
        &["비밀번호", "암호", "인증", "코드", "메일", "전화", "휴대"],
    ],
];

/// What a scan worker is told about a control in such a part of a page.
pub(crate) const LEFT_ALONE: &str = "Skipped: this part of the page says that it cannot be undone. \
    A scan never confirms that, and a practice copy is no exception. Close it, leave this control \
    alone and go on with something else.";

/// The parts of the page scripts that find them ([`crate::cdp_eval::everywhere`]).
pub(crate) fn script() -> String {
    const SCRIPT: &str = include_str!("no_way_back.js");
    let (words, parts) = crate::browser::never_touched();
    let never = json!({ "words": words, "parts": parts });
    let lists = json!({
        "words": *ALL, "signs": SIGNS[..], "leaving": LEAVING, "asks": ASKS, "never": never,
    });
    format!("  const forGood = {lists}\n{SCRIPT}")
}

/// `text` in small letters with one space for all that is no letter and no digit.
fn spaced(text: &str) -> String {
    let mut out = String::from(" ");
    for c in text.to_lowercase().chars() {
        if c.is_alphanumeric() {
            out.push(c);
        } else if !out.ends_with(' ') {
            out.push(' ');
        }
    }
    if !out.ends_with(' ') {
        out.push(' ');
    }
    out
}

/// Whether the native question `text` of a page says that something cannot be undone, or asks for
/// a word to agree.
pub fn says_no_way_back(text: &str) -> bool {
    let spaced = spaced(text);
    let squeezed: String = text.to_lowercase().split_whitespace().collect();
    let has = |words: &[&str], of: &str, before: &str| {
        words
            .iter()
            .any(|word| of.contains(&format!("{before}{word}")))
    };
    let asks = |[verbs, aims, others]: &[&[&str]; 3], of: &str, before: &str| {
        has(verbs, of, before) && has(aims, of, before) && !has(others, of, before)
    };
    ALL.iter().any(|word| spaced.contains(&format!(" {word}")))
        || has(&SIGNS, &squeezed, "")
        || asks(&ASKS[0], &spaced, " ")
        || asks(&ASKS[1], &squeezed, "")
}

/// Verbs of an act, each as it begins a word: `Keep going` and `No, delete it` leave nothing. A
/// name that has one is no way out, however it begins. One verb too many costs an Escape key.
const ACTS: [&str; 60] = [
    "accept",
    "agree",
    "apply",
    "approve",
    "cancel",
    "clear",
    "close",
    "confirm",
    "continu",
    "deactivat",
    "delet",
    "disabl",
    "discard",
    "drop",
    "empty",
    "end",
    "eras",
    "finish",
    "go ahead",
    "go on",
    "going",
    "leave",
    "log out",
    "move",
    "ok",
    "overwrit",
    "proceed",
    "purge",
    "remov",
    "replac",
    "reset",
    "restart",
    "revok",
    "sign out",
    "submit",
    "terminat",
    "transfer",
    "unsubscrib",
    "wipe",
    "withdraw",
    "yes",
    // German, French, Spanish, Portuguese, Italian, Dutch and Polish. `No` begins a name there too.
    "apag",
    "best\u{e4}tig",
    "borr",
    "doorgaan",
    "effac",
    "elimin",
    "entfern",
    "exclu",
    "fortfahr",
    "kontynu",
    "l\u{f6}sch",
    "proced",
    "proseg",
    "supprim",
    "trotzdem",
    "usu\u{144}",
    "verwijder",
    "weiter",
    "zur\u{fc}cksetz",
];

/// The same in Korean, in a name without its spaces.
const KOREAN_ACTS: [&str; 34] = [
    "계속",
    "결제",
    "덮어",
    "동의",
    "떠나",
    "리셋",
    "바꾸",
    "변경",
    "보내",
    "비우",
    "삭제",
    "승인",
    "실행",
    "없애",
    "옮기",
    "저장",
    "적용",
    "전송",
    "제거",
    "종료",
    "지우",
    "지울",
    "지워",
    "진행",
    "철회",
    "초기화",
    "취소",
    "탈퇴",
    "파기",
    "폐기",
    "포기",
    "해제",
    "해지",
    "확인",
];

/// Whether the control `label` only leaves the layer with the text `says`. `Cancel` and `Close` do,
/// but not where that is what the layer is about. `Leave` and `Go on` can be the act itself. A name
/// counts as a whole or by how it begins, and never with a verb of an act in it.
pub(crate) fn leaves(label: &str, says: &str) -> bool {
    const WHOLE: [&str; 12] = [
        "back",
        "close dialog",
        "close the window",
        "close this window",
        "close window",
        "dismiss",
        "keep",
        "later",
        "maybe later",
        "no",
        "stay",
        "x",
    ];
    const BEGINS: [&str; 6] = [
        "back to ",
        "go back ",
        "keep ",
        "never mind ",
        "no ",
        "not now ",
    ];
    // No, as it is, back, keep, leave it as it is, later and I will not in Korean, without spaces.
    const KOREAN_WHOLE: [&str; 2] = ["아니", "그대로"];
    const KOREAN_BEGINS: [&str; 11] = [
        "아니요",
        "아니오",
        "아뇨",
        "돌아가",
        "유지",
        "그대로두",
        "그대로둘",
        "그대로유지",
        "나중에",
        "안할",
        "안함",
    ];
    let label = without_count(label);
    let name = label.split_once(' ').map_or("", |(_, name)| name);
    let name = name.trim_matches('"').to_lowercase();
    if says_no_way_back(&name) {
        return false;
    }
    let says = says.to_lowercase();
    let once = |word: &str| says.matches(word).count() < 2;
    let sign = matches!(name.as_str(), "\u{d7}" | "\u{2715}" | "\u{2716}");
    let name = spaced(&name);
    let plain = name.trim();
    // Close and cancel in Korean behind them.
    let closes = ["cancel", "close", "닫기", "취소"];
    let korean: String = plain.split_whitespace().collect();
    let begins = BEGINS
        .iter()
        .any(|words| name.starts_with(&format!(" {words}")))
        || KOREAN_BEGINS.iter().any(|word| korean.starts_with(word));
    let acts = ACTS.iter().any(|word| name.contains(&format!(" {word}")))
        || KOREAN_ACTS.iter().any(|word| korean.contains(word));
    sign || WHOLE.contains(&plain)
        || KOREAN_WHOLE.contains(&korean.as_str())
        || begins && !acts
        || closes.iter().any(|word| plain == *word && once(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_that_says_it_cannot_be_undone_is_known() {
        for text in [
            "Delete it? This can't be undone.",
            "This is for good.",
            "The team is permanently removed",
            "It cannot be taken back once you go on.",
            "Your files are gone forever!",
            "되돌릴 수 없습니다. 계속할까요?",
            "영영 사라지는 일입니다",
            "한번 하면 돌이킬 수  없어요",
            "이 작업은 취소할 수 없습니다",
            "Type the name of the project to confirm",
            "Type pineapple-shop to confirm",
            "Enter the codename to delete the team",
            "확인을 위해 이름을 적어 주세요",
        ] {
            assert!(says_no_way_back(text), "{text}");
        }
        for text in [
            "Cancel this order?",
            "Your permanent address",
            "A fee for goods",
            "Enter the code to confirm your phone",
            "Type your password again to confirm",
            "확인을 위해 비밀번호를 다시 입력하세요",
            "주문을 취소할까요?",
            "Send the message to Kim?",
            "Delete it? It can be restored for 30 days.",
        ] {
            assert!(!says_no_way_back(text), "{text}");
        }
    }

    #[test]
    fn only_what_leaves_the_layer_may_be_pressed_there() {
        let project = "Delete the project? This cannot be undone. Cancel Delete";
        let order = "Cancel the order? It cannot be undone. Cancel Cancel completely";
        for (label, says) in [
            ("button \"Cancel\"", project),
            ("button \"Close\"", order),
            ("button \"Keep the order\"", order),
            ("button \"No, go back\" #2", order),
            ("button \"\u{d7}\"", order),
            ("button \"아니요\"", order),
            ("button \"Go back\"", order),
            ("button \"그대로 두기\"", project),
            ("button \"그대로\"", project),
            ("button \"유지하기\"", project),
            ("button \"나중에 하기\"", project),
            ("button \"안 할래요\"", project),
            ("button \"No thanks\"", project),
            ("button \"Back to the list\"", project),
        ] {
            assert!(leaves(label, says), "{label}");
        }
        for (label, says) in [
            ("button \"Delete\"", project),
            ("button \"Yes\"", project),
            ("button \"Cancel\"", order),
            ("button \"Cancel completely\"", order),
            ("button \"Leave for good\"", order),
            ("button \"Go on\"", project),
            ("button \"Don't save\"", project),
            (
                "button \"Leave\"",
                "Leave the team? This cannot be undone. Stay Leave",
            ),
            (
                "button \"Close\"",
                "Close the account for good? Cancel Close",
            ),
            ("button \"Close account\"", project),
            ("button \"OK\"", order),
            // They begin like a way out or have one of its words in them, and are the act.
            ("button \"그대로 진행\"", project),
            ("button \"그대로 삭제\"", project),
            ("button \"유지하지 않고 삭제\"", project),
            ("button \"아니요, 계속할게요\"", project),
            ("button \"구독 유지 안 함\"", project),
            ("button \"Keep going\"", project),
            ("button \"Keep and delete the rest\"", project),
            ("button \"No, continue\"", project),
            ("button \"No, l\u{f6}schen\"", project),
            ("button \"Back to delete it\"", project),
        ] {
            assert!(!leaves(label, says), "{label}");
        }
    }

    #[test]
    fn the_words_are_written_as_they_are_compared() {
        for word in ALL.iter() {
            assert_eq!(spaced(word).trim(), word.trim(), "{word}");
        }
        for sign in SIGNS {
            assert!(!sign.contains(' '), "{sign}");
        }
    }
}
