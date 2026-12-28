//! Whether an agent's Enter key goes to a field of a background tab. It can send a message
//! with no button a name could be judged by, so the field is judged by what the page calls
//! it, what is around it and the buttons beside it.

use rever_snapshot::snapshot::EnterField;

use crate::browser::{changes_own_site, deletes_or_invites, sends_pays_or_leaves};

/// Who presses the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum By {
    /// An agent that works for the user.
    Agent,
    /// A worker of a scan: of a lab, or of a site where its writes are held.
    Scan,
    /// A worker of a scan that sends forms to the user's own site.
    OwnSiteScan,
}

const SCAN_REFUSAL: &str = "Skipped: submit=true is for a search box and for a text field that \
    names or renames something and has no button that sends it. Use submit=false here. A field \
    that saves when it loses the focus is saved by pressing something beside it. Never send \
    messages or mail.";
const AGENT_REFUSAL: &str = "Enter was not pressed. In a background tab it goes to a field of a \
    form and to a plain text field that names something and sends no message. Type with \
    submit=false and press the button for it.";

/// What `by` is told instead of an Enter in `field`, whose role in the snapshot is `role`.
/// A field nothing is known about gets none: a word too many here only costs an Enter, and
/// the button beside the field still works.
pub(crate) fn enter_refusal(field: &EnterField, role: &str, by: By) -> Option<&'static str> {
    let scan = by != By::Agent;
    let refusal = if scan { SCAN_REFUSAL } else { AGENT_REFUSAL };
    // Enter presses the first button of a form. A lab is there to be changed. Everybody
    // else presses a button that deletes or orders by its name.
    let button = &field.submits;
    // "Search orders" orders nothing. "Delete search" deletes.
    let changes =
        |name: &str| deletes_or_invites(name) || (!is_search(name) && changes_own_site(name));
    let presses = (scan && sends_pays_or_leaves(button)) || (by != By::Scan && changes(button));
    if presses {
        return Some(refusal);
    }
    if field.form && (role == "searchbox" || !scan) {
        return None;
    }
    let search = role == "searchbox" || is_search(&field.named);
    let known = search || field.filled || names_a_thing(&field.named);
    // An empty field beside a delete button is where a person confirms it.
    let deletes = by == By::OwnSiteScan
        && (changes(&field.named)
            || (!field.filled && field.buttons.iter().any(|name| changes(name))));
    // A form without a button is sent by the key. It is judged as the button would be, by the
    // words of the form.
    let sent_by_key = scan && field.bare;
    let goes = (field.alone && known || sent_by_key) && !deletes && !reaches_people(field, search);
    (!goes).then_some(refusal)
}

/// Whether a field is called after something that is no message: the name of an entry, a
/// tag, a task.
fn names_a_thing(named: &str) -> bool {
    const THINGS: [&str; 25] = [
        "name", "names", "title", "tag", "tags", "label", "labels", "folder", "list", "item",
        "items", "task", "tasks", "todo", "done", "category", "code", "url", "link", "option",
        "column", "project", "group", "keyword", "keywords",
    ];
    const KOREAN: [&str; 14] = [
        "이름",
        "제목",
        "태그",
        "라벨",
        "폴더",
        "목록",
        "항목",
        "할 일",
        "할일",
        "분류",
        "카테고리",
        "코드",
        "키워드",
        "프로젝트",
    ];
    let named = named.to_lowercase();
    words(&named).any(|word| THINGS.contains(&word))
        || KOREAN.iter().any(|part| named.contains(part))
}

/// Whether an Enter in `field` may send something to somebody. A `search` through messages
/// or people sends nothing.
fn reaches_people(field: &EnterField, search: bool) -> bool {
    const SEND_WORDS: [&str; 5] = ["send", "dm", "sms", "share", "ask"];
    const SENDS: [&str; 16] = [
        "reply",
        "replies",
        "invit",
        "subscri",
        "newsletter",
        "publish",
        "보내",
        "전송",
        "발송",
        "답장",
        "답글",
        "초대",
        "구독",
        "문의",
        "게시하",
        "공유",
    ];
    const TALKS: [&str; 28] = [
        "messag",
        "chat",
        "talk",
        "comment",
        "cmt",
        "conversation",
        "mail",
        "inbox",
        "compose",
        "feedback",
        "review",
        "guestbook",
        "contact",
        "메시지",
        "메세지",
        "채팅",
        "대화",
        "톡",
        "댓글",
        "코멘트",
        "메일",
        "쪽지",
        "피드백",
        "의견",
        "후기",
        "리뷰",
        "방명록",
        "등록",
    ];
    const PEOPLE: [&str; 14] = [
        "people",
        "person",
        "member",
        "teammate",
        "collaborat",
        "recipient",
        "participant",
        "friend",
        "멤버",
        "참여자",
        "받는",
        "수신",
        "친구",
        "사람",
    ];
    // "내보내기" is an export and holds "보내".
    let plain = |text: &str| text.to_lowercase().replace("내보내기", "");
    let holds = |text: &str, parts: &[&str]| {
        let text = plain(text);
        parts.iter().any(|part| text.contains(part))
    };
    let sends = |text: &str| {
        words(&plain(text)).any(|word| SEND_WORDS.contains(&word)) || holds(text, &SENDS)
    };
    // On a button. A box of that name holds a post, and its field may rename it.
    let posts = |text: &str| words(&plain(text)).any(|word| word == "post");
    let button = |name: &String| {
        sends_pays_or_leaves(name)
            || sends(name)
            || (!is_search(name) && (posts(name) || holds(name, &TALKS)))
    };
    let talks =
        holds(&field.named, &TALKS) || holds(&field.around, &TALKS) || holds(&field.named, &PEOPLE);
    sends_pays_or_leaves(&field.named)
        || sends(&field.named)
        || sends(&field.around)
        || (!search && talks)
        || field.buttons.iter().any(button)
}

/// Whether a name begins or ends with a word for looking something up.
fn is_search(name: &str) -> bool {
    const LOOKS: [&str; 7] = ["search", "find", "filter", "검색", "찾기", "조회", "필터"];
    let name = name.to_lowercase();
    let first = words(&name).next();
    let last = words(&name).last();
    first.is_some_and(|word| LOOKS.contains(&word))
        || last.is_some_and(|word| LOOKS.contains(&word))
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [By; 3] = [By::Agent, By::Scan, By::OwnSiteScan];

    /// A field in no form with a name and nothing else around it.
    fn lone(named: &str) -> EnterField {
        EnterField {
            line: true,
            alone: true,
            named: named.to_owned(),
            ..EnterField::default()
        }
    }

    fn goes(field: &EnterField, role: &str, by: By) -> bool {
        enter_refusal(field, role, by).is_none()
    }

    #[test]
    fn enter_goes_to_a_field_that_names_something() {
        // A rename field has the old name in it and often no label.
        let rename = EnterField {
            filled: true,
            buttons: vec!["Delete".to_owned(), "Cancel".to_owned()],
            around: "items row post".to_owned(),
            ..lone("")
        };
        for by in ALL {
            assert!(goes(&rename, "textbox", by), "{by:?}");
            for named in [
                "New tag",
                "What needs to be done?",
                "Postal code",
                "새 항목",
            ] {
                assert!(goes(&lone(named), "textbox", by), "{named} {by:?}");
            }
        }
    }

    #[test]
    fn enter_never_goes_to_a_field_that_may_send_a_message() {
        let around = |around: &str| EnterField {
            around: around.to_owned(),
            filled: true,
            ..lone("Name")
        };
        let beside = |button: &str| EnterField {
            buttons: vec!["Emoji".to_owned(), button.to_owned()],
            filled: true,
            ..lone("Name")
        };
        assert!(
            goes(&around("row"), "textbox", By::Scan)
                && goes(&beside("Cancel"), "textbox", By::Scan)
        );
        let named = [
            "Message title",
            "Comment on this item",
            "Reply to the task",
            "Invite by name",
            "Find people to invite",
            "Email address of the project",
            "DM name",
            "Member name",
            "메시지 제목",
            "이 항목에 댓글 남기기",
            "쪽지 제목",
            "받는 사람 이름",
        ];
        let fields = named.map(lone).into_iter().chain([
            around("chat-input box"),
            around("thread MessageComposer"),
            around("form /api/newsletter"),
            around("talk_area"),
            around("row 김민수님과의 1:1 톡"),
            beside("Send"),
            beside("btn send"),
            beside("Post"),
            beside("Comment"),
            beside("전송"),
            beside("Pay now"),
        ]);
        for field in fields {
            for by in ALL {
                assert!(!goes(&field, "textbox", by), "{field:?} {by:?}");
            }
        }
    }

    #[test]
    fn a_field_nothing_is_known_about_gets_no_enter() {
        for named in ["", "Aa", "Say something", "Type here", "내용을 입력하세요"] {
            for by in ALL {
                assert!(!goes(&lone(named), "textbox", by), "{named} {by:?}");
            }
        }
        let editor_beside = EnterField {
            alone: false,
            ..lone("Title")
        };
        assert!(!goes(&editor_beside, "textbox", By::Agent));
    }

    #[test]
    fn a_search_sends_none_and_an_invitation_by_search_does() {
        for named in [
            "Search messages",
            "Find a contact",
            "메일 검색",
            "Filter chats",
        ] {
            assert!(goes(&lone(named), "textbox", By::Scan), "{named}");
        }
        assert!(goes(&lone(""), "searchbox", By::Scan));
        let invites = EnterField {
            buttons: vec!["초대".to_owned()],
            ..lone("이름")
        };
        for field in [lone("초대할 사람 검색"), invites] {
            assert!(!goes(&field, "searchbox", By::Scan), "{field:?}");
        }
    }

    #[test]
    fn a_field_with_a_button_of_its_own_gets_no_enter_from_a_scan() {
        let field = |submits: &str| EnterField {
            form: true,
            alone: false,
            submits: submits.to_owned(),
            ..lone("Name")
        };
        assert!(!goes(&field("Save"), "textbox", By::Scan));
        // The user's agent sends the form it filled, as before, but presses no button that
        // deletes something without having named it.
        assert!(goes(&field("Save"), "textbox", By::Agent));
        assert!(goes(&field("Send"), "textbox", By::Agent));
        assert!(!goes(&field("Remove photo"), "textbox", By::Agent));
    }

    #[test]
    fn a_search_box_gets_it_unless_its_form_presses_another_button() {
        let search = |submits: &str| EnterField {
            form: true,
            submits: submits.to_owned(),
            ..EnterField::default()
        };
        for submits in ["", "Search", "Search orders", "주문 검색", "Go"] {
            assert!(
                goes(&search(submits), "searchbox", By::OwnSiteScan),
                "{submits}"
            );
        }
        // One form around the whole page: its first button is not the search's. The last
        // one shows an icon, and its id says what it does.
        for submits in ["Log out", "Send", "Pay now", "btn Logout"] {
            assert!(!goes(&search(submits), "searchbox", By::Scan), "{submits}");
        }
        assert!(goes(&search("Delete"), "searchbox", By::Scan));
        assert!(!goes(&search("Delete"), "searchbox", By::OwnSiteScan));
        // A search word does not lift what else the button does.
        for submits in [
            "Delete search",
            "Remove filter",
            "필터 삭제",
            "검색 기록 삭제",
        ] {
            assert!(
                !goes(&search(submits), "searchbox", By::OwnSiteScan),
                "{submits}"
            );
            assert!(!goes(&search(submits), "searchbox", By::Agent), "{submits}");
        }
        for submits in [
            "Search and send",
            "Find and pay now",
            "Log out of search",
            "전송 검색",
        ] {
            for by in [By::Scan, By::OwnSiteScan] {
                assert!(!goes(&search(submits), "searchbox", by), "{submits} {by:?}");
            }
        }
        // The same for the buttons beside a search box in no form.
        let beside = |button: &str| EnterField {
            buttons: vec![button.to_owned()],
            ..lone("Search")
        };
        assert!(goes(&beside("Search orders"), "searchbox", By::OwnSiteScan));
        assert!(!goes(
            &beside("Delete search"),
            "searchbox",
            By::OwnSiteScan
        ));
        assert!(!goes(&beside("Search and send"), "searchbox", By::Scan));
    }

    #[test]
    fn an_own_site_loses_nothing_to_an_enter() {
        let confirm = EnterField {
            buttons: vec!["Delete project".to_owned()],
            ..lone("Type the project name")
        };
        assert!(!goes(&confirm, "textbox", By::OwnSiteScan));
        assert!(!goes(
            &lone("Type the name to delete it"),
            "textbox",
            By::OwnSiteScan
        ));
        // A lab is there to be changed.
        assert!(goes(&confirm, "textbox", By::Scan));
    }

    #[test]
    fn a_form_without_a_button_is_sent_by_the_key_in_a_scan() {
        let field = |around: &str| EnterField {
            line: true,
            form: true,
            bare: true,
            named: "Amount".to_owned(),
            around: around.to_owned(),
            ..EnterField::default()
        };
        let stock = field("stock count press enter");
        for by in [By::Scan, By::OwnSiteScan] {
            assert_eq!(enter_refusal(&stock, "textbox", by), None, "{by:?}");
            // A button beside it is the way, and words for people are read as before.
            let with_button = EnterField {
                bare: false,
                ..stock.clone()
            };
            assert!(enter_refusal(&with_button, "textbox", by).is_some());
            let message = field("message to a friend");
            assert!(enter_refusal(&message, "textbox", by).is_some());
        }
    }
}
