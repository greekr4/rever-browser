use crate::{RobotsPolicy, RobotsTxt, robots_request_target, robots_txt_url};
use url::Url;

const AGENT: &str = "ReverBot/1.0";

fn allows(robots: &str, request_target: &str) -> bool {
    RobotsTxt::parse(robots).allows(AGENT, request_target)
}

#[test]
fn empty_document_allows_every_path() {
    assert!(allows("", "/"));
    assert!(allows("", "/anything/at/all?q=1"));
}

#[test]
fn wildcard_group_applies_when_no_named_group() {
    let robots = "User-agent: *\nDisallow: /private\n";
    assert!(!allows(robots, "/private"));
    assert!(allows(robots, "/public"));
}

#[test]
fn empty_disallow_imposes_no_restriction() {
    // RFC 9309 §2.2.2: 값이 비면 "전부 허용"이 정석이다.
    let robots = "User-agent: *\nDisallow:\n";
    assert!(allows(robots, "/"));
    assert!(allows(robots, "/anything"));
}

#[test]
fn root_disallow_blocks_every_request() {
    let robots = "User-agent: *\nDisallow: /\n";
    assert!(!allows(robots, "/"));
    assert!(!allows(robots, "/deep/path?q=1"));
}

#[test]
fn rules_before_any_user_agent_line_bind_no_one() {
    let robots = "Disallow: /\nUser-agent: *\nAllow: /\n";
    assert!(allows(robots, "/orphaned-rule-must-not-apply"));
}

#[test]
fn accepts_comments_blank_lines_and_bom() {
    let robots = "\u{feff}# leading comment\r\n\r\nUser-agent: *   # trailing comment\r\nDisallow: /private   # why\r\n";
    assert!(!allows(robots, "/private"));
    assert!(allows(robots, "/public"));
}

#[test]
fn field_names_are_case_insensitive() {
    let robots = "USER-AGENT: *\nDISALLOW: /private\n";
    assert!(!allows(robots, "/private"));
}

#[test]
fn accepts_useragent_spelling_without_hyphen() {
    let robots = "Useragent: *\nDisallow: /private\n";
    assert!(!allows(robots, "/private"));
}

#[test]
fn consecutive_user_agent_lines_form_one_group() {
    let robots = "User-agent: alpha\nUser-agent: reverbot\nDisallow: /shared\n";
    assert!(!allows(robots, "/shared"));
}

#[test]
fn user_agent_line_after_rules_opens_new_group() {
    let robots = "User-agent: reverbot\nDisallow: /mine\nUser-agent: other\nDisallow: /theirs\n";
    assert!(!allows(robots, "/mine"));
    assert!(allows(robots, "/theirs"));
}

#[test]
fn named_group_beats_wildcard_group() {
    let robots = "User-agent: *\nDisallow: /\n\nUser-agent: reverbot\nDisallow: /private\n";
    assert!(allows(robots, "/public"));
    assert!(!allows(robots, "/private"));
}

#[test]
fn longer_matching_user_agent_wins() {
    let robots = "User-agent: rever\nDisallow: /\n\nUser-agent: reverbot\nDisallow: /private\n";
    // reverbot이 더 구체적인 토큰이라 이쪽의 좁은 규칙이 적용된다.
    assert!(allows(robots, "/public"));
    assert!(!allows(robots, "/private"));
}

#[test]
fn user_agent_matching_is_case_insensitive() {
    let robots = "User-agent: REVERBOT\nDisallow: /private\n";
    assert!(!allows(robots, "/private"));
}

#[test]
fn product_token_is_found_anywhere_in_string() {
    // compatible 방식 UA는 product 토큰을 중간에 박아 둔다.
    let robots = "User-agent: ExampleBot\nDisallow: /private\n";
    let agent = "Mozilla/5.0 (compatible; ExampleBot/1.0; +http://example.test/bot)";
    assert!(!RobotsTxt::parse(robots).allows(agent, "/private"));
    assert!(RobotsTxt::parse(robots).allows(agent, "/public"));
}

#[test]
fn repeated_groups_for_one_agent_are_merged() {
    let robots =
        "User-agent: reverbot\nDisallow: /first\n\nUser-agent: reverbot\nDisallow: /second\n";
    assert!(!allows(robots, "/first"));
    assert!(!allows(robots, "/second"));
    assert!(allows(robots, "/third"));
}

#[test]
fn ignores_unknown_fields() {
    let robots = "Sitemap: https://example.test/sitemap.xml\nUser-agent: *\nCrawl-delay: 10\nHost: example.test\nDisallow: /private\n";
    assert!(!allows(robots, "/private"));
    assert!(allows(robots, "/public"));
}

#[test]
fn drops_lines_without_separator() {
    let robots = "User-agent: *\nthis line is nonsense\nDisallow: /private\n";
    assert!(!allows(robots, "/private"));
}

#[test]
fn prefix_pattern_follows_reference_examples() {
    // 구글 robots.txt 규격의 /fish 사례들.
    let robots = "User-agent: *\nDisallow: /fish\n";
    for blocked in [
        "/fish",
        "/fish.html",
        "/fish/salmon.html",
        "/fishheads",
        "/fishheads/yummy.html",
        "/fish.php?id=anything",
    ] {
        assert!(!allows(robots, blocked), "{blocked} should be disallowed");
    }
    for permitted in ["/Fish.asp", "/catfish", "/?id=fish", "/desert/fish"] {
        assert!(allows(robots, permitted), "{permitted} should be allowed");
    }
}

#[test]
fn trailing_slash_pattern_matches_only_that_directory() {
    let robots = "User-agent: *\nDisallow: /fish/\n";
    for blocked in ["/fish/", "/fish/?id=anything", "/fish/salmon.htm"] {
        assert!(!allows(robots, blocked), "{blocked} should be disallowed");
    }
    for permitted in ["/fish", "/fish.html", "/Fish/Salmon.asp"] {
        assert!(allows(robots, permitted), "{permitted} should be allowed");
    }
}

#[test]
fn wildcard_matches_string_of_any_length() {
    let robots = "User-agent: *\nDisallow: /*.php\n";
    for blocked in [
        "/index.php",
        "/filename.php",
        "/folder/filename.php",
        "/folder/filename.php?parameters",
        "/folder/any.php.file.html",
        "/filename.php/",
    ] {
        assert!(!allows(robots, blocked), "{blocked} should be disallowed");
    }
    for permitted in ["/", "/windows.PHP"] {
        assert!(allows(robots, permitted), "{permitted} should be allowed");
    }
}

#[test]
fn trailing_dollar_sign_anchors_pattern_to_end() {
    let robots = "User-agent: *\nDisallow: /*.php$\n";
    for blocked in ["/filename.php", "/folder/filename.php"] {
        assert!(!allows(robots, blocked), "{blocked} should be disallowed");
    }
    for permitted in [
        "/filename.php?parameters",
        "/filename.php/",
        "/filename.php5",
        "/windows.PHP",
    ] {
        assert!(allows(robots, permitted), "{permitted} should be allowed");
    }
}

#[test]
fn wildcard_combines_with_string_tail() {
    let robots = "User-agent: *\nDisallow: /fish*.php\n";
    for blocked in ["/fish.php", "/fishheads/catfish.php?parameters"] {
        assert!(!allows(robots, blocked), "{blocked} should be disallowed");
    }
    assert!(allows(robots, "/Fish.PHP"));
}

#[test]
fn lone_dollar_pattern_matches_only_site_root() {
    let robots = "User-agent: *\nDisallow: /\nAllow: /$\n";
    assert!(allows(robots, "/"));
    assert!(!allows(robots, "/page.htm"));
}

#[test]
fn longest_matching_rule_wins() {
    let robots = "User-agent: *\nAllow: /p\nDisallow: /\n";
    assert!(allows(robots, "/page"));
}

#[test]
fn allow_wins_when_lengths_are_equal() {
    let robots = "User-agent: *\nAllow: /folder\nDisallow: /folder\n";
    assert!(allows(robots, "/folder/page"));
}

#[test]
fn rule_order_does_not_change_result() {
    let forward = "User-agent: *\nDisallow: /folder\nAllow: /folder\n";
    let reverse = "User-agent: *\nAllow: /folder\nDisallow: /folder\n";
    assert_eq!(
        allows(forward, "/folder/page"),
        allows(reverse, "/folder/page")
    );
    assert!(allows(forward, "/folder/page"));
}

#[test]
fn narrow_allow_reopens_broad_disallow() {
    let robots = "User-agent: *\nDisallow: /admin\nAllow: /admin/public\n";
    assert!(!allows(robots, "/admin/secret"));
    assert!(allows(robots, "/admin/public/page"));
}

#[test]
fn pattern_not_starting_at_root_does_not_match() {
    // 요청 대상은 항상 /로 시작하므로 상대 경로 패턴은 무력하다.
    // 의도를 추측하지 않고 레퍼런스 구현을 따른다.
    let robots = "User-agent: *\nDisallow: private/\n";
    assert!(allows(robots, "/private/"));
}

#[test]
fn query_string_is_included_in_matching() {
    let robots = "User-agent: *\nDisallow: /*?session=\n";
    assert!(!allows(robots, "/page?session=abc"));
    assert!(allows(robots, "/page?other=abc"));
}

#[test]
fn percent_encoding_case_does_not_change_matching() {
    let robots = "User-agent: *\nDisallow: /caf%c3%a9\n";
    assert!(!allows(robots, "/caf%C3%A9"));
    assert!(!allows(robots, "/caf%c3%a9"));
}

#[test]
fn unencoded_pattern_matches_encoded_request_target() {
    let robots = "User-agent: *\nDisallow: /café\n";
    assert!(!allows(robots, "/caf%C3%A9"));
}

#[test]
fn leaves_lone_percent_sign_as_is() {
    let robots = "User-agent: *\nDisallow: /100%discount\n";
    assert!(!allows(robots, "/100%discount"));
}

#[test]
fn http_status_selects_policy() {
    let body = "User-agent: *\nDisallow: /\n";

    // 2xx는 규칙을 실어 온다.
    assert!(!RobotsPolicy::from_http_status(200, body).allows(AGENT, "/page"));
    // 4xx는 오리진이 규칙을 내놓지 않았다는 뜻이다.
    assert_eq!(
        RobotsPolicy::from_http_status(404, body),
        RobotsPolicy::AllowAll
    );
    assert_eq!(
        RobotsPolicy::from_http_status(403, body),
        RobotsPolicy::AllowAll
    );
    // 5xx는 규칙이 있었지만 읽지 못했다는 뜻이다.
    assert_eq!(
        RobotsPolicy::from_http_status(503, body),
        RobotsPolicy::DisallowAll
    );
    assert_eq!(
        RobotsPolicy::from_http_status(500, body),
        RobotsPolicy::DisallowAll
    );
}

#[test]
fn unreachable_robots_file_blocks_everything() {
    // RFC 9309 §2.3.1.4: 도달 불가능한 오리진의 침묵은 정지 신호다.
    assert!(!RobotsPolicy::unreachable().allows(AGENT, "/"));
}

#[test]
fn allow_all_and_disallow_all_ignore_request_target() {
    assert!(RobotsPolicy::AllowAll.allows(AGENT, "/anything"));
    assert!(!RobotsPolicy::DisallowAll.allows(AGENT, "/anything"));
}

#[test]
fn robots_url_is_derived_from_origin() {
    let target = Url::parse("https://example.test/deep/page.html?q=1#frag").expect("valid url");
    assert_eq!(
        robots_txt_url(&target).map(String::from).as_deref(),
        Some("https://example.test/robots.txt")
    );
}

#[test]
fn robots_url_keeps_non_default_port() {
    let target = Url::parse("http://example.test:8080/page").expect("valid url");
    assert_eq!(
        robots_txt_url(&target).map(String::from).as_deref(),
        Some("http://example.test:8080/robots.txt")
    );
}

#[test]
fn robots_url_drops_credentials() {
    let target = Url::parse("https://user:secret@example.test/page").expect("valid url");
    assert_eq!(
        robots_txt_url(&target).map(String::from).as_deref(),
        Some("https://example.test/robots.txt")
    );
}

#[test]
fn non_http_schemes_have_no_robots_policy() {
    for raw in ["file:///tmp/page.html", "data:text/html,hi", "about:blank"] {
        let target = Url::parse(raw).expect("valid url");
        assert_eq!(robots_txt_url(&target), None, "{raw} should have no policy");
    }
}

#[test]
fn request_target_keeps_query_and_drops_fragment() {
    let target = Url::parse("https://example.test/a/b?c=d#e").expect("valid url");
    assert_eq!(robots_request_target(&target), "/a/b?c=d");

    let bare = Url::parse("https://example.test/a/b").expect("valid url");
    assert_eq!(robots_request_target(&bare), "/a/b");

    let root = Url::parse("https://example.test").expect("valid url");
    assert_eq!(robots_request_target(&root), "/");
}
