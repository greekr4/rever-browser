// Written by build.mjs. Every file this site serves.
&[
    Static {
        path: "/favicon.svg",
        content_type: "image/svg+xml",
        body: include_str!("src/favicon.svg"),
    },
    Static {
        path: "/favicon.ico",
        content_type: "image/svg+xml",
        body: include_str!("src/favicon.svg"),
    },
    Static {
        path: "/css/common.css",
        content_type: "text/css; charset=utf-8",
        body: include_str!("css/common.css"),
    },
    Static {
        path: "/css/content.css",
        content_type: "text/css; charset=utf-8",
        body: include_str!("css/content.css"),
    },
    Static {
        path: "/css/popup.css",
        content_type: "text/css; charset=utf-8",
        body: include_str!("css/popup.css"),
    },
    Static {
        path: "/img/logo.svg",
        content_type: "image/svg+xml",
        body: include_str!("img/logo.svg"),
    },
    Static {
        path: "/img/visual.svg",
        content_type: "image/svg+xml",
        body: include_str!("img/visual.svg"),
    },
    Static {
        path: "/js/bbs/gosi.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/bbs/gosi.js"),
    },
    Static {
        path: "/js/bbs/notice.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/bbs/notice.js"),
    },
    Static {
        path: "/js/cert/certIssue.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/cert/certIssue.js"),
    },
    Static {
        path: "/js/cmm/keypad.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/cmm/keypad.js"),
    },
    Static {
        path: "/js/cmm/zipPopup.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/cmm/zipPopup.js"),
    },
    Static {
        path: "/js/common.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/common.js"),
    },
    Static {
        path: "/js/lib/qlite-1.3.2.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/lib/qlite-1.3.2.js"),
    },
    Static {
        path: "/js/login.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/login.js"),
    },
    Static {
        path: "/js/main/main.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/main/main.js"),
    },
    Static {
        path: "/js/minwon/apply.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/minwon/apply.js"),
    },
    Static {
        path: "/js/minwon/minwonList.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/minwon/minwonList.js"),
    },
    Static {
        path: "/js/mypage/myInfo.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/mypage/myInfo.js"),
    },
    Static {
        path: "/js/mypage/myMinwon.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/mypage/myMinwon.js"),
    },
    Static {
        path: "/js/org/orgTree.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("js/org/orgTree.js"),
    },
]
