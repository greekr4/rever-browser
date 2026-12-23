// Written by build.mjs. Every file this site serves.
&[
    (8224, Static {
        path: "/",
        content_type: "text/html; charset=utf-8",
        body: include_str!("help/index.html"),
    }),
    (8224, Static {
        path: "/help.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_str!("help/help.js"),
    }),
    (8224, Static {
        path: "/help.css",
        content_type: "text/css; charset=utf-8",
        body: include_str!("help/help.css"),
    }),
]
