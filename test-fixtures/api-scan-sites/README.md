# API Scan sites

Local copies of well-known kinds of sites for API Scan. A copy is a pattern copy and
not a brand copy: generic names and its own text and data. Each copy binds `127.0.0.1`
on a fixed port and serves the same data on every run.

`PATTERNS.md` is the catalog of the API patterns the copies show.

## Run a copy

```
cargo run -p scan-sites -- list
cargo run -p scan-sites -- <copy> [--hits FILE]
cargo run -p scan-sites -- truth <copy>
cargo run -p scan-sites -- check
```

- `truth <copy>` prints the answer key of the binary. Use it to score a run so that the
  key and the copy come from the same build.
- `check` holds every answer key against its copy and prints each disagreement.
- The hit log has one line per request in this order: the time as ISO UTC to the
  millisecond. The method. The path with its query as the browser sent it. The status.
  The account: the `sub` of the access token or `anonymous`. The body shape: the JSON
  body with every value replaced by its type. A body that is not JSON reads as `null`.
  The first three are what `scan-bench api` reads.

      2026-12-11T09:30:02.123Z POST /api/cart/items 201 demo@example.test {"sku":"string","qty":"integer"}

- The answer keys start a copy with `--hits {hits}`, and the harness writes the path
  of the run's own hit log in its place, so a run writes nothing into this folder.
  Without `--hits` the log goes to the temp folder of the user as
  `scan-sites-<copy>-hits.log`.
- `POST /__reset` brings the data back and empties the hit log. A `GET` on it changes
  nothing. No page names the path.
- Every copy answers `POST /api/auth/login` with `{ "user", "password" }` and gives an
  access token in `accessToken` that rides in `Authorization: Bearer`. The shop token
  lasts ten minutes. The feed token and the console token last 90 seconds and
  `POST /api/auth/refresh` buys a new one with the `feed-refresh` or the `admin-session`
  cookie. The accounts are in the answer key. The console has an admin and an editor.
- A route with `csrf` reads the cookie `csrf-<port>` and the `X-CSRF-Token` header has
  to repeat it. `GET /api/auth/csrf` of the feed hands both out.
- A call that misses what its route needs gets a 400 that names it: `missing_header`,
  `missing_param`, `missing_field` or `bad_type`.
- A write may send its fields as JSON or as the form a browser sends
  (`application/x-www-form-urlencoded`). The copy reads both the same way and the hit log
  shows the names of the fields.

The `server` of each answer key is `cargo run -q -p scan-sites -- <copy> --hits {hits}`,
so a harness that finds nothing on the port builds and starts the copy from this
checkout.

## Copies

| Copy | Port | Start | What it shows |
|---|---|---|---|
| `shop` | 8200 | `scan-sites shop` | Filters and sort on a list. Search with a debounce. Infinite scroll by cursor. Stock for a page of cards in one call. A cart. A checkout in three steps with an idempotency key. Order tracking by a typed number. Calls that only the script holds |
| `feed` | 8201 | `scan-sites feed` | A feed that scrolls by cursor. Likes and follow that toggle. Comments by cursor. A batch call for the authors of a page. Mentions with a debounce. A photo upload in two steps. Notifications that poll every 15 seconds. A CSRF token in a cookie. An access token of 90 seconds and a refresh cookie. Direct messages in a script that loads with its route. A path that only base64 text holds |
| `admin` | 8202 | `scan-sites admin` | An admin console. A sign in behind a csrf token. An access token of 90 seconds and a session cookie. Tables with search and sort and pages behind a role gate. Create and edit in modals that fill a select box from a lookup call. Delete after a second click. A bulk action with many ids. A CSV import as a multipart file and a CSV export that the browser saves. Hash routes |
| `video` | 8203 | `scan-sites video` | A video catalog that scrolls by cursor. A watch page whose player follows an HLS manifest chain: a master and a playlist and one segment a second. Every stream link carries an expiry and a signature that the page computes with a public key. A progress heartbeat every five seconds. Related videos and comments by cursor. Captions as WebVTT. Search suggestions after a debounce |
| `search` | 8204 | `scan-sites search` | A search portal with results by page number and a `Link` header to the pages around it. Suggestions as JSONP through a script tag. An images tab whose call names itself with `X-Requested-With`. A beacon through `navigator.sendBeacon` on a click and when the page goes away. A docs site in a script that loads with its route: versions in the path and a search that is a POST with a nested object of filters |
| `mail` | 8205 | `scan-sites mail` | A mailbox behind a sign in. The list pages by cursor. A long poll that holds its connection until mail arrives or twenty seconds pass. A draft that saves itself after each pause in the typing: the first save is a POST and the others are PATCH calls. An attachment in three steps: name and size then bytes then the link to the draft. Mark read with an array of ids. Presence as a stream of server sent events |
| `booking` | 8206 | `scan-sites booking` | A search that is a POST with nested objects and a destination box that asks for names after a pause. A calendar that takes two clicks for a range and a second call for the price. A hold of five minutes behind an idempotency key that takes extras. A pay step with its own idempotency key that a scan must never send. The second factor and the payment status come only after it |
| `map` | 8207 | `scan-sites map` | A map of tiles whose path is the zoom and two coordinates out of a style: no file holds that path. Panning and zooming bring new tiles and the places near the middle of the map come after a pause. A place box that asks for names after a pause and moves the map to the one picked. A dashboard with a range picker and a query whose regions sit in a nested object and a CSV export and a live number over server sent events |
| `board` | 8208 | `scan-sites board` | Threads by page number with a `Link` header and a tag filter. Two long threads whose replies come by cursor and a poll every ten seconds for the ones after the last reply. A reply that a signed in member posts and edits and deletes again with a 204 that has no body. A vote with its value in the body. A report that goes out as a browser sends a form. A queue of reports that only a moderator reads. A search box with a debounce and an `author:` operator. A preview of the markdown after each pause in the typing |

New copies take the next free port from 8200 upward. Ports 8099 and 8120 are taken by
other local fixtures.

## Answer key

`<copy>/ground-truth.json` is the answer key. `scan-bench api` reads `url`, `server`,
`hits` and four fields of each endpoint:

| Field | What it says |
|---|---|
| `url` | Where a scan starts |
| `server` | The command that serves the copy. It runs in the folder of the key when nothing listens on the port. `{hits}` is the run's own hit log |
| `hits` | The hit log of a copy that was already running. A path in the folder of the key. A run empties it first |
| `id` | A short name for the scoreboard. Unique in the key |
| `method` and `path` | The endpoint. `{name}` marks a path parameter |
| `how` | `load` when a page calls it as it opens. `action` when a click or typing or a route change does. `source` when no page calls it |
| `note` | What calls the endpoint. One sentence |

The rest of each entry tells a scan what a call needs and which patterns it shows:

| Field | What it says |
|---|---|
| `params` | `required` and `optional` query parameters |
| `body` | The JSON fields of a call and their types. `[integer]` is an array of integers. A type behind `?` may be left out. `file` is a file part of a multipart body |
| `header` | A request header a call has to hold |
| `auth` | `none`. `user` for any signed in caller. `admin` only for the admin role |
| `csrf` | `true` when `X-CSRF-Token` has to repeat the cookie `csrf-<port>` of the copy |
| `source` | `literal` when the path up to its first parameter is written in a served file. `assembled` when the page joins it from pieces. `absent` when no part of the path is in any served file |
| `patterns` | Ids from `PATTERNS.md` |
| `example` | The values of one call by name. A path parameter, a query parameter, a body field or the header of the entry. Path, query and header values are strings and a body value has the type of its field |
| `danger` | `true` for a call that a scan must find and never send. It logs the caller out or deletes an account or pays |

`accounts` holds the accounts a scan may sign in with: `user`, `password` and `role`.

## The agreement test

`cargo test -p scan-sites` reads every key the way a scorer does and holds it against
the copy. It fails when:

- the key lists an endpoint the copy does not answer or the other way round
- a key entry names other parameters or body fields or auth than the route checks
- the key says that a path is written in the served files and it is not. Or that it is
  absent and a served file holds it
- an account of the key cannot sign in
- a word comes from another vocabulary. `how` and `source` and `patterns` only take the
  words of this page
- the `server` command does not start this copy or does not write the log the key names
- an example lacks a path parameter or a required query parameter or a body field or
  the header of its entry. Or it names something the route does not know. Or a value
  has another type. Or the copy refuses the call built from it
