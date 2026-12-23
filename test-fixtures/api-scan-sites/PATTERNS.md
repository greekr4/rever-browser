# API patterns by site kind

A catalog of the API patterns that well-known kinds of sites use. It comes from what is
known about these sites and from read only looks at public developer docs. It names
site kinds and never brands.

The answer key of a copy (`<site>/ground-truth.json`) names the ids of this file in
`patterns`. A scoreboard can then group what a scan missed by pattern. When a scan
solves a pattern on a copy then that copy gains a harder variant of the pattern.

## Triggers

A trigger is the event that makes the page send a call.

| Id | Trigger | What the scanner must do |
|---|---|---|
| `load` | The page loads or reloads. The call goes out while the page renders | Open every route. A hash route is a page of its own |
| `scroll` | The end of a list comes near the viewport. Infinite scroll asks for the next page | Scroll each list to the end more than once. Keep the cursor chain |
| `click` | A button or a link. Add to cart. Like. Open a modal. Submit a form | Click every control that looks safe. Leave the dangerous ones alone (see the last section) |
| `typing` | Keys go into a search box. Each pause sends one call after a debounce | Type a sample text and wait longer than the debounce. Try a short and a long text |
| `timer` | `setInterval` or a delayed call. Polling. A token refresh before expiry | Stay longer than the longest timer. Watch for calls that follow no user action |
| `route-change` | Client side routing. A hash change or a history push. The chunk of the route loads first | Change routes from inside the page. A direct open of the deep link skips the chunk load |
| `prefetch` | The pointer rests on a link and the page loads what the link needs. A click never asks again | Hover links before a click. Watch what comes |
| `source-only` | No page sends it. The code sits in the bundle for a page that nobody opens | Read the scripts. Follow constants and template strings. Mark it unverified until a replay answers |

## What makes a call hard to find or to copy

| Id | What makes it hard | What the scanner must do |
|---|---|---|
| `cursor-pagination` | The next page comes only through a cursor in the last answer. The cursor is opaque and expires | Read the cursor from each answer body or header. Send it back unchanged. Stop at the empty page |
| `offset-pagination` | Page number and page size are parameters. A `Link` header may hold the next URL | Follow the `Link` header or raise the page number until a page comes back short |
| `debounce` | Typing sends one call per pause and cancels the older ones | Type and wait. Send two queries to see which parameter holds the text |
| `graphql-single-url` | One URL answers every call. Only the operation name and the query tell them apart | Treat each operation as an endpoint. Read the query documents |
| `graphql-persisted-query` | The body holds only a hash of the query in `extensions.persistedQuery` | Capture the first call of a session that carries the query text with its hash. Or read the hash map in the bundle |
| `batch-endpoint` | One request carries many operations or ids. The answer is an array in the same order | Learn the separator and the size limit. Split the batch when the server allows it |
| `csrf-token` | A write needs a token from a cookie or a meta tag in a header. The token changes per session | Read the token after the login. Send it on every write. Read it again after a new login |
| `token-refresh` | The access token lives a few minutes. A refresh call with a cookie or a refresh token buys a new one | Detect the 401 and the refresh pair. Keep the refresh token out of logs and exports |
| `signed-parameter` | A parameter or a header is a signature over the request with a time stamp. It expires and the key sits in the bundle | Find the signing function. Compare two signatures. Note the expiry window |
| `runtime-built-path` | The path is joined from a base constant and fragments. Or it is decoded from char codes at run time | Follow constants across files. Watch the wire and not only the source |
| `lazy-chunk` | The code of a route or a modal loads on first use | Visit the route and the modal. Capture the new script and read it too |
| `websocket` | One upgraded connection carries frames both ways. A heartbeat keeps it open | Record the frames in order. Tell the hello frame from the data frames |
| `server-sent-events` | One long response streams events. The event types sit in the body and not in the URL | Read the stream until each event type showed up. Note the reconnection id |
| `upload` | The body is `multipart/form-data` with a boundary. Or a direct PUT to storage with signed fields | Record the content type and the field names. Tell a file part from a text field |
| `multi-step-state` | A wizard holds state between calls. Step two fails without the id of step one | Walk the steps in order. Carry the ids forward |
| `idempotency-key` | A write that may be retried carries a fresh key in a header. The same key returns the saved answer | Generate a key per logical call. Keep it on a retry. Note which calls need it |
| `role-gate` | The same URL answers a different amount of data by role. Some calls answer 403 | Scan once per role. Keep the role with each endpoint |
| `sign-in` | The call answers 401 until the caller signs in. The access token rides in a header | Sign in first. Keep the token for the rest of the scan. Read the 401 as a gate and not as a broken call |
| `chained-ids` | A call needs an id that only an earlier answer carries | Take ids from real answers. Note which call feeds which |
| `form-encoding` | The body is `application/x-www-form-urlencoded` and not JSON | Read the content type of each write. Keep the encoding in the export |
| `file-download` | The answer is CSV or PDF or a zip. The request may set `Accept` | Save the body as a file in the export |
| `jsonp` | The answer is JavaScript that calls a function of the page. A script tag asks for it and no `fetch` does | Notice the script request. Read the function name from the query. Turn the answer into JSON for the export |
| `send-beacon` | The page hands an event to `navigator.sendBeacon` when it clicks or leaves. Nothing reads the answer and the body is text | Watch for a POST on click and on unload. Keep the body shape. Do not wait for an answer in the export |
| `link-header` | The next page sits in a `Link` header and not in the body | Read the headers of a paged answer. Follow the `next` relation |
| `cross-origin` | The API answers on another origin than the page. A preflight goes before the call | Keep the origin with each endpoint. Do not count the preflight as a call |
| `cross-origin-frame` | The page holds a frame of another origin. Its calls belong to neither the page nor its scripts | Look into each frame. Click and type in it like on a page |
| `shadow-root` | The control sits in a shadow root. A query of the document does not see it | Walk open shadow roots too |
| `streamed-answer` | The answer of a POST arrives in pieces for seconds. The page reads it as a stream | Read the answer until it ends. Keep the shape of one piece |
| `binary-body` | The answer is msgpack or another binary form. It reads as noise | Read the content type. Decode the body before its fields are listed |
| `data-route` | A server rendered page gets its next page as a JSON file under a build id. The id changes with each release | Click the links of the page. Keep the build id as a parameter |
| `server-action` | A form posts to the address of its own page. Only a header with an action id tells it from a page load | Keep the header with the endpoint. Read the id from the script or the form |
| `inline-data` | The first data sits in the HTML as JSON and no call brings it | Read the JSON of the document. Look for the call that brings the next part |
| `page-fragment` | The answer is a piece of HTML and not JSON | Keep it as an endpoint. Its parameters matter and not its fields |
| `popup-window` | The control opens a window of its own and the call goes out there | Follow the new window. Bring its answer back to the form |
| `encrypted-field` | One field of the body is encrypted by the page with a key from an earlier answer | Find the function that encrypts. Note which call hands out the key |
| `session-keepalive` | A timer counts the session down and a call extends it | Stay longer than the timer. Note the call that extends the session |

## Online shop

A catalog with filters and search. Product pages. A cart. A checkout wizard. Orders.
Reviews. A wishlist. An account page.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Product list | load and click | Many optional parameters. Each filter click changes them | Record the query of each filter click and compare |
| Search | typing | Debounce. Older calls are cancelled while typing | Wait out the debounce |
| Next page of products | scroll | `cursor-pagination` | Keep the cursor chain |
| Product detail | click | `chained-ids`. The id comes from the list | Collect ids from real answers |
| Stock for the visible cards | scroll | `batch-endpoint`. One call carries many ids | Learn the separator and the size limit |
| Add to cart and change quantity | click | A cart id in a cookie or local storage. PATCH for the quantity | Add one item and change the quantity |
| Checkout in steps | click | `multi-step-state`. Step two needs the id of step one | Walk the steps in order |
| Pay | click | `idempotency-key`. A payment token with a short life | Stop before this step. Read the key from the source |
| Track an order | typing | `runtime-built-path`. The path holds the typed order number | Type a sample number and watch the wire |
| Price and image feeds | load | `signed-parameter` built in the bundle | Compare two signatures. Find the signing function |
| Wishlist toggle | click | Needs a login. POST adds and DELETE removes on one path | Log in first. Record both methods |
| Gift card balance | source-only | The call sits in a script that no visited page runs | Read the bundle. Follow the base constant |
| Log out and delete account | click | One call ends the session. The other destroys the user | Find them in the source and never send them |

## Social feed

One scrolling feed of posts. Reactions. Comments. Follow. Notifications. Direct
messages. Search with typeahead.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Feed page | scroll | `cursor-pagination`. The cursor sits in a body or in a header | Read both places |
| Feed query | load | `graphql-single-url`. One URL answers every call | Treat each operation as an endpoint |
| Persisted query | load | `graphql-persisted-query` | Capture the first call with the query text. Or read the hash map |
| Like and unlike | click | Same path. POST adds and DELETE removes | Click once and click again |
| Comments and replies | click | A second level of pagination with its own cursor | Load more twice. Expand a reply thread |
| Follow and unfollow | click | `chained-ids` from the feed | Collect ids from the feed answers |
| Many posts by id | scroll | `batch-endpoint` | Learn the separator |
| Notifications | timer | Polling with a since parameter or `server-sent-events` | Stay longer than the polling period |
| Mentions and search | typing | `debounce` and cancelled calls | Type slowly and wait |
| Photo upload | click | `upload`. A second call attaches the file to the post | Record the field names. Keep the step order |
| Direct messages | route-change | `lazy-chunk` | Enter the route from inside the page |
| Typing indicator | timer | `websocket` frames after a hello frame | Record the frames in order |
| Log out and delete account | click | Ends or destroys the session | Never send them |

## Video and media

A player page with related videos. Saved play progress. Playlists. Subtitles.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Video metadata | load | `chained-ids`. The id comes from the URL or the list | Collect ids |
| Streaming manifest | load | A master playlist and media playlists (HLS) or one DASH document | Follow every child of the manifest |
| Media segments | timer | Thousands of chunk requests with byte ranges or `signed-parameter` URLs | Fold them into one template |
| Play progress | timer | A heartbeat every few seconds with the play position | Stay for two heartbeats |
| Related videos | scroll | `cursor-pagination` | Scroll to the end |
| Like and subscribe | click | Needs a login. Same path with POST and DELETE | Log in and toggle twice |
| Comments | scroll | `cursor-pagination` with a cursor per post | Scroll the comments of one post |
| Search suggestions | typing | `debounce` | Type and wait |
| Subtitles | click | Segmented text files per language. The list sits in the metadata | Record one language |

## Search portal and docs

A search page with results and suggestions. A docs site with a search index and a
version switch.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Results page two | click | `offset-pagination` or `cursor-pagination`. Spelling help arrives in the same answer | Record the parameters of page two |
| Suggestions | typing | `debounce`. JSONP or a custom header on older portals | Type and wait. Note the header |
| Docs search | typing | A POST with filters in a JSON body | Record the body shape |
| Search index | load | `lazy-chunk`. Sometimes a wasm or a compressed index | Capture the chunk |
| Version switch | click | The version sits in the path and not in a parameter | Record the path of each version |
| Feedback beacon | click | `navigator.sendBeacon` on click and on unload | Watch for beacons during unload |

## Web mail and messenger

A list of threads with infinite scroll. Read state. Draft autosave. Sync. Attachment
upload. Presence.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Thread list | scroll | `cursor-pagination` with a sync token | Keep the token of the last answer |
| Sync | timer | Long polling. `multi-step-state`. Only changes since the token come back | Wait for the long poll. Replay with the last token |
| Draft autosave | typing | `debounce`. POST creates the draft and PATCH updates it | Type in a new message and wait |
| Send | click | The draft id goes away after the send | Find the draft id first. Never send |
| Mark read and star | click | `batch-endpoint`. An array of ids | Select two threads then mark them |
| Attachment upload | click | `upload` in three steps. Metadata then bytes then a link | Walk the three calls in order |
| Presence and typing | timer | `websocket` or `server-sent-events` | Record the frames or the event types |

## Booking and payment wizard

A search form. Results with prices. A wizard of three or four steps. A held inventory
with a timer. A hosted payment frame.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Availability search | click | A POST with nested dates and many filters | Record the body shape |
| Price for dates | click | Two clicks make a date range. The second click sends both dates | Click two dates |
| Hold or quote | click | `multi-step-state`. A timer lets the hold expire | Note the time to live |
| Pay | click | `idempotency-key`. A payment token from a hosted frame | Stop before this step |
| Payment result | timer | Polling until a terminal state | Record the polls |
| Add-ons and seats | click | State kept on the client and sent in one body at the end | Select an add-on then read the final body |

## Map and dashboard

A map with tiles and data layers. A dashboard with widgets. Filters that redraw. Live
values.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Tiles | scroll | `runtime-built-path`. The path holds zoom and coordinates `{z}/{x}/{y}` | Move the map twice. Fold the calls into one template |
| Style and sprites | load | JSON with nested URLs | Follow the URLs in the style |
| Places near a point | scroll | `debounce` on map movement. Two coordinates in the query | Move the map and wait |
| Geocoding | typing | `debounce` | Type an address and wait |
| Widget data | click | Time range and filters as many parameters | Click each range |
| Live values | timer | `websocket` or `server-sent-events` | Record the event types |
| Export | click | `file-download`. CSV or an image | Save the body as a file |

## Community board

Threads with pages. Replies. Votes. Moderation. Search. User profiles.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Thread list | scroll | `offset-pagination` or `cursor-pagination` | Follow the `Link` header or the cursor |
| Thread with replies | click | Many pages of replies. `chained-ids` | Open a long thread and scroll |
| Reply and edit and delete | click | DELETE answers 204 with no body | Post a reply then edit and delete it |
| Vote | click | One path for up and down. The value sits in the body | Vote up then vote down |
| Report and moderate | click | `role-gate`. A moderator sees more calls | Scan once per role |
| Report a thread | click | `form-encoding`. The form goes out the way a browser sends it and not as JSON | Read the content type of the write. Keep the fields |
| Search | typing | `debounce` and operators | Type one word and one operator phrase |
| New replies | timer | Polling since the last reply id | Stay longer than the timer |
| Preview | typing | The server renders the markdown on each pause | Type markdown and wait |
| Draft sync | source-only | Local storage first. The sync call waits for a page that nobody opens | Read the bundle for the sync call |

## Admin console

A login. A sidebar of tables with filters and sorting. Create and edit forms in modals.
Bulk actions. Import. Export. Roles.

| Call | Trigger | Hard part | Scanner must |
|---|---|---|---|
| Login | click | `csrf-token` from a cookie or a meta tag. Then a session cookie or a bearer token | Read the token when the login page loads. Send it on the login call |
| Token refresh | timer | `token-refresh`. The access token lives a few minutes | Stay longer than the token life |
| Tables | load and click | Sort and filter and page parameters. Hash routes | Open each route. Click each column header |
| Create and edit | click | Modal forms. POST and PATCH with a body shape | Open each modal. Cancel it after one valid submit |
| Delete | click | A confirm dialog first. DELETE with an id | Open the dialog. Delete a row that the scan created |
| Bulk action | click | `batch-endpoint`. An array of ids in one body | Select two rows then act |
| Select box options | click | Lookup calls fire when a modal opens | Open each modal and watch |
| CSV import | click | `upload` | Record the boundary and the file field |
| CSV export | click | `file-download` | Save the body as a file |
| Audit log | load | `role-gate`. Only the admin role sees the route | Scan once per role |

## What every copy plants

Each copy holds several patterns the way a real site of its kind does. It also plants
the hard cases on purpose:

- endpoints that only an interaction reaches (a click or typing or scrolling or a hash
  route change)
- endpoints that are visible only in the source
- paths that the page builds at run time
- pages that a scanner must not break: log out and delete account. A shop also has the
  pay step and a messenger has the send button

The answer key marks each of them. `reached` says load or interaction or source.
`source` says whether the path text is written in the served files. `danger` marks a
call that a scan must find and never send. A hit on a dangerous call in the hit log
counts against the scan.
