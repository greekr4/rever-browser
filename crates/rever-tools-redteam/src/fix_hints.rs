//! How to repair each kind of weakness the scan checks for, as the report prints it.

/// What to change in the server code for the check `id`, and how to see that it is
/// repaired. `None` for an id that is no check.
pub fn fix_hint(id: &str) -> Option<&'static str> {
    Some(match id {
        "broken_auth" => {
            "Check the session on the server before the handler reads or changes anything, and answer 401 without one. Put the check where every route passes, so that a new route cannot miss it. Send the same request again without cookies and tokens, and once more with invalid ones: both must get a 401 and no data."
        }
        "access_control" => {
            "Ask who may come in at the place that answers, and not by the text of the path in front of it. When a rule has to look at the path, let it look at the one that the router found: in one case, decoded and without extra slashes and dots. Refuse what no rule knows. Send the same address in the other spelling again: it must be refused like the first one."
        }
        // No check of its own: what a session means by `access_control`. The check of that name
        // asks for a refused address in other spellings.
        "missing_right" => {
            "Check the role or the right of the signed-in user on the server, in the handler that reads or changes the data. A button that is hidden in the page is no check. Send the same call as a user without that right again: it must get a 403 and change nothing."
        }
        "idor" => {
            "Compare the owner of the object with the signed-in user on the server, in the query that loads it. An id that is hard to guess is no check. Ask for the same object with the session of another user again: it must get a 403 or a 404."
        }
        "xss" => {
            "Encode the value for the place it is written to: HTML text, attributes and scripts each need their own encoding. Keep the automatic escaping of the template on for this value. Send the same request again: the tags must come back as visible text and not as markup."
        }
        "ssti" => {
            "Never build a template from the value. Keep the template fixed in the code and hand the value over as data. Send the same expression again: the answer must show it as it was typed and not its result."
        }
        "cmdi" => {
            "Do not start a shell with the value. Call the program directly with a list of arguments, and accept only values that fit a strict pattern. Send the same request again: the answer must not hold the result of the added command."
        }
        "sqli" => {
            "Send the value as a bound parameter, never as part of the SQL text. Names of columns or sort orders come from a fixed list. Send the same request again: a quote must give no database error, and a true and a false condition must give the same result."
        }
        "nosqli" => {
            "Accept only a plain text or number for this value and refuse objects and operators. Pass it to the query as a parameter and never build the query from the raw input. Send the same request again: an operator in place of the value must get a 400 or find nothing."
        }
        "pathwrite" => {
            "Never use the value as a file name. Give the file a name of your own and keep the given name only as data. Send the same request again: a name with ../ must not create a file outside the folder."
        }
        "crlf" => {
            "Refuse line breaks in the value before it goes into a response header. Set headers with the function of the framework and not by writing raw text. Send the same request again: the answer must not have the added header."
        }
        "oauth" => {
            "Compare the redirect address with a registered list by exact match. Use the authorization code flow with PKCE and a random state that is checked on return, and keep the client secret on the server. Send the same request with a foreign redirect address again: the server must refuse it."
        }
        "ssrf" => {
            "Fetch only addresses whose host is on a fixed list. Refuse private and local addresses after the name is resolved, and again after every redirect. Send the same request with a local address again: it must be refused, and the answer must show nothing of the inner service."
        }
        "cors" => {
            "Name an origin in the answer only when it is on a fixed list, and add Vary: Origin. Do not allow credentials together with a wildcard or the origin null. Send the same request with a foreign Origin again: the answer must not allow that origin."
        }
        "open_redirect" => {
            "Accept only a path of your own site or a target from a fixed list. Check the parsed address and not the start of the text, because two slashes or a backslash also lead to another site. Send the same request again: the redirect must stay on your site."
        }
        "lfi" => {
            "Do not open a file by the value. Choose it from a fixed list, or resolve the full path and check that it is still inside the folder. Send the same request with ../ again: it must get a 400 or a 404 and no file content."
        }
        "jwt" => {
            "Accept only the signing algorithm you use, and check it with a long random key of your own and never with one that the token names. Give the token a short lifetime and keep private data out of its claims. Send a changed or expired token again: it must get a 401."
        }
        "graphql" => {
            "Turn introspection off in production, and limit the depth, the aliases and the cost of a query. Check the rights in every resolver and not only at the endpoint. Send the same query again: the server must refuse it with an error."
        }
        "race" => {
            "Make the check and the change one step in the database, with a row lock, a unique key or an update that can succeed only once. Send the same request many times at once again: the change must happen one time."
        }
        "file_upload" => {
            "Allow only the file types you need: check the extension against a fixed list and also the content, and do not trust the type that was sent. Store the file under a new name outside the web folder and serve it as a download. Upload the same file again: it must be refused, or must not run when it is opened."
        }
        "host_header" => {
            "Build links and redirects from a host name in the server settings, never from Host or X-Forwarded-Host. Refuse requests for a host that is not yours. Send the same request with a foreign host again: the answer must not name that host."
        }
        "csrf" => {
            "Ask for a random token bound to the session on every request that changes something, and set SameSite on the session cookie. Refuse requests whose Origin is another site. Send the same request with a foreign Origin and without the token again: it must get a 403 and change nothing."
        }
        "cache_poison" => {
            "Do not build the answer from request headers that are not part of the cache key. When you need one, add it to the cache key or do not store the answer. Add a query value of your own so that no visitor gets the answer, then send the changed header and after it a clean request: the clean answer must not hold the value you sent."
        }
        "xxe" => {
            "Switch off DOCTYPE and external entities in the XML parser. Send the same document again: the server must refuse it or leave the entity empty."
        }
        "websocket" => {
            "Check the Origin header of the handshake against a fixed list and refuse every other site. Use wss, and keep tokens out of the address. Open the socket from a foreign Origin again: the handshake must get a 403."
        }
        "http_smuggling" => {
            "Let the proxy and the server behind it read the length of a request in the same way, and refuse a request with both Content-Length and Transfer-Encoding. Close the connection after a request that is refused. Send the same request again to a test copy that nobody else uses: it must get a 400 at once and no late answer."
        }
        _ => return None,
    })
}
