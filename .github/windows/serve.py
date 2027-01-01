# The pages of the proof. `/moved?<address>` sends the browser on to that address.
import functools, http.server, sys, urllib.parse


class Pages(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if not self.path.startswith('/moved?'):
            return super().do_GET()
        self.send_response(302)
        self.send_header('Location', urllib.parse.unquote(self.path.split('?', 1)[1]))
        self.end_headers()


pages = functools.partial(Pages, directory=sys.argv[1])
http.server.ThreadingHTTPServer(('127.0.0.1', 8123), pages).serve_forever()
