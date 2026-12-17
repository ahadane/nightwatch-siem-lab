import unittest
import shift2 as s
import tempfile
from pathlib import Path
from http.client import HTTPConnection
from unittest.mock import patch


class ShiftTwo(unittest.TestCase):
    def test_search(self):
        self.assertIn("8 results",s.render("201","203.0.113.49","Failed",{}))
        self.assertIn("9 results",s.render("201","203.0.113.49","",{}))
        self.assertNotIn("<script>",s.render("201","<script>","",{}))

    def test_blind(self):
        for key,case in s.TICKETS.items():
            self.assertNotIn(case[-1],s.render(key,"","",{}))

    def test_reports(self):
        with tempfile.TemporaryDirectory(dir=s.ROOT) as tmp, patch.object(s,"SAVE",Path(tmp)/"test.json"), s.ThreadingHTTPServer(("127.0.0.1",0),s.Desk) as server:
            thread=s.threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            def request(form=None,status=200):
                c=HTTPConnection(*server.server_address,timeout=5)
                c.request("POST" if form else "GET","/201" if form else "/?case=201",s.urlencode(form) if form else None,{"Host":s.ORIGIN[7:],"Origin":s.ORIGIN,"Content-Type":"application/x-www-form-urlencoded"})
                r=c.getresponse()
                body=r.read().decode()
                c.close()
                self.assertEqual(status,r.status)
                return body
            try:
                f=dict(action="save",token="bad")
                request(f,403)
                f.update(token=s.TOKEN,priority="High",decision="Escalate")
                f["0"]="<script>"
                request(f,303)
                self.assertIn("&lt;script&gt;",request())
                f["action"]="close"
                request(f,400)
                f.update({"1":"evidence","2":"impact","3":"action"})
                request(f,303)
                self.assertIn(s.TICKETS["201"][-1],request())
                request(dict(token=s.TOKEN,action="save"),303)
                self.assertNotIn("Debrief /",request())
                self.assertEqual(s.load()["201"]["1"],"evidence")
            finally:
                server.shutdown()
                thread.join()
