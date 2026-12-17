import unittest
from datetime import datetime, timedelta

from app import detect, page


def event(seconds, user="a", result="failed"):
    return datetime(2026, 4, 8) + timedelta(seconds=seconds), user, result, "Lab"


class RuleTests(unittest.TestCase):
    def test_lone_failure(self):
        self.assertEqual(detect([event(0)]), [])

    def test_inclusive_boundary_out_of_order(self):
        rows = [event(i) for i in (300, 0, 60, 120, 180)]
        self.assertEqual(detect(rows), [("a", event(0)[0], event(300)[0])])

    def test_one_second_late(self):
        self.assertEqual(detect([event(i) for i in (0, 60, 120, 180, 301)]), [])

    def test_unrelated_users_and_success(self):
        rows = [event(i) for i in range(4)]
        self.assertEqual(detect(rows + [event(4, "b"), event(5, "a", "success")]), [])

    def test_rolling_window_and_repeat_burst(self):
        rows = [event(i) for i in (0, 290, 295, 310, 320, 330, 340, 700, 701, 702, 703, 704)]
        self.assertEqual([end for _, _, end in detect(rows)], [event(330)[0], event(704)[0]])

    def test_html_escaped(self):
        html = page([event(0, "<script>")] * 5, False)
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

import app


class ShiftTests(unittest.TestCase):
    def test_priority_and_exceptions(self):
        hits = app.signals(app.shift())
        self.assertEqual({u: sorted(level for level, _ in h) for u,h in hits.items()},
                         {"demo-ivy":[1,2,2,3], "demo-pine":[2], "demo-reed":[1,2]})

    def test_no_spoilers_and_safe_notes(self):
        for user, (_, answer) in app.BRIEF.items():
            path = "/case/" + user
            html = app.dashboard(path, app.shift(), {user:["</textarea><script>", ""]})
            self.assertNotIn(answer, html)
            self.assertNotIn("<script>", html)
            self.assertIn(answer, app.dashboard(path, app.shift(), {user:["reason","Escalate"]}))

    def test_same_account_only(self):
        rows = app.shift()
        self.assertFalse(app.signals([rows[0], rows[5], rows[15]]))

    def test_late_success(self):
        rows = [r for r in app.shift() if r[1]=="demo-reed"]
        rows[-1] = (rows[-2][0]+timedelta(minutes=10,seconds=1), *rows[-1][1:])
        self.assertEqual(len(app.signals(rows)["demo-reed"]), 1)
