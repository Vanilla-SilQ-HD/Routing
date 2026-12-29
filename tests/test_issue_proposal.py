import datetime as dt
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from routing.errors import RoutingError
from routing.github import GitHubError
from routing.issues import candidate_from_issue, markdown, propose, reviewed_rule
from scripts import issue_candidate

ROOT = Path(__file__).resolve().parents[1]
BASE = "a" * 40
BOT = {"login": "github-actions[bot]", "type": "Bot"}


def issue(resource="example.org", route="VPN"):
    return {
        "number": 7,
        "title": "Check direct-exceptions in title",
        "html_url": "https://github.com/owner/Routing/issues/7",
        "body": f"### Resource\n{resource}\n\n### Ожидаемый маршрут\n{route}",
        "labels": [{"name": "unrouted"}, {"name": "approved"}],
        "state": "open",
    }


def preview(item):
    return {"id": 55, "user": BOT, "body": markdown(candidate_from_issue(item), item)}


class IssueProposalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "config").mkdir()
        for name in ("manual-vpn", "direct-exceptions"):
            (self.root / f"config/{name}.json").write_text('{"schema_version":1,"rules":[]}', encoding="utf-8")
        self.github = Mock(base="https://api.github.com/repos/owner/Routing", repository="owner/Routing")
        self.item = issue()
        self.event = {"action": "labeled", "label": {"name": "approved"}, "issue": self.item, "repository": {"full_name": "owner/Routing"}}
        self.comment = preview(self.item)

    def send(self):
        return propose(self.github, self.event, self.comment, self.root, BASE)

    def test_preview_must_come_from_the_bot_and_still_match_the_issue_and_route(self):
        for comment in (
            dict(self.comment, user={"login": "reviewer", "type": "User"}),
            dict(self.comment, user={"login": "other[bot]", "type": "Bot"}),
            preview(issue(route="Direct")),
            preview(issue("other.org")),
            dict(self.comment, body=self.comment["body"].replace('"domain"', '"domain_suffix"')),
        ):
            with self.subTest(comment=comment), self.assertRaises(RoutingError):
                reviewed_rule(self.item, comment)

    def test_review_date_survives_approval_on_a_later_day(self):
        candidate = candidate_from_issue(self.item)
        candidate["review_after"] = (dt.datetime.now(dt.UTC).date() + dt.timedelta(days=26)).isoformat()
        comment = dict(self.comment, body=markdown(candidate, self.item).replace("\n", "\r\n"))
        self.assertEqual(reviewed_rule(self.item, comment), ("config/manual-vpn.json", candidate))
        candidate["review_after"] = "2000-01-01"
        with self.assertRaisesRegex(RoutingError, "review date"):
            reviewed_rule(self.item, dict(comment, body=markdown(candidate, self.item)))

    def test_direct_ip_is_supported_but_a_vpn_ip_never_reaches_a_config_file(self):
        for address in ("8.8.8.8/32", "2606:4700:4700::1111/128"):
            direct = issue(address, "Direct")
            self.assertEqual(reviewed_rule(direct, preview(direct)), ("config/direct-exceptions.json", candidate_from_issue(direct)))
            vpn = issue(address)
            self.event["issue"] = vpn
            self.github.request.return_value = vpn
            self.assertIn("ручной проверки", self.send())
        self.assertTrue(all(call.args[0] == "GET" for call in self.github.request.call_args_list))

    def test_rejects_multiple_resources(self):
        for value in ("example.org\nother.org", "example.org\n### Resource\nother.org"):
            with self.assertRaises(ValueError):
                candidate_from_issue(issue(value))

    def test_rechecks_approval_and_never_writes_on_a_stale_or_closed_issue(self):
        for current in (dict(self.item, state="closed"), dict(self.item, labels=[]), issue("changed.org"), dict(self.item, title="new title")):
            self.github.request.return_value = current
            with self.assertRaises(RoutingError):
                self.send()
        self.event["label"]["name"] = "unrouted"
        with self.assertRaises(RoutingError):
            self.send()
        self.assertTrue(all(call.args[0] == "GET" for call in self.github.request.call_args_list))

    def test_one_file_one_new_branch_never_an_update_to_main(self):
        self.github.request.side_effect = [
            self.item,
            {"object": {"sha": BASE}},
            {"tree": {"sha": "original"}},
            {"sha": "tree"},
            None,
            {"sha": "commit"},
            {"ref": "refs/heads/candidate/issue-7"},
            [],
            {"html_url": "https://github.com/owner/Routing/pull/42"},
        ]
        self.assertIn("/pull/42", self.send())
        calls = self.github.request.call_args_list
        writes = [(call.args[0], call.args[1].removeprefix(self.github.base), json.loads(call.args[2])) for call in calls if call.args[0] != "GET"]
        self.assertEqual([(method, url) for method, url, _ in writes], [("POST", path) for path in ("/git/trees", "/git/commits", "/git/refs", "/pulls")])
        self.assertEqual(writes[0][2]["base_tree"], "original")
        (entry,) = writes[0][2]["tree"]
        self.assertEqual(entry["path"], "config/manual-vpn.json")
        self.assertEqual(json.loads(entry["content"])["rules"], [candidate_from_issue(self.item)])
        self.assertEqual(writes[1][2]["parents"], [BASE])
        self.assertEqual(writes[2][2], {"ref": "refs/heads/candidate/issue-7", "sha": "commit"})
        self.assertEqual((writes[3][2]["head"], writes[3][2]["base"]), ("candidate/issue-7", "main"))

    def test_retry_reuses_only_an_identical_branch_and_does_not_duplicate_a_pr(self):
        responses = [self.item, {"object": {"sha": BASE}}, {"tree": {"sha": "old"}}, {"sha": "new"}, {"object": {"sha": "existing"}}]
        for tree, parent in (("different", BASE), ("new", "other")):
            self.github.request.side_effect = [*responses, {"tree": {"sha": tree}, "parents": [{"sha": parent}]}]
            with self.assertRaisesRegex(RoutingError, "untouched"):
                self.send()
        self.github.request.side_effect = [*responses, {"tree": {"sha": "new"}, "parents": [{"sha": BASE}]}, [{"html_url": "https://github.com/owner/Routing/pull/55"}]]
        self.assertIn("/pull/55", self.send())
        for call in self.github.request.call_args_list:
            if call.args[0] != "GET":
                self.assertEqual(call.args[:2], ("POST", self.github.base + "/git/trees"))

    def test_restricted_creation_leaves_a_manual_link_without_hiding_other_errors(self):
        for status in (403, 500):
            error = GitHubError("creation failed")
            error.__cause__ = urllib.error.HTTPError("https://api.github.com", status, "failure", {}, None)
            self.addCleanup(error.__cause__.close)
            self.github.request.side_effect = [
                self.item, {"object": {"sha": BASE}}, {"tree": {"sha": "old"}}, {"sha": "tree"}, None, {"sha": "head"}, {}, [], error,
            ]
            if status == 403:
                with patch("builtins.print"):
                    self.assertIn("/compare/main...candidate/issue-7?expand=1", self.send())
            else:
                with self.assertRaises(GitHubError):
                    self.send()

    def test_no_branch_if_base_moved_or_rule_exists(self):
        self.github.request.side_effect = [self.item, {"object": {"sha": "other"}}]
        with self.assertRaisesRegex(RoutingError, "base branch"):
            self.send()
        (self.root / "config/manual-vpn.json").write_text('{"rules":[{"domain":"example.org"}]}', encoding="utf-8")
        self.github.request.side_effect = [self.item]
        self.assertIn("уже есть", self.send())
        self.assertTrue(all(call.args[0] == "GET" for call in self.github.request.call_args_list))

    def test_preview_search_continues_across_pages_and_propagates_read_errors(self):
        first = Mock()
        first.read.return_value = json.dumps([{"body": "unrelated"}] * 100).encode()
        second = Mock()
        second.read.return_value = json.dumps([self.comment]).encode()
        with patch("urllib.request.build_opener") as opener:
            response = opener.return_value.open.return_value
            response.__enter__.side_effect = [first, second]
            self.assertEqual(issue_candidate.find_bot_comment(self.github.base, 7, {}), 55)
            requests = opener.return_value.open.call_args_list
            self.assertEqual([call.args[0].full_url.split("&page=")[1] for call in requests], ["1", "2"])
            opener.return_value.open.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                issue_candidate.find_bot_comment(self.github.base, 7, {})

    def test_job_summary_and_workflow_bind_to_an_approval_on_main(self):
        path = ROOT / ".github/workflows/approved_candidate.yml"
        text = path.read_text(encoding="utf-8")
        workflow = yaml.load(text, Loader=yaml.BaseLoader)
        self.assertEqual(workflow["on"], {"issues": {"types": ["labeled"]}})
        self.assertIn("python scripts/issue_candidate.py --propose", text)
        self.assertIn("ref: ${{ github.sha }}", text)
        self.assertNotIn("git push", text)
        event = self.root / "event.json"
        event.write_text(json.dumps(self.event), encoding="utf-8")
        summary = self.root / "summary.md"
        env = {
            "GITHUB_EVENT_NAME": "issues", "GITHUB_EVENT_PATH": str(event), "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": BASE,
            "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_REPOSITORY": self.github.repository, "GITHUB_TOKEN": "unused",
        }
        with (
            patch.dict(os.environ, env),
            patch.object(sys, "argv", ["issue_candidate.py", "--propose"]),
            patch.object(issue_candidate, "GitHub", return_value=self.github),
            patch.object(issue_candidate, "bot_comment", return_value=self.comment),
            patch.object(issue_candidate, "propose", return_value="verified link") as propose_mock,
        ):
            with patch.dict(os.environ, GITHUB_REF="refs/heads/other"), self.assertRaises(RoutingError):
                issue_candidate.main()
            issue_candidate.main()
            self.assertEqual(summary.read_text(encoding="utf-8"), "verified link\n")
            propose_mock.assert_called_once_with(self.github, self.event, self.comment, ROOT, BASE)
