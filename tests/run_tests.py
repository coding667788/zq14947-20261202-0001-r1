# -*- coding: utf-8 -*-
"""判定器单元测试（仅标准库；用 python -I tests/run_tests.py 运行）。"""

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from certchain.chaincheck import (  # noqa: E402
    Cert,
    enumerate_chains,
    evaluate_chain,
    intersect_subtrees,
    load_scenario,
    merge_permitted,
    prune_subtrees,
    run_scenario,
    split_labels,
    subtree_contains,
)

UTC = timezone.utc
NOW = datetime(2026, 12, 2, tzinfo=UTC)
RECOGNIZED = {"key_usage", "basic_constraints", "name_constraints"}


def make_cert(
    cid,
    is_ca=True,
    max_depth=None,
    permitted=None,
    excluded=None,
    critical=None,
    ekus=None,
    not_before=datetime(2025, 1, 1, tzinfo=UTC),
    not_after=datetime(2028, 1, 1, tzinfo=UTC),
):
    return Cert(
        cert_id=cid,
        subject="CN=" + cid,
        is_ca=is_ca,
        not_before=not_before,
        not_after=not_after,
        max_depth=max_depth,
        permitted=permitted,
        excluded=excluded or [],
        critical_extensions=critical or ["basic_constraints"],
        ekus=ekus or (["serverAuth"] if not is_ca else []),
    )


class LabelSemanticsTests(unittest.TestCase):
    def test_subtree_is_label_suffix_not_string_suffix(self):
        example = split_labels("example.com")
        # 真正的子域：标签后缀对齐
        self.assertTrue(subtree_contains(example, split_labels("www.example.com")))
        self.assertTrue(subtree_contains(example, split_labels("a.b.example.com")))
        self.assertTrue(subtree_contains(example, split_labels("example.com")))
        # 字符串后缀陷阱：evilexample.com 不是 example.com 的子域
        self.assertFalse(subtree_contains(example, split_labels("evilexample.com")))
        self.assertFalse(subtree_contains(example, split_labels("www.evilexample.com")))
        # 上级域不属于下级子树
        self.assertFalse(subtree_contains(split_labels("a.example.com"),
                                          split_labels("example.com")))
        # 空子树 = 整棵 DNS 命名空间
        self.assertTrue(subtree_contains((), split_labels("anything.org")))

    def test_prune_removes_redundant_descendants(self):
        sub = {
            split_labels("example.com"),
            split_labels("a.example.com"),       # 被 example.com 覆盖
            split_labels("x.example.org"),
            split_labels("deep.x.example.org"),  # 被 x.example.org 覆盖
        }
        self.assertEqual(
            prune_subtrees(sub),
            [split_labels("example.com"), split_labels("x.example.org")],
        )

    def test_intersect_keeps_more_specific_subtree(self):
        acc = {split_labels("example.com")}
        inc = {split_labels("a.example.com"), split_labels("example.org")}
        # example.com ∩ a.example.com = a.example.com；与 example.org 无公共部分
        self.assertEqual(intersect_subtrees(acc, inc),
                         {split_labels("a.example.com")})

    def test_intersect_disjoint_namespaces_is_empty(self):
        acc = {split_labels("a.com")}
        inc = {split_labels("b.com")}
        self.assertEqual(intersect_subtrees(acc, inc), set())

    def test_merge_permitted_states(self):
        self.assertIsNone(merge_permitted(None, None))
        self.assertEqual(
            merge_permitted(None, {split_labels("a.com")}),
            {split_labels("a.com")},
        )
        # 空允许集合（显式空 permittedSubtrees）一旦出现，交集恒空
        self.assertEqual(merge_permitted({split_labels("a.com")}, set()), set())
        self.assertEqual(merge_permitted(set(), {split_labels("b.com")}), set())


class ChainEvaluationTests(unittest.TestCase):
    def _chain_three(self, **leaf_kw):
        root = make_cert("R", max_depth=2, permitted=["example.com"],
                         excluded=["bad.example.com"])
        mid = make_cert("M", max_depth=0, permitted=["example.com"])
        leaf = make_cert("L", is_ca=False, **leaf_kw)
        return [root, mid, leaf]

    def test_accept_and_accumulated_state(self):
        result = evaluate_chain(self._chain_three(), "www.example.com",
                                "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(result["verdict"], "ACCEPT")
        final = result["final_state"]
        self.assertEqual(final["permitted"]["subtrees"], ["example.com"])
        self.assertEqual(final["excluded_subtrees"], ["bad.example.com"])
        self.assertEqual([s["cert_id"] for s in result["steps"]], ["R", "M", "L"])

    def test_label_boundary_rejection(self):
        result = evaluate_chain(self._chain_three(), "www.evilexample.com",
                                "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(result["verdict"], "REJECT")
        self.assertEqual(result["reason_code"], "NAME_NOT_PERMITTED")
        self.assertEqual(result["at_cert"], "R")

    def test_exclusion_overrides_permitted(self):
        # 允许 example.com，但 mid 排除 good.example.com —— 排除优先
        root = make_cert("R", max_depth=1, permitted=["example.com"])
        mid = make_cert("M", max_depth=0, permitted=["example.com"],
                        excluded=["good.example.com"])
        leaf = make_cert("L", is_ca=False)
        result = evaluate_chain([root, mid, leaf], "good.example.com",
                                "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(result["reason_code"], "NAME_EXCLUDED")
        self.assertEqual(result["at_cert"], "M")
        # 同域的其他子域仍可通过
        ok = evaluate_chain([root, mid, leaf], "other.example.com",
                            "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(ok["verdict"], "ACCEPT")

    def test_unrecognized_critical_extension_fails_only_this_chain(self):
        chain = self._chain_three(
            critical=["basic_constraints", "1.3.6.1.4.1.9.9"])
        result = evaluate_chain(chain, "www.example.com", "serverAuth",
                                NOW, RECOGNIZED)
        self.assertEqual(result["reason_code"],
                         "UNRECOGNIZED_CRITICAL_EXTENSION")
        self.assertEqual(result["at_cert"], "L")
        # 同场景下关键扩展均可解释的替代链不受影响（独立计算）
        alt = evaluate_chain(self._chain_three(), "www.example.com",
                             "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(alt["verdict"], "ACCEPT")

    def test_validity_window_inclusive_endpoints(self):
        leaf = make_cert(
            "L", is_ca=False,
            not_before=NOW - timedelta(days=1),
            not_after=NOW,  # 恰好等于评估时刻 -> 仍有效
        )
        root = make_cert("R", max_depth=0, permitted=None)
        self.assertEqual(
            evaluate_chain([root, leaf], "a.example.com", "serverAuth",
                           NOW, RECOGNIZED)["verdict"],
            "ACCEPT",
        )
        expired = make_cert(
            "L2", is_ca=False,
            not_before=NOW - timedelta(days=10),
            not_after=NOW - timedelta(seconds=1),
        )
        result = evaluate_chain([root, expired], "a.example.com",
                                "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(result["reason_code"], "EXPIRED_OR_NOT_YET_VALID")

    def test_eku_mismatch(self):
        leaf = make_cert("L", is_ca=False, ekus=["clientAuth"])
        root = make_cert("R", max_depth=0)
        result = evaluate_chain([root, leaf], "a.example.com",
                                "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(result["reason_code"], "EKU_NOT_PERMITTED")

    def test_non_ca_in_pem_position_rejected(self):
        root = make_cert("R", max_depth=2)
        fake_mid = make_cert("M", is_ca=False)
        leaf = make_cert("L", is_ca=False)
        result = evaluate_chain([root, fake_mid, leaf], "a.example.com",
                                "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(result["reason_code"], "NOT_A_CA")

    def test_path_len_exact_touch_vs_overflow(self):
        # R(max_depth=1) -> M(CA) -> L(叶子)：R 下方 CA 数=1，刚好触及
        root = make_cert("R", max_depth=1)
        mid = make_cert("M", max_depth=0)
        leaf = make_cert("L", is_ca=False)
        self.assertEqual(
            evaluate_chain([root, mid, leaf], "a.example.com",
                           "serverAuth", NOW, RECOGNIZED)["verdict"],
            "ACCEPT",
        )
        # 再插入一级 CA：R 下方 CA 数=2 > 1
        deep = make_cert("D", max_depth=0)
        overflow = evaluate_chain([root, mid, deep, leaf], "a.example.com",
                                  "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(overflow["reason_code"],
                         "PATH_LEN_CONSTRAINT_VIOLATED")
        self.assertEqual(overflow["at_cert"], "R")
        # 叶子不计入 pathLen：R(max_depth=0) -> 叶子 合法
        root0 = make_cert("R0", max_depth=0)
        self.assertEqual(
            evaluate_chain([root0, leaf], "a.example.com", "serverAuth",
                           NOW, RECOGNIZED)["verdict"],
            "ACCEPT",
        )

    def test_empty_permitted_subtrees_rejects_all_names(self):
        root = make_cert("R", max_depth=0, permitted=[])  # 显式空允许集合
        leaf = make_cert("L", is_ca=False)
        result = evaluate_chain([root, leaf], "a.example.com",
                                "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(result["reason_code"], "NAME_NOT_PERMITTED")

    def test_disjoint_permitted_intersection_rejects(self):
        root = make_cert("R", max_depth=0, permitted=["a.com"])
        leaf = make_cert("L", is_ca=False)
        result = evaluate_chain([root, leaf], "host.a.com", "serverAuth",
                                NOW, RECOGNIZED)
        self.assertEqual(result["verdict"], "ACCEPT")
        root_b = make_cert("R", max_depth=0, permitted=["b.org"])
        # 两个 CA 的允许命名空间无交集（在同一链上累积）
        mid = make_cert("M", max_depth=0, permitted=["a.com"])
        leaf2 = make_cert("L2", is_ca=False)
        bad = evaluate_chain([root_b, mid, leaf2], "host.a.com",
                             "serverAuth", NOW, RECOGNIZED)
        self.assertEqual(bad["reason_code"], "NAME_NOT_PERMITTED")


class ScenarioIntegrationTests(unittest.TestCase):
    def setUp(self):
        scenario_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "certchain", "scenarios", "scenario_demo.json",
        )
        with open(scenario_path, "r", encoding="utf-8") as fh:
            import json
            self.data = json.load(fh)

    def test_limits_respected(self):
        self.assertLessEqual(len(self.data["certificates"]), 9)
        self.assertLessEqual(len(self.data["edges"]), 14)
        self.assertLessEqual(len(self.data["queries"]), 6)

    def test_cross_signing_enumerates_independent_chains(self):
        scenario = load_scenario(self.data)
        chains = enumerate_chains(scenario, "L1")
        ids = sorted(tuple(c.cert_id for c in c) for c in chains)
        self.assertEqual(ids, [
            ("A1", "B1", "L1"),
            ("A2", "B1", "L1"),
            ("A2", "B2", "L1"),
        ])

    def test_full_report_verdicts(self):
        report = run_scenario(self.data)
        by_id = {q["query"]["id"]: q for q in report["queries"]}

        q1 = by_id["q1-cross-sign-tie-break"]
        self.assertEqual(q1["verdict"], "ACCEPT")
        self.assertEqual(q1["selected_chain"], ["A1", "B1", "L1"])
        self.assertTrue(all(c["verdict"] == "ACCEPT" for c in q1["candidates"]))

        q2 = by_id["q2-label-boundary-lookalike"]
        self.assertEqual(q2["verdict"], "REJECT")
        self.assertTrue(all(c["reason_code"] == "NAME_NOT_PERMITTED"
                            for c in q2["candidates"]))

        q3 = by_id["q3-exclusion-overrides-permitted"]
        self.assertTrue(all(c["reason_code"] == "NAME_EXCLUDED"
                            for c in q3["candidates"]))

        q4 = by_id["q4-depth-exact-touch-and-cross-sign-violation"]
        self.assertEqual(q4["selected_chain"], ["A1", "B1", "C1", "L2"])
        self.assertEqual(
            {tuple(c["chain"]): c["reason_code"] for c in q4["candidates"]},
            {
                ("A1", "B1", "C1", "L2"): None,
                ("A2", "B1", "C1", "L2"): "PATH_LEN_CONSTRAINT_VIOLATED",
                ("A2", "B2", "C1", "L2"): "PATH_LEN_CONSTRAINT_VIOLATED",
            },
        )

        q5 = by_id["q5-unrecognized-critical-per-chain"]
        self.assertTrue(all(
            c["reason_code"] == "UNRECOGNIZED_CRITICAL_EXTENSION"
            for c in q5["candidates"]
        ))
        # 替代链各自保留独立累积状态，不共享、不污染
        states = [tuple(s["state"]["excluded_subtrees"])
                  for c in q5["candidates"] for s in c["steps"][:1]]
        self.assertEqual(len(set(states)), 2)  # A1 与 A2 锚约束不同

        q6 = by_id["q6-expired-leaf"]
        self.assertTrue(all(c["reason_code"] == "EXPIRED_OR_NOT_YET_VALID"
                            for c in q6["candidates"]))

    def test_shorter_chain_preferred_over_longer(self):
        # 增加一条更长的合法路径，验证最短链优先
        data = {
            "evaluation_time": "2026-12-02T00:00:00Z",
            "recognized_extensions": ["basic_constraints"],
            "trust_anchors": ["R"],
            "certificates": [
                {"id": "R", "subject": "CN=R", "is_ca": True,
                 "not_before": "2025-01-01T00:00:00Z",
                 "not_after": "2028-01-01T00:00:00Z", "max_depth": 3,
                 "permitted": None, "excluded": [],
                 "critical_extensions": ["basic_constraints"], "ekus": []},
                {"id": "M", "subject": "CN=M", "is_ca": True,
                 "not_before": "2025-01-01T00:00:00Z",
                 "not_after": "2028-01-01T00:00:00Z", "max_depth": 1,
                 "permitted": None, "excluded": [],
                 "critical_extensions": ["basic_constraints"], "ekus": []},
                {"id": "L", "subject": "CN=L", "is_ca": False,
                 "not_before": "2025-01-01T00:00:00Z",
                 "not_after": "2028-01-01T00:00:00Z", "max_depth": None,
                 "permitted": None, "excluded": [],
                 "critical_extensions": ["basic_constraints"],
                 "ekus": ["serverAuth"]},
            ],
            "edges": [
                {"parent": "R", "child": "M"},
                {"parent": "R", "child": "L"},
                {"parent": "M", "child": "L"},
            ],
            "queries": [{"id": "x", "domain": "host.example.com",
                         "leaf_cert": "L", "required_eku": "serverAuth"}],
        }
        report = run_scenario(data)
        q = report["queries"][0]
        self.assertEqual(q["selected_chain"], ["R", "L"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
