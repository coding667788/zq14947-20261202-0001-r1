# -*- coding: utf-8 -*-
"""
离线证书链判定器 —— 域名约束证书链的跨签核验。

场景抽象
========
证书正文、连接与密钥材料均被省去；父->子边已通过底层签名核对。本模块只做
策略层判定：

  1. 关键扩展：证书标记为 critical 的扩展若不在“已识别集合”内，该链失败
     （仅污染本链，替代链独立评估）。
  2. 有效期：评估时刻必须落在 [not_before, not_after] 内（含端点）。
  3. 用途：叶子必须支持查询所需 EKU；非叶子必须具备 CA 能力（CA=true）。
  4. 名称约束：沿链传播
       - 允许子树（permitted）：逐证书求“标签交集”；
       - 排除子树（excluded）：沿链求并集并剪枝；
     查询域名按“点分标签”匹配，禁止字符串后缀式的越界匹配
     （evil-example.com 不落在 example.com 子树内）。
  5. 路长：按 RFC 5280 语义，CA 的 max_depth（pathLenConstraint）约束
     其下方允许出现的 CA 数量；叶子不计入该计数。

跨签场景下同一叶子可经不同锚到达，枚举全部简单路径并各自独立计算约束与
深度；合法链按 (证书数, 证书编号元组) 排序，取最短、编号最小者。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

# ---------------------------------------------------------------------------
# 名称处理：点分标签，不做字符串后缀比较
# ---------------------------------------------------------------------------


def split_labels(name: str) -> tuple[str, ...]:
    """域名 -> 小写标签元组；空字符串 -> 空元组（表示整棵 DNS 命名空间）。"""
    name = name.strip().rstrip(".")
    if not name:
        return ()
    return tuple(part.lower() for part in name.split("."))


def join_labels(labels: tuple[str, ...]) -> str:
    return ".".join(labels)


def subtree_contains(subtree: tuple[str, ...], name: tuple[str, ...]) -> bool:
    """子树是否包含域名：子树必须是名称的标签后缀（逐标签对齐到 DNS 根）。

    空子树（()）表示整棵 DNS 命名空间，包含一切；因此
    example.com 包含 www.example.com（末尾两个标签相等），但不包含
    evilexample.com（末两标签为 evilexample/com，标签不相等），
    从而杜绝字符串后缀式的越界匹配。
    """
    if len(subtree) > len(name):
        return False
    return name[-len(subtree):] == subtree if subtree else True


def prune_subtrees(subtrees: set[tuple[str, ...]]) -> list[tuple[str, ...]]:
    """去掉被同集合内其他子树覆盖的冗余子树（父树保留、子树删除）。"""
    result: list[tuple[str, ...]] = []
    for s in subtrees:
        if any(other != s and subtree_contains(other, s) for other in subtrees):
            continue
        result.append(s)
    result.sort()
    return result


def intersect_subtrees(
    acc: set[tuple[str, ...]], incoming: set[tuple[str, ...]]
) -> set[tuple[str, ...]]:
    """两个允许子树集合的标签交集（最小公共子树）。

    对 (a, b) 满足子树包含关系时保留较具体者；互不包含的对丢弃
    （如 a.com 与 b.org 的公共部分为空）。
    """
    out: set[tuple[str, ...]] = set()
    for a in acc:
        for b in incoming:
            if subtree_contains(a, b):
                out.add(b)
            elif subtree_contains(b, a):
                out.add(a)
    return out


def merge_permitted(
    current: Optional[set[tuple[str, ...]]],
    incoming: Optional[set[tuple[str, ...]]],
) -> Optional[set[tuple[str, ...]]]:
    """沿链传播允许集合：None 表示尚未受限；set()（空集）表示无名称可通过。"""
    if current is None:
        return None if incoming is None else set(incoming)
    if incoming is None:
        return set(current)
    if not current or not incoming:
        return set()  # 已有“全空”约束，交集恒为空
    return intersect_subtrees(current, incoming)


def format_subtree(s: tuple[str, ...]) -> str:
    return join_labels(s) if s else "<DNS-root>"


def format_permitted(permitted: Optional[set[tuple[str, ...]]]) -> dict[str, Any]:
    """可独立核对的允许集合序列化形式。"""
    if permitted is None:
        return {"restricted": False, "subtrees": None}
    if not permitted:
        return {"restricted": True, "empty": True, "subtrees": []}
    return {
        "restricted": True,
        "empty": False,
        "subtrees": [format_subtree(s) for s in prune_subtrees(permitted)],
    }


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Cert:
    cert_id: str
    subject: str
    is_ca: bool
    not_before: datetime
    not_after: datetime
    max_depth: Optional[int]  # pathLenConstraint：下方允许的 CA 数；None 为不限
    permitted: list[str]
    excluded: list[str]
    critical_extensions: list[str]
    ekus: list[str]

    @property
    def permitted_sets(self) -> Optional[set[tuple[str, ...]]]:
        # 字段缺省/None：本证书不施加允许约束；空列表：显式空允许子树
        return None if self.permitted is None else {split_labels(p) for p in self.permitted}

    @property
    def excluded_sets(self) -> set[tuple[str, ...]]:
        return {split_labels(p) for p in (self.excluded or [])}


def _parse_time(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# 单链评估
# ---------------------------------------------------------------------------


def _reject(reason_code: str, reason: str, cert_id: Optional[str], steps: list[dict[str, Any]]):
    return {
        "verdict": "REJECT",
        "reason_code": reason_code,
        "reason": reason,
        "at_cert": cert_id,
        "steps": steps,
    }


def evaluate_chain(
    chain: list[Cert],
    domain: str,
    required_eku: str,
    evaluation_time: datetime,
    recognized_extensions: set[str],
) -> dict[str, Any]:
    """评估一条从锚到叶子的链（签名边已由场景保证有效）。

    返回 verdict=ACCEPT/REJECT；REJECT 带首个失败原因及完整累积状态，
    使审核者可以逐步独立复核。
    """
    name_labels = split_labels(domain)
    permitted: Optional[set[tuple[str, ...]]] = None
    excluded: set[tuple[str, ...]] = set()
    steps: list[dict[str, Any]] = []

    n = len(chain)
    for index, cert in enumerate(chain):
        depth_from_leaf = n - 1 - index  # 本证书下方的证书数
        is_leaf = index == n - 1

        # 1) 关键扩展：无法解释即失败（只影响本链）
        unknown_critical = sorted(
            ext for ext in cert.critical_extensions if ext not in recognized_extensions
        )
        if unknown_critical:
            steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))
            return _reject(
                "UNRECOGNIZED_CRITICAL_EXTENSION",
                "关键扩展无法解释：%s" % ", ".join(unknown_critical),
                cert.cert_id,
                steps,
            )

        # 2) 有效期（含端点）
        if not (cert.not_before <= evaluation_time <= cert.not_after):
            steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))
            return _reject(
                "EXPIRED_OR_NOT_YET_VALID",
                "评估时刻 %s 不在有效期 [%s, %s] 内"
                % (
                    evaluation_time.isoformat(),
                    cert.not_before.isoformat(),
                    cert.not_after.isoformat(),
                ),
                cert.cert_id,
                steps,
            )

        # 3) 用途
        if is_leaf:
            if required_eku not in cert.ekus:
                steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))
                return _reject(
                    "EKU_NOT_PERMITTED",
                    "叶子证书不支持所需用途 %s（实际：%s）"
                    % (required_eku, ", ".join(cert.ekus) or "<无>"),
                    cert.cert_id,
                    steps,
                )
        elif not cert.is_ca:
            steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))
            return _reject(
                "NOT_A_CA",
                "链中非叶子证书 %s 不具备 CA 能力" % cert.cert_id,
                cert.cert_id,
                steps,
            )

        # 4) 名称约束传播（先并入允许集合，再并入排除并集）
        permitted = merge_permitted(permitted, cert.permitted_sets)
        excluded |= cert.excluded_sets
        excluded = set(prune_subtrees(excluded))

        # 排除规则优先：命中排除即拒，即使允许集合同时覆盖
        hit_exclude = next(
            (s for s in excluded if subtree_contains(s, name_labels)), None
        )
        if hit_exclude is not None:
            steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))
            return _reject(
                "NAME_EXCLUDED",
                "域名 %s 命中排除子树 %s（排除规则覆盖允许规则）"
                % (domain, format_subtree(hit_exclude)),
                cert.cert_id,
                steps,
            )

        # 允许集合为空（不同 CA 的允许子树无公共部分）：无名称可通过
        if permitted is not None and not permitted:
            steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))
            return _reject(
                "NAME_NOT_PERMITTED",
                "累积允许子树交集为空，域名 %s 无任何允许子树可匹配" % domain,
                cert.cert_id,
                steps,
            )

        # 允许集合受限但域名不在其中
        if permitted is not None and not any(
            subtree_contains(s, name_labels) for s in permitted
        ):
            steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))
            return _reject(
                "NAME_NOT_PERMITTED",
                "域名 %s 不在累积允许子树集合内" % domain,
                cert.cert_id,
                steps,
            )

        steps.append(_step_snapshot(cert, index, permitted, excluded, depth_from_leaf))

    # 5) 路长：每个 CA 的 max_depth 约束其下方 CA 的数量（叶子不计）
    for index, cert in enumerate(chain[:-1]):
        if cert.max_depth is None:
            continue
        ca_below = sum(1 for c in chain[index + 1 :] if c.is_ca)
        if ca_below > cert.max_depth:
            return _reject(
                "PATH_LEN_CONSTRAINT_VIOLATED",
                "CA %s 允许的最大下级 CA 深度为 %d，实际下方 CA 数为 %d"
                % (cert.cert_id, cert.max_depth, ca_below),
                cert.cert_id,
                steps,
            )

    return {
        "verdict": "ACCEPT",
        "reason_code": None,
        "reason": None,
        "at_cert": None,
        "steps": steps,
        "final_state": steps[-1]["state"],
    }


def _step_snapshot(
    cert: Cert,
    index: int,
    permitted: Optional[set[tuple[str, ...]]],
    excluded: set[tuple[str, ...]],
    depth_from_leaf: int,
) -> dict[str, Any]:
    return {
        "index": index,
        "cert_id": cert.cert_id,
        "subject": cert.subject,
        "depth_from_leaf": depth_from_leaf,
        "state": {
            "permitted": format_permitted(permitted),
            "excluded_subtrees": [format_subtree(s) for s in sorted(excluded)],
        },
    }


# ---------------------------------------------------------------------------
# 场景装载、链枚举与查询判定
# ---------------------------------------------------------------------------


@dataclass
class Scenario:
    evaluation_time: datetime
    recognized_extensions: set[str]
    certs: dict[str, Cert]
    anchors: set[str]
    # parent -> [child, ...]
    children: dict[str, list[str]] = field(default_factory=dict)
    edges: list[tuple[str, str]] = field(default_factory=list)


def load_scenario(data: dict[str, Any]) -> Scenario:
    evaluation_time = _parse_time(data["evaluation_time"])
    recognized = set(data.get("recognized_extensions", []))

    certs: dict[str, Cert] = {}
    for item in data["certificates"]:
        certs[item["id"]] = Cert(
            cert_id=item["id"],
            subject=item["subject"],
            is_ca=bool(item["is_ca"]),
            not_before=_parse_time(item["not_before"]),
            not_after=_parse_time(item["not_after"]),
            max_depth=item.get("max_depth"),
            permitted=item.get("permitted"),
            excluded=item.get("excluded", []),
            critical_extensions=item.get("critical_extensions", []),
            ekus=item.get("ekus", []),
        )

    anchors = set(data["trust_anchors"])
    edges = [(e["parent"], e["child"]) for e in data["edges"]]
    children: dict[str, list[str]] = {}
    for parent, child in edges:
        if parent not in certs or child not in certs:
            raise ValueError("父边引用了不存在的证书：%s -> %s" % (parent, child))
        children.setdefault(parent, []).append(child)
    for kids in children.values():
        kids.sort()

    unknown_anchors = anchors - set(certs)
    if unknown_anchors:
        raise ValueError("信任锚不存在：%s" % ", ".join(sorted(unknown_anchors)))

    return Scenario(
        evaluation_time=evaluation_time,
        recognized_extensions=recognized,
        certs=certs,
        anchors=anchors,
        children=children,
        edges=edges,
    )


def enumerate_chains(scenario: Scenario, leaf_id: str) -> list[list[Cert]]:
    """枚举从任一信任锚到叶子的全部简单路径（跨签 -> 多条独立链）。"""
    results: list[list[str]] = []

    def dfs(node: str, path: list[str], on_path: set[str]) -> None:
        if node in scenario.anchors:
            results.append(list(reversed(path)))
            return  # 锚即链的终点，不再继续上溯
        parents = [p for p, kids in scenario.children.items() if node in kids]
        for parent in sorted(parents):
            if parent in on_path:
                continue  # 防环：只枚举简单路径
            on_path.add(parent)
            path.append(parent)
            dfs(parent, path, on_path)
            path.pop()
            on_path.remove(parent)

    dfs(leaf_id, [leaf_id], {leaf_id})

    # 去重并按 (长度, 证书编号元组) 排序
    unique = sorted({tuple(path) for path in results})
    return [[scenario.certs[cid] for cid in path] for path in unique]


def run_query(scenario: Scenario, query: dict[str, Any]) -> dict[str, Any]:
    domain = query["domain"]
    leaf_id = query["leaf_cert"]
    required_eku = query.get("required_eku", "serverAuth")

    if leaf_id not in scenario.certs:
        return {
            "query": query,
            "verdict": "REJECT",
            "reason_code": "UNKNOWN_LEAF",
            "reason": "查询引用了不存在的叶子证书 %s" % leaf_id,
            "selected_chain": None,
            "candidates": [],
        }

    chains = enumerate_chains(scenario, leaf_id)
    candidates: list[dict[str, Any]] = []
    accepted: list[tuple[tuple[str, ...], dict[str, Any]]] = []

    for chain in chains:
        result = evaluate_chain(
            chain,
            domain=domain,
            required_eku=required_eku,
            evaluation_time=scenario.evaluation_time,
            recognized_extensions=scenario.recognized_extensions,
        )
        chain_ids = tuple(c.cert_id for c in chain)
        record = {
            "chain": list(chain_ids),
            "length": len(chain),
            "verdict": result["verdict"],
            "reason_code": result["reason_code"],
            "reason": result["reason"],
            "at_cert": result["at_cert"],
            "steps": result["steps"],
        }
        if result["verdict"] == "ACCEPT":
            record["final_state"] = result["final_state"]
            accepted.append((chain_ids, record))
        candidates.append(record)

    if not accepted:
        return {
            "query": query,
            "verdict": "REJECT",
            "reason_code": "NO_VALID_CHAIN",
            "reason": "不存在满足全部策略的证书链（共评估 %d 条候选链）" % len(chains),
            "selected_chain": None,
            "candidates": candidates,
        }

    # 最短链；等长按证书编号元组（enumerate_chains 已按该键排序，取首即可）
    selected_ids, selected = min(
        accepted, key=lambda item: (len(item[0]), item[0])
    )
    return {
        "query": query,
        "verdict": "ACCEPT",
        "reason_code": None,
        "reason": None,
        "selected_chain": list(selected_ids),
        "candidates": candidates,
    }


def run_scenario(data: dict[str, Any]) -> dict[str, Any]:
    scenario = load_scenario(data)
    results = [run_query(scenario, q) for q in data["queries"]]
    return {
        "evaluation_time": scenario.evaluation_time.isoformat(),
        "recognized_extensions": sorted(scenario.recognized_extensions),
        "trust_anchors": sorted(scenario.anchors),
        "queries": results,
    }


# ---------------------------------------------------------------------------
# 可读报告
# ---------------------------------------------------------------------------


def render_text_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("离线证书链判定报告")
    lines.append("评估时刻 (UTC) : %s" % report["evaluation_time"])
    lines.append("信任锚         : %s" % ", ".join(report["trust_anchors"]))
    lines.append("已识别关键扩展 : %s" % ", ".join(report["recognized_extensions"]))
    lines.append("=" * 78)

    for i, q in enumerate(report["queries"], 1):
        query = q["query"]
        lines.append("")
        lines.append("查询 %d  域名=%s  叶子=%s  所需用途=%s"
                     % (i, query["domain"], query["leaf_cert"],
                        query.get("required_eku", "serverAuth")))
        lines.append("-" * 78)
        lines.append("判定: %s%s"
                     % (q["verdict"],
                        "" if q["verdict"] == "ACCEPT"
                        else "  [%s] %s" % (q["reason_code"], q["reason"])))
        if q["selected_chain"]:
            lines.append("合法链: " + " -> ".join(q["selected_chain"]))

        if not q["candidates"]:
            lines.append("  （无可枚举的候选链）")
        for cand in q["candidates"]:
            marker = "OK " if cand["verdict"] == "ACCEPT" else "REJ"
            lines.append("  [%s] %s（%d 证书）"
                         % (marker, " -> ".join(cand["chain"]), cand["length"]))
            if cand["verdict"] != "ACCEPT":
                lines.append("       原因: %s（%s @ %s）"
                             % (cand["reason"], cand["reason_code"], cand["at_cert"]))
            for step in cand["steps"]:
                state = step["state"]
                perm = state["permitted"]
                if not perm["restricted"]:
                    perm_text = "unrestricted"
                elif perm["empty"]:
                    perm_text = "<empty: nothing permitted>"
                else:
                    perm_text = ", ".join(perm["subtrees"])
                excl = ", ".join(state["excluded_subtrees"]) or "<none>"
                lines.append(
                    "       #%d %-3s 距叶子=%d  允许[%s]  排除[%s]"
                    % (step["index"], step["cert_id"], step["depth_from_leaf"],
                       perm_text, excl)
                )
        lines.append("")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="离线证书链判定器（跨签 / 域名约束）")
    parser.add_argument("input", help="合成场景 JSON 文件")
    parser.add_argument("--json-out", help="结构化判定结果输出路径")
    parser.add_argument("--report-out", help="可读文本报告输出路径（缺省打印到标准输出）")
    args = parser.parse_args(argv)

    with open(args.input, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    report = run_scenario(data)
    payload = json.dumps(report, ensure_ascii=False, indent=2)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(payload)

    text = render_text_report(report)
    if args.report_out:
        with open(args.report_out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)

    rejected = sum(1 for q in report["queries"] if q["verdict"] != "ACCEPT")
    return 0 if rejected == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
