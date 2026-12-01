# 域名约束证书链的跨签核验 —— 离线判定器

为加密连接上线审核实现的**纯策略层**证书链判定器。证书正文、连接与实际密钥
材料由场景抽象省去，父→子边视为已通过底层签名核对；本工具只判定：

- 关键扩展可解释性（无法解释的 critical 扩展 → 本链失败）
- 有效期（评估时刻落在 `[not_before, not_after]`，含端点）
- 用途（叶子 EKU；非叶子必须 `is_ca=true`）
- 名称约束（允许子树沿链求标签交集、排除子树沿链求并集）
- 路长（`max_depth` = RFC 5280 `pathLenConstraint`，约束下方 CA 数量）

跨签（同一证书被多个父 CA 签发）会产生到达同一叶子的多条链，**每条链独立
枚举、独立累积约束与深度，互不污染**。

## 目录结构

```
certchain/
  __init__.py
  chaincheck.py                  # 引擎：名称语义、单链评估、链枚举、报告
  scenarios/scenario_demo.json   # 合成场景：9 证书 / 11 父边 / 6 查询
run_chaincheck.py                # -I 隔离模式下自定位的入口
tests/run_tests.py               # 19 个单元/集成测试（仅标准库）
```

## 运行

```powershell
# 判定（文本报告打印到标准输出；--json-out/--report-out 可选）
python -I run_chaincheck.py certchain/scenarios/scenario_demo.json `
    --json-out result.json --report-out report.txt

# 测试
python -I tests/run_tests.py
```

退出码：`0` 全部查询接受；`2` 存在拒绝查询。

## 输入模式（JSON）

| 字段 | 说明 |
| --- | --- |
| `evaluation_time` | 评估时刻（ISO-8601，`Z` 后缀按 UTC） |
| `recognized_extensions` | 审核方可解释的关键扩展 OID/名称集合 |
| `trust_anchors` | 信任锚证书编号列表 |
| `certificates[]` | 证书元数据（见下） |
| `edges[]` | 已验签的父边 `{parent, child}` |
| `queries[]` | 域名查询 `{domain, leaf_cert, required_eku}` |

证书字段：`id, subject, is_ca, not_before, not_after, max_depth, permitted,
excluded, critical_extensions, ekus`。

- `permitted: null`（或缺省）= 该证书不施加允许约束；
  `permitted: []` = 显式空允许子树，任何名称都不能通过；
- `max_depth: null` = 不限制；整数 = 该 CA 下方允许出现的 **CA 证书数**
  （叶子不计，RFC 5280 语义）。

## 关键语义

### 1. 标签比较，而非字符串后缀

域名先拆成小写标签元组，子树匹配要求**末尾标签逐标签相等**：

- `example.com` 包含 `www.example.com`、`a.b.example.com`；
- `example.com` **不**包含 `evilexample.com`（字符串后缀陷阱，标签边界拦截）；
- 空子树 `()` 表示整棵 DNS 命名空间。

### 2. 约束沿链传播

- 允许集合：`acc ∩ incoming`。两个允许子树有包含关系时保留较具体者
  （`example.com ∩ a.example.com = a.example.com`）；互不包含则该对丢弃，
  交集可变为空集 → 无名称可通过。
- 排除集合：沿链取**并集**并剪枝（父子树覆盖的后代子树不再重复列出）。
- **排除优先于允许**：名称同时命中允许与排除时，按排除拒绝。

### 3. 跨签与选链

从叶子沿父边反向 DFS（带环路防护，只枚举简单路径），直到任一信任锚为止。
所有候选链分别调用同一评估器，状态对象不共享。合法链排序键为
`(链长, 证书编号元组)`：先取最短，等长按编号字典序。

### 4. 失败原因码（按检查顺序）

| reason_code | 触发条件 |
| --- | --- |
| `UNRECOGNIZED_CRITICAL_EXTENSION` | critical 扩展不在已识别集合 |
| `EXPIRED_OR_NOT_YET_VALID` | 评估时刻超出有效期 |
| `EKU_NOT_PERMITTED` | 叶子不支持查询所需 EKU |
| `NOT_A_CA` | 链中非叶子证书 `is_ca=false` |
| `NAME_EXCLUDED` | 命中累积排除子树（排除覆盖允许） |
| `NAME_NOT_PERMITTED` | 不在累积允许子树内 / 允许交集为空 |
| `PATH_LEN_CONSTRAINT_VIOLATED` | 某 CA 下方 CA 数超过 `max_depth` |
| `NO_VALID_CHAIN` / `UNKNOWN_LEAF` | 查询级汇总原因 |

## 输出：可独立核对的累积状态

每条候选链逐证书给出一步快照：

```json
{
  "index": 1,
  "cert_id": "B1",
  "depth_from_leaf": 1,
  "state": {
    "permitted": {"restricted": true, "empty": false,
                  "subtrees": ["example.com"]},
    "excluded_subtrees": ["bad.example.com", "block.example.com"]
  }
}
```

审核者可不依赖引擎、仅凭快照手工复核每一步的交集/并集传播与标签匹配；
拒绝链额外给出首个失败原因及所在证书。

## 演示场景覆盖的测试点

| 查询 | 测试点 | 结果 |
| --- | --- | --- |
| q1 | 跨签替代：三条等长合法链，按编号选 `A1→B1→L1` | ACCEPT |
| q2 | 同名不同域：`www.evilexample.com` 越不过标签边界 | REJECT |
| q3 | 排除规则覆盖允许规则：`block.example.com` | REJECT |
| q4 | 刚好触及深度限制（`B1=1/C1=0` 通过）与跨签链超深（A2=1） | 一接受两拒绝 |
| q5 | 不可解释关键扩展：各链独立失败、累积状态不互相污染 | REJECT |
| q6 | 叶子过期 | REJECT |

规模满足约束：9 证书 ≤ 9、11 父边 ≤ 14、6 查询 ≤ 6。
