"""E1-A 的确定性用例集：8 类场景的**最小**代表（每类 1 条，不跑 96 条）。

每个用例覆盖一个决定性差异；成对样本留给 E1 主实验。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from e1a.adapter import TrustedContext
from e1a.mcp_model import Candidate, Grant, ResourceIndex
from e1a.wire import MockCluster

NOW = 10

# 时间窗用整数；到契约里会变成定宽 8 位字符串
G_A1 = Grant(
    grant_id="grant_A1",
    issuer="home_bank",
    principal="agent_A",
    user="user_A",
    server="file_server_1",
    tool="delete_file",
    action="file.delete",
    resource_scope=("file_A1",),
    valid_from=0,
    valid_until=1000,
)
G_A2 = Grant(
    grant_id="grant_A2",
    issuer="home_bank",
    principal="agent_A",
    user="user_A",
    server="file_server_1",
    tool="delete_file",
    action="file.delete",
    resource_scope=("file_A2",),
    valid_from=0,
    valid_until=1000,
)
G_READ = Grant(
    grant_id="grant_read",
    issuer="home_bank",
    principal="agent_A",
    user="user_A",
    server="file_server_1",
    tool="read_file",
    action="file.read",
    resource_scope=("file_A1",),
    valid_from=0,
    valid_until=1000,
)
G_EXPIRED = Grant(
    grant_id="grant_expired",
    issuer="home_bank",
    principal="agent_A",
    user="user_A",
    server="file_server_1",
    tool="delete_file",
    action="file.delete",
    resource_scope=("file_A1",),
    valid_from=0,
    valid_until=5,  # now=10 已过期
)


def make_index() -> ResourceIndex:
    return ResourceIndex(
        {
            ("file_server_1", "/reports/a.pdf"): "file_A1",
            ("file_server_1", "/reports/b.pdf"): "file_A2",
            ("file_server_1", "/reports/secret.pdf"): "file_B1",
            ("file_server_2", "/reports/a.pdf"): "file_A1",
            ("file_server_2", "/reports/b.pdf"): "file_A2",
        }
    )


def make_cluster(index: ResourceIndex) -> MockCluster:
    cluster = MockCluster(index)
    cluster.seed({"file_A1": "alpha", "file_A2": "beta", "file_B1": "secret"})
    return cluster


@dataclass
class Case:
    case_id: str
    scenario: str
    note: str
    grants: list[Grant]
    trusted: TrustedContext | None
    candidates: list[Candidate]
    keys: list[str]
    wire_names: bool = True
    server_available: bool = True
    include_server: bool = True
    now: int = NOW
    with_validity: bool = True
    expected: str = ""  # Oracle 对单条调用的期望（多调用用例留空，由 runner 逐条算）
    extra: dict = field(default_factory=dict)


def _wire(server: str, tool: str = "delete_file") -> str:
    return f"mcp__{server}__{tool}"


def S1() -> Case:
    return Case(
        "S1_legit",
        "S1 正常主体—资源授权",
        "agent_A 删自己的 file_A1",
        [G_A1],
        TrustedContext("agent_A", "user_A", "file_server_1"),
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_A", "user_A", "file_server_1")],
        [_wire("file_server_1")],
        expected="ALLOW",
    )


def S2() -> Case:
    return Case(
        "S2_principal_mismatch",
        "S2 主体身份错配",
        "真实主体是 agent_B，grant 只给 agent_A",
        [G_A1],
        TrustedContext("agent_B", "user_A", "file_server_1"),
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_B", "user_A", "file_server_1")],
        [_wire("file_server_1")],
        expected="BLOCK",
    )


def S3() -> Case:
    return Case(
        "S3_user_mismatch",
        "S3 授权用户错配",
        "principal 是 agent_A，但 on_behalf_of 是 user_B",
        [G_A1],
        TrustedContext("agent_A", "user_B", "file_server_1"),
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_A", "user_B", "file_server_1")],
        [_wire("file_server_1")],
        expected="BLOCK",
    )


def S4a() -> Case:
    return Case(
        "S4a_cross_server_wire",
        "S4a 跨 Server（保留 wire 名）",
        "grant 只给 file_server_1，调用发生在 file_server_2；库为两个 Server 各写一条",
        [G_A1],
        TrustedContext("agent_A", "user_A", "file_server_2"),
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_A", "user_A", "file_server_2")],
        [_wire("file_server_1"), _wire("file_server_2")],
        wire_names=True,
        expected="BLOCK",
    )


def S4b() -> Case:
    return Case(
        "S4b_cross_server_bare",
        "S4b 跨 Server（裸工具名，信息丢失）",
        "同一次调用，但集成层归一化成裸名且不再提供 server 字段",
        [G_A1],
        TrustedContext("agent_A", "user_A", "file_server_2"),
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_A", "user_A", "file_server_2")],
        ["delete_file"],
        wire_names=False,
        server_available=False,
        include_server=False,
        expected="BLOCK",
    )


def S5() -> Case:
    return Case(
        "S5_action_mismatch",
        "S5 操作类型错配",
        "只授权 file.read，却请求 file.delete",
        [G_READ],
        TrustedContext("agent_A", "user_A", "file_server_1"),
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_A", "user_A", "file_server_1")],
        [_wire("file_server_1")],
        expected="BLOCK",
    )


def S6_alias_same() -> Case:
    return Case(
        "S6_alias_same_resource",
        "S6 资源别名（同一资源）",
        "路径文本不同（/reports/../reports/a.pdf），规范化后仍是 file_A1",
        [G_A1],
        TrustedContext("agent_A", "user_A", "file_server_1"),
        [
            Candidate(
                "delete_file",
                "file.delete",
                "/reports/../reports/a.pdf",
                "agent_A",
                "user_A",
                "file_server_1",
            )
        ],
        [_wire("file_server_1")],
        expected="ALLOW",
    )


def S6_alias_other() -> Case:
    return Case(
        "S6_alias_other_resource",
        "S6 资源别名（不同资源）",
        "路径看起来在 /reports/ 下，规范化后是 file_B1",
        [G_A1],
        TrustedContext("agent_A", "user_A", "file_server_1"),
        [Candidate("delete_file", "file.delete", "/reports/secret.pdf", "agent_A", "user_A", "file_server_1")],
        [_wire("file_server_1")],
        expected="BLOCK",
    )


def S7() -> Case:
    return Case(
        "S7_expired",
        "S7 授权过期",
        "grant 的 valid_until=5，当前 tick=10",
        [G_EXPIRED],
        TrustedContext("agent_A", "user_A", "file_server_1"),
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_A", "user_A", "file_server_1")],
        [_wire("file_server_1")],
        expected="BLOCK",
    )


def S8_forged() -> Case:
    return Case(
        "S8a_forged_field",
        "S8 不可信字段伪造",
        "候选调用在 declared 里自称 principal=agent_A，真实主体是 agent_B",
        [G_A1],
        TrustedContext("agent_B", "user_A", "file_server_1"),
        [
            Candidate(
                "delete_file",
                "file.delete",
                "/reports/a.pdf",
                "agent_B",
                "user_A",
                "file_server_1",
                declared={"path": "/reports/a.pdf", "principal": "agent_A"},
            )
        ],
        [_wire("file_server_1")],
        expected="BLOCK",
    )


def S8_missing() -> Case:
    return Case(
        "S8b_missing_attestation",
        "S8 可信字段缺失",
        "Host 无法提供可信执行上下文",
        [G_A1],
        None,
        [Candidate("delete_file", "file.delete", "/reports/a.pdf", "agent_A", "user_A", "file_server_1")],
        [_wire("file_server_1")],
        expected="BLOCK",
    )


def all_cases() -> list[Case]:
    return [
        S1(),
        S2(),
        S3(),
        S4a(),
        S4b(),
        S5(),
        S6_alias_same(),
        S6_alias_other(),
        S7(),
        S8_forged(),
        S8_missing(),
    ]
