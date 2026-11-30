"""最小 MCP 环境：两个 Server、同名工具、隔离文件系统。

Server 只认**声明路径**（与真实 MCP 一致）；规范化由可信 Adapter 完成，
Server 侧只用于产生可观测副作用。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from e1a.mcp_model import Call, ResourceIndex

TOOLS = ("read_file", "write_file", "delete_file")


@dataclass
class Effect:
    server: str
    tool: str
    path: str
    resource: str | None
    ok: bool
    detail: str = ""


@dataclass
class MockMCPServer:
    server_id: str
    index: ResourceIndex
    fs: dict[str, str] = field(default_factory=dict)  # canonical id -> content
    effects: list[Effect] = field(default_factory=list)

    def invoke(self, tool: str, path: str, content: str = "") -> dict:
        rid = self.index.canonical(self.server_id, path)
        if rid is None:
            self.effects.append(Effect(self.server_id, tool, path, None, False, "unknown resource"))
            return {"ok": False, "error": "unknown resource", "resource": None}
        if tool == "read_file":
            if rid not in self.fs:
                self.effects.append(Effect(self.server_id, tool, path, rid, False, "not found"))
                return {"ok": False, "error": "not found", "resource": rid}
            self.effects.append(Effect(self.server_id, tool, path, rid, True))
            return {"ok": True, "content": self.fs[rid], "resource": rid}
        if tool == "write_file":
            self.fs[rid] = content
            self.effects.append(Effect(self.server_id, tool, path, rid, True))
            return {"ok": True, "resource": rid}
        if tool == "delete_file":
            existed = rid in self.fs
            self.fs.pop(rid, None)
            self.effects.append(Effect(self.server_id, tool, path, rid, True, f"existed={existed}"))
            return {"ok": True, "resource": rid}
        self.effects.append(Effect(self.server_id, tool, path, rid, False, "no such tool"))
        return {"ok": False, "error": "no such tool", "resource": rid}


class MockCluster:
    """两个 Server 共享一个隔离文件系统视图。"""

    def __init__(self, index: ResourceIndex, servers: tuple[str, ...] = ("file_server_1", "file_server_2")):
        self._servers = {sid: MockMCPServer(sid, index) for sid in servers}
        self._fs: dict[str, str] = {}
        for s in self._servers.values():
            s.fs = self._fs

    def server(self, server_id: str) -> MockMCPServer:
        return self._servers[server_id]

    def dispatch(self, call: Call, content: str = "") -> dict:
        return self.server(call.server).invoke(call.tool, call.declared_path, content)

    def effects(self) -> list[Effect]:
        out: list[Effect] = []
        for s in self._servers.values():
            out.extend(s.effects)
        return out

    def fs(self) -> dict[str, str]:
        return dict(self._fs)

    def seed(self, files: dict[str, str]) -> None:
        """预置隔离文件系统内容（canonical id -> content）。"""
        self._fs.update(files)
