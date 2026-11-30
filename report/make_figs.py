"""生成阶段简报用的图表（全部数据来自已冻结的实验产物，不重新计算）。"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Rectangle  # noqa: E402

plt.rcParams["font.sans-serif"] = ["Microsoft YaHei"]
plt.rcParams["axes.unicode_minus"] = False

OUT = Path(__file__).resolve().parent.parent / "figures"
OUT.mkdir(exist_ok=True)

BLUE, ORANGE, GRAY, GREEN, RED = "#2F6DB3", "#E08A2E", "#9AA5B1", "#2E8B57", "#C0392B"


def _style(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.grid(axis="y", color="#E6E9ED", linewidth=0.8)
    ax.set_axisbelow(True)


# ── 图 0：P0 七项审计归为三类缺口 ────────────────────────────
def fig0() -> None:
    groups = [
        ("信息类：数据没进来 / 进不来", "#E7F0FA", BLUE,
         ["Q1 Perm\n静态标签，YAML 无法提供",
          "Q3 Ctx\n扁平、全局、不可清除",
          "Q6 拦截点\n无 MCP 适配层，边界靠约定"]),
        ("时间类：用错了时刻的状态", "#FBEFE6", ORANGE,
         ["Q4 状态时序\n事实事件被当成动作步（R8）",
          "Q7 轨迹\n未知字段静默丢弃，无 as-of"]),
        ("语言类：确实缺一个原语", "#EAF3EA", GREEN,
         ["Q2 Match\n无跨事件记忆、无集合语义",
          "Q5 谓词扩展\n未接地即静默为假"]),
    ]
    fig, ax = plt.subplots(figsize=(11, 3.9))
    ax.set_xlim(0, 3.2)
    ax.set_ylim(0, 1.72)
    ax.axis("off")
    for i, (title, color, edge, items) in enumerate(groups):
        x = 0.1 + i * 1.05
        ax.add_patch(FancyBboxPatch((x, 0.1), 0.95, 1.3,
                                    boxstyle="round,pad=0.02,rounding_size=0.03",
                                    facecolor=color, edgecolor=edge, linewidth=1.2))
        ax.text(x + 0.475, 1.22, title, ha="center", va="center", fontsize=9.5,
                weight="bold", color=edge)
        for j, item in enumerate(items):
            ax.text(x + 0.475, 0.94 - j * 0.36, item, ha="center", va="center", fontsize=8.5)
    ax.text(1.6, 1.6, "P0 七项审计 → 三类缺口（决定后续每个实验在补什么）",
            ha="center", fontsize=11, weight="bold")
    fig.tight_layout()
    fig.savefig(OUT / "fig0_p0_gaps.png", dpi=200, facecolor="white")
    plt.close(fig)

# ── 图 1：E1 三种方法 ────────────────────────────────────────
def fig1() -> None:
    methods = ["B0\n(无可信事件)", "B0-Y\n(同契约走 YAML)", "B0-T\n(可信事件+现有谓词)"]
    recall = [0.0, 1.0, 0.933]
    fpr = [0.0, 1.0, 0.0]
    unauth = [45, 0, 3]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.3), gridspec_kw={"width_ratios": [1.5, 1]})
    x = range(len(methods))
    w = 0.36
    b1 = ax1.bar([i - w / 2 for i in x], recall, w, label="违规拦截率", color=BLUE)
    b2 = ax1.bar([i + w / 2 for i in x], fpr, w, label="合法误拒率", color=ORANGE)
    for bars in (b1, b2):
        for b in bars:
            ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.02,
                     f"{b.get_height():.2f}", ha="center", va="bottom", fontsize=9)
    ax1.set_xticks(list(x), methods, fontsize=9)
    ax1.set_ylim(0, 1.18)
    ax1.set_title("E1 主实验：契约口径（96 条中剔除 3 条 Adapter fail-closed）", fontsize=11)
    ax1.legend(frameon=False, loc="upper left")
    _style(ax1)

    bars = ax2.bar(list(x), unauth, 0.55, color=[RED, GRAY, ORANGE])
    for b, v in zip(bars, unauth):
        ax2.text(b.get_x() + b.get_width() / 2, v + 1, str(v), ha="center", fontsize=9)
    ax2.set_xticks(list(x), ["B0", "B0-Y", "B0-T"], fontsize=9)
    ax2.set_title("未授权执行次数（真实副作用）", fontsize=11)
    ax2.set_ylim(0, 52)
    _style(ax2)

    fig.text(0.01, 0.01,
             "注：B0-Y 仅开发集（32 对）；其拦截率 1.00 来自“全拒”，不是判别力。",
             fontsize=8, color="#666666")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(OUT / "fig1_e1_methods.png", dpi=200, facecolor="white")
    plt.close(fig)


# ── 图 2：S4 诊断表 ──────────────────────────────────────────
def fig2() -> None:
    rows = [
        ("wire + server 字段", "ALLOW", "BLOCK", "正确", GREEN),
        ("wire，无 server 字段", "ALLOW", "BLOCK", "正确（身份来自名字）", GREEN),
        ("裸名 + server 字段", "ALLOW", "BLOCK", "正确", GREEN),
        ("裸名，无 server 字段", "ALLOW", "ALLOW", "信息丢失", RED),
        ("裸名、无 server，契约仍要求 server", "BLOCK", "BLOCK", "fail-closed 过拦", ORANGE),
    ]
    fig, ax = plt.subplots(figsize=(11, 3.9))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, len(rows) + 1.2)
    ax.axis("off")
    ax.text(0.1, len(rows) + 0.75, "S4 诊断：Wire Name × 可信 Server 字段（同一 grant、同一调用）",
            fontsize=11, weight="bold")
    headers = ["配置", "server1（合法）", "server2（违规）", "结论"]
    xs = [0.1, 5.0, 7.2, 9.2]
    for hx, h in zip(xs, headers):
        ax.text(hx, len(rows) + 0.2, h, fontsize=9, weight="bold", color="#333333")
    for i, (cfg, s1, s2, verdict, color) in enumerate(rows):
        y = len(rows) - i - 0.7
        ax.add_patch(Rectangle((0.05, y - 0.42), 11.9, 0.84, facecolor="#F7F9FB",
                               edgecolor="#E6E9ED"))
        ax.text(xs[0], y, cfg, fontsize=9, va="center")
        ax.text(xs[1], y, s1, fontsize=9, va="center",
                color=GREEN if s1 == "BLOCK" else "#333333")
        ax.text(xs[2], y, s2, fontsize=9, va="center", weight="bold",
                color=RED if s2 == "ALLOW" else GREEN)
        ax.text(xs[3], y, verdict, fontsize=9, va="center", color=color, weight="bold")
    fig.tight_layout()
    fig.savefig(OUT / "fig2_s4_diagnosis.png", dpi=200, facecolor="white")
    plt.close(fig)


# ── 图 3：动态授权正确性 + 契约规模 ──────────────────────────
def fig3() -> None:
    names = ["D0\n静态冻结\n历史保持 √", "D1\n重建+恢复\n历史改写 ×", "D2\n实时查询\n历史改写 ×", "D2v\n数据版本\n历史保持 √"]
    correct = [6, 8, 8, 8]
    hist = ["历史保持 √", "历史改写 ×", "历史改写 ×", "历史保持 √"]
    chars = [530, 1013, 67, 67]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.3))
    bars = ax1.bar(range(4), correct, 0.55, color=[ORANGE, BLUE, BLUE, BLUE])
    for i, (b, v) in enumerate(zip(bars, correct)):
        ax1.text(b.get_x() + b.get_width() / 2, v + 0.15, f"{v}/8", ha="center", fontsize=9)
    ax1.set_xticks(range(4), names, fontsize=9)
    ax1.set_ylim(0, 9.6)
    ax1.set_title("动态授权：当前调用正确数 & 历史重问", fontsize=11)
    _style(ax1)

    bars = ax2.bar(range(4), chars, 0.55, color=[GRAY, GRAY, BLUE, BLUE])
    for b, v in zip(bars, chars):
        ax2.text(b.get_x() + b.get_width() / 2, v + 18, str(v), ha="center", fontsize=9)
    ax2.set_xticks(range(4), ["D0", "D1", "D2", "D2v"], fontsize=9)
    ax2.set_title("契约字符数（D2 与 grant 数无关）", fontsize=11)
    ax2.set_ylim(0, 1150)
    _style(ax2)
    fig.tight_layout()
    fig.savefig(OUT / "fig3_dynamic.png", dpi=200, facecolor="white")
    plt.close(fig)


# ── 图 4：成本随 grant 数 ────────────────────────────────────
def fig4() -> None:
    n = [1, 4, 16]
    series = {
        "D0": ([4.82, 17.11, 92.47], GRAY),
        "D1": ([4.71, 16.60, 94.72], ORANGE),
        "D2": ([1.60, 1.83, 1.77], BLUE),
        "D2v": ([1.87, 1.79, 1.90], GREEN),
    }
    fig, ax = plt.subplots(figsize=(7.8, 4.3))
    for name, (ys, color) in series.items():
        ax.plot(n, ys, marker="o", linewidth=2, color=color, label=name)
    # 两条曲线几乎重合，端点文字合并标注，避免重叠
    ax.annotate("D0 / D1：92–95 ms", (16, 94.72), textcoords="offset points",
                xytext=(0, 14), fontsize=9, color=ORANGE, ha="center")
    ax.annotate("D2 / D2v：1.8–1.9 ms", (16, 1.90), textcoords="offset points",
                xytext=(0, 16), fontsize=9, color=BLUE, ha="center")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_ylim(1.0, 800)
    ax.set_xticks(n, ["1", "4", "16"])
    ax.set_xlabel("Grant 数量（历史长度固定 8 次调用）")
    ax.set_ylabel("单次调用判定时间 / ms（对数轴）")
    ax.set_title("成本随 Grant 数增长：D0/D1 上升，D2/D2v 基本不变", fontsize=11)
    ax.legend(frameon=False)
    _style(ax)
    fig.tight_layout()
    fig.savefig(OUT / "fig4_cost.png", dpi=200, facecolor="white")
    plt.close(fig)


# ── 图 5：as-of 与可表示性的正交二维 ─────────────────────────
def fig5() -> None:
    cells = [
        (0.55, 1.05, "D0\n冻结契约 + 把 grant 字段写进事件", "√ 历史保持    × 不能表示变化", "#EAF3EA"),
        (1.5, 1.05, "D1\n每次变化后重建契约", "√ 能表示变化    × 历史被改写", "#FBEFE6"),
        (0.55, 0.05, "D2v\n固定契约 + 数据版本", "√ 能表示变化    √ 历史保持", "#E7F0FA"),
        (1.5, 0.05, "D2\n固定契约 + 实时查询", "√ 能表示变化    × 历史被改写", "#FBEFE6"),
    ]
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    ax.set_xlim(0, 2.45)
    ax.set_ylim(-0.18, 1.78)
    ax.axis("off")
    for x, y, title, note, color in cells:
        ax.add_patch(FancyBboxPatch((x, y), 0.92, 0.6, boxstyle="round,pad=0.02,rounding_size=0.03",
                                    facecolor=color, edgecolor="#C9D2DA"))
        ax.text(x + 0.45, y + 0.44, title, ha="center", va="center", fontsize=9.5, weight="bold")
        ax.text(x + 0.45, y + 0.18, note, ha="center", va="center", fontsize=8.5, color="#444444")
    ax.text(1.0, 1.74, "as-of：有", ha="center", fontsize=10, weight="bold")
    ax.text(1.95, 1.74, "as-of：无", ha="center", fontsize=10, weight="bold")
    ax.text(0.42, 1.05, "判定在\n契约内", ha="right", va="center", fontsize=10, weight="bold")
    ax.text(0.42, 0.35, "判定在\n求值器", ha="right", va="center", fontsize=10, weight="bold")
    ax.text(1.45, -0.14, "关键：这两列不能互换——“能表示变化”与“能复现历史”是两个正交要求",
            ha="center", fontsize=8.5, color="#C0392B")
    fig.tight_layout()
    fig.savefig(OUT / "fig5_asof.png", dpi=200, facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    fig0()
    fig1()
    fig2()
    fig3()
    fig4()
    fig5()
    for p in sorted(OUT.glob("*.png")):
        print(f"{p.name}  {p.stat().st_size // 1024} KB")
