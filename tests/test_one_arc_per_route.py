from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "static"
T = (ROOT / "threats.js").read_text()
F = (ROOT / "traffic.js").read_text()


def test_arcs_are_deduplicated_by_route():
    assert "function upsertArc(" in T
    assert "upsertArc(arcs," in T
    assert "upsertArc(flowArcs," in F
    # nothing may push straight onto the arc lists any more
    assert "arcs.push(" not in T.replace("list.push(", "")
    assert "flowArcs.push(" not in F
