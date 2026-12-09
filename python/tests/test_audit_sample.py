"""Seeded sampling over an evidence bundle's ``decisions.csv`` (auditor
journey plan, WP 5.3).

``artzain audit sample <bundle> --size N [--seed S]`` picks N rows of the
population an export holds, the same N for the same seed whoever runs it and
whatever order the rows are in. It writes the selected rows (``sample.csv``,
the bundle's own columns and cells) and a record of how they were chosen
(``sample.json``: the seed, the method, the population and its file's
SHA-256, the selection). The method is plain enough to redo by hand: each
row's key is the SHA-256 of the seed, a newline and its ``leaf_id``; the N
smallest keys are the sample.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from artzain import cli
from artzain.audit_sample import METHOD, SampleError, sample_bundle, write_sample

_HEADER = ["seq", "created_at", "decision_id", "leaf_id", "outcome", "target", "reasons"]


def _rows(n=20):
    rows = []
    for i in range(1, n + 1):
        rows.append({
            "seq": str(i),
            "created_at": f"2026-10-01T00:00:{i:02d}+00:00",
            "decision_id": f"D{i:04d}",
            "leaf_id": f"L{i:025d}",
            "outcome": ("deny" if i % 4 == 0 else "review" if i % 5 == 0 else "allow"),
            "target": f"crm:{i}",
            # Cells a naive splitter breaks: a comma, a quote and a newline.
            "reasons": 'policy "A", line one\nline two' if i % 3 == 0 else "",
        })
    return rows


def _csv_text(rows, header=_HEADER) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([row.get(c, "") for c in header])
    return buf.getvalue()


def _bundle_dir(tmp: Path, rows=None, *, manifest=True, text=None) -> Path:
    d = tmp / "bundle"
    d.mkdir()
    data = (text if text is not None else _csv_text(rows or _rows())).encode("utf-8")
    (d / "decisions.csv").write_bytes(data)
    if manifest:
        (d / "manifest.json").write_text(json.dumps({
            "leaf_count": 20,
            "companions": {"decisions.csv": hashlib.sha256(data).hexdigest()},
        }), encoding="utf-8")
    return d


def _zipped(d: Path) -> Path:
    z = d.parent / "bundle.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for p in sorted(d.iterdir()):
            zf.write(p, p.name)
    return z


def _by_hand(rows, seed, n):
    """The method as the record states it, redone without the module."""
    keyed = sorted(rows, key=lambda r: hashlib.sha256(f"{seed}\n{r['leaf_id']}".encode("utf-8")).hexdigest())
    return sorted((r["leaf_id"] for r in keyed[:n]), key=lambda lid: int(next(r["seq"] for r in rows if r["leaf_id"] == lid)))


def _leaf_ids(sample):
    return [row["leaf_id"] for row in sample.rows]


def test_the_selection_is_the_method_the_record_states(tmp_path):
    sample = sample_bundle(_bundle_dir(tmp_path), size=5, seed="audit-2026-q3")

    assert _leaf_ids(sample) == _by_hand(_rows(), "audit-2026-q3", 5)
    assert sample.record["method"] == METHOD
    assert sample.record["seed"] == "audit-2026-q3"


def test_the_same_seed_picks_the_same_rows_whatever_their_order(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = sample_bundle(_bundle_dir(tmp_path / "a", _rows()), size=6, seed="s1")
    b = sample_bundle(_bundle_dir(tmp_path / "b", list(reversed(_rows()))), size=6, seed="s1")

    assert _leaf_ids(a) == _leaf_ids(b)


def test_another_seed_picks_other_rows(tmp_path):
    d = _bundle_dir(tmp_path)

    assert _leaf_ids(sample_bundle(d, size=6, seed="one")) != _leaf_ids(sample_bundle(d, size=6, seed="two"))


def test_the_rows_are_listed_in_seq_order(tmp_path):
    sample = sample_bundle(_bundle_dir(tmp_path), size=8, seed="order")

    seqs = [int(row["seq"]) for row in sample.rows]
    assert seqs == sorted(seqs)


def test_a_size_at_or_past_the_population_takes_every_row(tmp_path):
    sample = sample_bundle(_bundle_dir(tmp_path), size=50, seed="all")

    assert len(sample.rows) == 20
    assert sample.record["size_requested"] == 50
    assert sample.record["size_selected"] == 20


def test_an_outcome_filter_samples_only_those_rows_and_counts_that_population(tmp_path):
    sample = sample_bundle(_bundle_dir(tmp_path), size=3, seed="denies", outcomes=["deny"])

    denies = [r for r in _rows() if r["outcome"] == "deny"]
    assert {row["outcome"] for row in sample.rows} == {"deny"}
    assert sample.record["population"] == {"rows": 20, "sampled_from": len(denies), "outcomes": ["deny"]}
    assert _leaf_ids(sample) == _by_hand(denies, "denies", 3)


def test_without_a_seed_one_is_drawn_recorded_and_reproduces_the_sample(tmp_path):
    d = _bundle_dir(tmp_path)
    first = sample_bundle(d, size=4)

    seed = first.record["seed"]
    assert isinstance(seed, str) and len(seed) == 32 and int(seed, 16) >= 0
    assert first.record["seed_drawn"] is True
    assert _leaf_ids(sample_bundle(d, size=4, seed=seed)) == _leaf_ids(first)


def test_a_zip_a_folder_and_the_csv_itself_give_the_same_sample(tmp_path):
    d = _bundle_dir(tmp_path)
    z = _zipped(d)

    ids = {tuple(_leaf_ids(sample_bundle(p, size=5, seed="x"))) for p in (d, z, d / "decisions.csv")}
    assert len(ids) == 1


def test_the_record_names_the_population_file_by_its_sha256(tmp_path):
    d = _bundle_dir(tmp_path)
    sample = sample_bundle(d, size=5, seed="x")

    assert sample.record["source"]["decisions_csv_sha256"] == hashlib.sha256((d / "decisions.csv").read_bytes()).hexdigest()
    assert sample.record["source"]["checked_against_manifest"] is True
    assert sample.record["selected"] == [
        {"seq": int(r["seq"]), "decision_id": r["decision_id"], "leaf_id": r["leaf_id"]} for r in sample.rows
    ]


def test_a_csv_that_differs_from_the_manifest_is_refused(tmp_path):
    d = _bundle_dir(tmp_path)
    (d / "decisions.csv").write_bytes((d / "decisions.csv").read_bytes() + b"21,x,D9,L9,allow,t,\r\n")

    with pytest.raises(SampleError, match="decisions.csv does not match the bundle's manifest"):
        sample_bundle(d, size=5, seed="x")


def test_a_bundle_without_a_manifest_digest_is_sampled_and_says_so(tmp_path):
    sample = sample_bundle(_bundle_dir(tmp_path, manifest=False), size=5, seed="x")

    assert sample.record["source"]["checked_against_manifest"] is False


@pytest.mark.parametrize("text, message", [
    ("seq,created_at,decision_id,outcome\r\n1,t,D1,allow\r\n", "has no leaf_id column"),
    (_csv_text([{"seq": "1", "leaf_id": ""}]), "row 2 has no leaf_id"),
    (_csv_text([{"seq": "1", "leaf_id": "L1"}, {"seq": "2", "leaf_id": "L1"}]), "leaf_id L1 appears twice"),
    (_csv_text([{"seq": "x", "leaf_id": "L1"}]), "row 2 has no integer seq"),
])
def test_a_population_that_is_not_one_row_per_leaf_is_refused(tmp_path, text, message):
    with pytest.raises(SampleError, match=message):
        sample_bundle(_bundle_dir(tmp_path, manifest=False, text=text), size=1, seed="x")


@pytest.mark.parametrize("size", [0, -1])
def test_a_size_below_one_is_refused(tmp_path, size):
    with pytest.raises(SampleError, match="size must be at least 1"):
        sample_bundle(_bundle_dir(tmp_path), size=size, seed="x")


def test_a_bundle_with_no_decisions_csv_is_refused(tmp_path):
    d = tmp_path / "empty"
    d.mkdir()

    with pytest.raises(SampleError, match="no decisions.csv"):
        sample_bundle(d, size=1, seed="x")


def test_sample_csv_keeps_the_bundle_s_header_and_cells(tmp_path):
    d = _bundle_dir(tmp_path)
    sample = sample_bundle(d, size=20, seed="x")
    csv_path, json_path = write_sample(sample, tmp_path / "out" / "sample")

    assert csv_path.name == "sample.csv" and json_path.name == "sample.json"
    # Every row, so the written file is the input in seq order: byte for byte.
    assert csv_path.read_bytes() == (d / "decisions.csv").read_bytes()
    assert json.loads(json_path.read_text(encoding="utf-8")) == sample.record


def test_write_sample_does_not_overwrite(tmp_path):
    sample = sample_bundle(_bundle_dir(tmp_path), size=2, seed="x")
    write_sample(sample, tmp_path / "s")

    with pytest.raises(SampleError, match="already exists"):
        write_sample(sample, tmp_path / "s")


def _cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), pytest.raises(SystemExit) as exit_:
        cli.main(["audit", "sample", *argv])
    return exit_.value.code, out.getvalue()


def test_the_cli_writes_both_files_and_prints_the_seed_and_the_count(tmp_path):
    d = _bundle_dir(tmp_path)
    code, out = _cli(str(d), "--size", "5", "--seed", "q3", "--out", str(tmp_path / "picked"))

    assert code == 0
    assert (tmp_path / "picked.csv").is_file() and (tmp_path / "picked.json").is_file()
    assert "5 of 20 rows" in out
    assert "seed: q3" in out


def test_the_cli_json_prints_the_record(tmp_path):
    d = _bundle_dir(tmp_path)
    code, out = _cli(str(d), "--size", "3", "--seed", "q3", "--outcome", "deny", "--out", str(tmp_path / "p"), "--json")

    assert code == 0
    body = json.loads(out)
    assert body["seed"] == "q3" and body["size_selected"] == 3 and body["population"]["outcomes"] == ["deny"]


def test_the_cli_exits_1_with_the_reason_on_a_refused_input(tmp_path):
    d = _bundle_dir(tmp_path)
    (d / "decisions.csv").write_bytes(b"edited")

    code, out = _cli(str(d), "--size", "5", "--seed", "x", "--out", str(tmp_path / "p"))

    assert code == 1
    assert "decisions.csv does not match the bundle's manifest" in out
    assert not (tmp_path / "p.csv").exists()


# ── the guideline limit filters (auditor journey plan of December 2026, K3) ──
#
# An export's ``decisions.csv`` ends with seven columns for the checks the
# ``guideline-limit`` vote sealed (plan L7): one value a check in each column,
# in the order sealed, ``; `` between them. ``--guideline`` and
# ``--limit-result`` read ``guideline_id`` and ``limit_result``, and mean what
# the product's sample sheets mean by the same two filters.

_LIMIT_COLUMNS = ["guideline_id", "guideline_revision", "limit_maximum", "limit_unit", "limit_found",
                  "limit_source", "limit_result"]
_LIMIT_HEADER = _HEADER + _LIMIT_COLUMNS
GA = "01HZX" + "A" * 21
GB = "01HZX" + "B" * 21
REV = "01HZX" + "R" * 21


def _check(guideline, result):
    return {"guideline_id": guideline, "guideline_revision": REV, "limit_maximum": "10", "limit_unit": "%",
            "limit_found": "" if result == "no_value" else "15" if result == "over" else "5",
            "limit_source": "argument", "limit_result": result}


def _limit_rows(n=24):
    """Rows as an export writes them: A over, A within, A within beside B
    over (one decision, two limits), B with no value read, and rows no limit
    checked."""
    shapes = {1: [_check(GA, "over")], 2: [_check(GA, "within")],
              3: [_check(GA, "within"), _check(GB, "over")], 4: [_check(GB, "no_value")]}
    rows = _rows(n)
    for i, row in enumerate(rows, start=1):
        checks = shapes.get(i % 6, [])
        for column in _LIMIT_COLUMNS:
            row[column] = "; ".join(check[column] for check in checks)
    return rows


def _limit_bundle(tmp: Path, rows=None, **kw) -> Path:
    return _bundle_dir(tmp, text=_csv_text(rows if rows is not None else _limit_rows(), _LIMIT_HEADER), **kw)


def _numbers(rows, *remainders):
    return [r for r in rows if int(r["seq"]) % 6 in remainders]


@pytest.mark.parametrize("filters, remainders", [
    ({"guideline": GA}, (1, 2, 3)),
    ({"guideline": GB}, (3, 4)),
    ({"limit_result": "over"}, (1, 3)),
    ({"limit_result": "within"}, (2, 3)),
    ({"limit_result": "no_value"}, (4,)),
    # Both name one check: the guideline's own result, never another limit's
    # on the same decision.
    ({"guideline": GA, "limit_result": "over"}, (1,)),
    ({"guideline": GA, "limit_result": "within"}, (2, 3)),
    ({"guideline": GB, "limit_result": "over"}, (3,)),
    ({"guideline": GB, "limit_result": "no_value"}, (4,)),
])
def test_a_guideline_and_a_limit_result_filter_sample_only_the_rows_checked_so(tmp_path, filters, remainders):
    sample = sample_bundle(_limit_bundle(tmp_path), size=3, seed="limits", **filters)

    population = _numbers(_limit_rows(), *remainders)
    assert _leaf_ids(sample) == _by_hand(population, "limits", 3)
    assert sample.record["population"]["rows"] == 24
    assert sample.record["population"]["sampled_from"] == len(population)


def test_a_guideline_id_is_compared_in_upper_case_as_the_product_compares_it(tmp_path):
    d = _limit_bundle(tmp_path)

    typed = sample_bundle(d, size=4, seed="s", guideline=f"  {GA.lower()} ")
    assert _leaf_ids(typed) == _leaf_ids(sample_bundle(d, size=4, seed="s", guideline=GA))
    assert typed.record["filters"]["guideline"] == GA


def test_the_limit_filters_narrow_the_outcome_filter_s_rows(tmp_path):
    sample = sample_bundle(_limit_bundle(tmp_path), size=10, seed="s", outcomes=["allow"], guideline=GA)

    population = [r for r in _numbers(_limit_rows(), 1, 2, 3) if r["outcome"] == "allow"]
    assert 0 < len(population) < 12
    assert _leaf_ids(sample) == [r["leaf_id"] for r in population]


def test_the_record_holds_the_filters_so_the_sample_can_be_drawn_again_from_it(tmp_path):
    d = _limit_bundle(tmp_path)
    first = sample_bundle(d, size=2, seed="again", outcomes=["allow", "deny"], guideline=GA, limit_result="within")

    record = json.loads(json.dumps(first.record))
    assert record["filters"] == {"outcomes": ["allow", "deny"], "guideline": GA, "limit_result": "within"}
    again = sample_bundle(d, size=record["size_requested"], seed=record["seed"],
                          outcomes=record["filters"]["outcomes"], guideline=record["filters"]["guideline"],
                          limit_result=record["filters"]["limit_result"])
    assert again.record["selected"] == first.record["selected"]


def test_a_sample_drawn_with_no_filter_records_that_none_was_used(tmp_path):
    sample = sample_bundle(_bundle_dir(tmp_path), size=3, seed="x")

    assert sample.record["filters"] == {"outcomes": None, "guideline": None, "limit_result": None}


@pytest.mark.parametrize("filters", [{"guideline": GA}, {"limit_result": "over"},
                                     {"guideline": GA, "limit_result": "over"}])
def test_a_bundle_exported_before_the_limit_columns_is_refused_and_told_why(tmp_path, filters):
    """A ``decisions.csv`` made before the columns existed holds no
    ``guideline_id`` and no ``limit_result``: the filter cannot be read, and
    selecting no row would read as "no decision was checked"."""
    with pytest.raises(SampleError, match="has no guideline limit columns") as refused:
        sample_bundle(_bundle_dir(tmp_path), size=3, seed="x", **filters)

    assert "exported before" in str(refused.value) and "Export the period again" in str(refused.value)


@pytest.mark.parametrize("missing", ["guideline_id", "limit_result"])
def test_one_limit_column_without_the_other_is_refused(tmp_path, missing):
    header = [c for c in _LIMIT_HEADER if c != missing]
    d = _bundle_dir(tmp_path, manifest=False, text=_csv_text(_limit_rows(), header))

    with pytest.raises(SampleError, match="has no guideline limit columns"):
        sample_bundle(d, size=3, seed="x", guideline=GA)


@pytest.mark.parametrize("value", ["discount-cap", "01HZX", GA + "A", "01HZX" + "I" * 21, GA[:-1] + "!"])
def test_a_guideline_that_is_not_an_id_is_refused(tmp_path, value):
    with pytest.raises(SampleError, match="guideline must be a guideline's id"):
        sample_bundle(_limit_bundle(tmp_path), size=3, seed="x", guideline=value)


@pytest.mark.parametrize("value", ["Over", "exceeded", "no value", "within,over"])
def test_a_limit_result_that_is_not_one_of_the_three_is_refused(tmp_path, value):
    with pytest.raises(SampleError, match="limit result is within, over or no_value"):
        sample_bundle(_limit_bundle(tmp_path), size=3, seed="x", limit_result=value)


def test_the_limit_results_are_the_three_a_check_seals():
    from artzain import audit_sample

    assert audit_sample.LIMIT_RESULTS == ("within", "over", "no_value")


@pytest.mark.parametrize("filters, words", [
    ({"guideline": "01HZX" + "C" * 21}, "guideline 01HZX" + "C" * 21),
    ({"guideline": GA, "limit_result": "no_value"}, f"guideline {GA}, limit result no_value"),
    ({"limit_result": "over", "outcomes": ["review"]}, "outcome review, limit result over"),
])
def test_filters_that_match_no_row_are_refused_as_the_product_refuses_an_empty_population(tmp_path, filters, words):
    rows = [r for r in _limit_rows() if not (r["outcome"] == "review" and "over" in r["limit_result"])]
    with pytest.raises(SampleError, match="no row of decisions.csv matches") as refused:
        sample_bundle(_limit_bundle(tmp_path, rows), size=3, seed="x", **filters)

    assert words in str(refused.value)


def test_limit_cells_that_do_not_line_up_are_refused(tmp_path):
    rows = _limit_rows()
    rows[2]["limit_result"] = "within"  # row 3 names two guidelines and now one result

    with pytest.raises(SampleError, match="row 4 names 2 guidelines in guideline_id and 1 result in limit_result"):
        sample_bundle(_limit_bundle(tmp_path, rows), size=3, seed="x", limit_result="over")


def test_the_selected_rows_keep_every_limit_cell_as_exported(tmp_path):
    d = _limit_bundle(tmp_path)
    sample = sample_bundle(d, size=24, seed="x", guideline=GB)
    csv_path, _ = write_sample(sample, tmp_path / "out" / "sample")

    written = list(csv.DictReader(io.StringIO(csv_path.read_text(encoding="utf-8"), newline="")))
    assert written == _numbers(_limit_rows(), 3, 4)
    assert written[0]["guideline_id"] == f"{GA}; {GB}" and written[0]["limit_result"] == "within; over"


def test_the_cli_takes_guideline_and_limit_result_and_prints_what_it_sampled(tmp_path):
    d = _limit_bundle(tmp_path)
    code, out = _cli(str(d), "--size", "2", "--seed", "q4", "--guideline", GA.lower(), "--limit-result", "within",
                     "--out", str(tmp_path / "picked"))

    assert code == 0, out
    assert f"2 of 8 rows (guideline {GA}, limit result within)" in out
    record = json.loads((tmp_path / "picked.json").read_text(encoding="utf-8"))
    assert record["filters"] == {"outcomes": None, "guideline": GA, "limit_result": "within"}
    assert [r["seq"] for r in record["selected"]] == [
        int(s) for s in (row["seq"] for row in csv.DictReader((tmp_path / "picked.csv").open(encoding="utf-8", newline="")))]


def test_the_cli_names_the_outcome_beside_the_limit_filters(tmp_path):
    code, out = _cli(str(_limit_bundle(tmp_path)), "--size", "50", "--seed", "q4", "--outcome", "allow,deny",
                     "--limit-result", "over", "--out", str(tmp_path / "p"))

    assert code == 0, out
    assert "rows (outcome allow, deny, limit result over)" in out


def test_the_cli_refuses_a_limit_filter_over_an_older_bundle_and_writes_nothing(tmp_path):
    code, out = _cli(str(_bundle_dir(tmp_path)), "--size", "5", "--seed", "x", "--limit-result", "over",
                     "--out", str(tmp_path / "p"))

    assert code == 1
    assert "FAILED: decisions.csv has no guideline limit columns" in out
    assert not (tmp_path / "p.csv").exists() and not (tmp_path / "p.json").exists()


def test_the_cli_refuses_filters_that_match_no_row_and_writes_nothing(tmp_path):
    code, out = _cli(str(_limit_bundle(tmp_path)), "--size", "5", "--seed", "x", "--guideline", "01HZX" + "C" * 21,
                     "--out", str(tmp_path / "p"))

    assert code == 1
    assert "FAILED: no row of decisions.csv matches" in out
    assert not (tmp_path / "p.csv").exists() and not (tmp_path / "p.json").exists()


def test_the_cli_refuses_a_limit_result_it_does_not_know(tmp_path, capsys):
    with pytest.raises(SystemExit) as exit_:
        cli.main(["audit", "sample", str(_limit_bundle(tmp_path)), "--size", "5", "--limit-result", "exceeded"])

    assert exit_.value.code == 2
    err = capsys.readouterr().err
    assert "--limit-result" in err and "invalid choice" in err and "no_value" in err
