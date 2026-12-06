"""wifi_vs_veth: the per-cell comparison and its pre-registered expectations, on synthetic rows."""

from analysis import wifi_vs_veth as W


def rows(n=20, winner="v4", setup=220.5, inter=200.4, dns=1.2, rtt=21.0, spread=0.05):
    return [{"run_id": f"r{i}", "winner": winner, "setup_ms": None if setup is None else setup + spread * (i % 5),
             "inter_ms": None if inter is None else inter + spread * (i % 5), "dns_ms": dns,
             "rtt_win_ms": rtt} for i in range(n)]


def test_expectations_are_the_pre_registered_ones():
    assert W.EXPECT["tcp_setup_ms"] == {"max_abs_median_difference": 1.0, "and_cis_disjoint": True}
    assert W.EXPECT["inter_family_attempt_delay_ms"]["max_abs_median_difference"] == 1.0
    assert W.CHAR_RULE["per_family"] == {"excess_ms_max": 0.5, "sd_ms_max": 0.5, "idle_gap_max_dev_ms": 1.0}
    char = (W.REPO / "src" / "lab" / "wifi_char.sh").read_text()
    assert "RULE_EXCESS_MS=0.5" in char and "RULE_SD_MS=0.5" in char and "RULE_IDLE_MS=1" in char


def test_identical_cells_match():
    c = W.compare_cell(rows(), rows())
    assert all(v["match"] is True for v in c["checks"].values())
    assert c["checks"]["tcp_setup"]["delta_median_ms"] == 0.0
    assert c["derived"] == {"rtt_shift_ms": 0.0, "setup_minus_rtt_shift_ms": 0.0}


def test_setup_shift_explained_by_rtt_is_still_a_packet_level_mismatch_but_derived_residual_is_zero():
    c = W.compare_cell(rows(), rows(setup=222.5, rtt=23.0))
    assert c["checks"]["tcp_setup"]["match"] is False and c["checks"]["tcp_setup"]["cis_overlap"] is False
    assert c["derived"]["setup_minus_rtt_shift_ms"] == 0.0


def test_small_difference_is_not_a_mismatch_even_with_disjoint_cis():
    c = W.compare_cell(rows(spread=0.0), rows(setup=221.2, spread=0.0))
    assert c["checks"]["tcp_setup"]["cis_overlap"] is False and c["checks"]["tcp_setup"]["match"] is True


def test_winner_counts_must_be_identical():
    w = rows()
    w[0] = dict(w[0], winner="v6")
    assert W.compare_cell(rows(), w)["checks"]["winning_family"]["match"] is False


def test_inter_family_not_observed():
    both = W.compare_cell(rows(inter=None, winner="v6"), rows(inter=None, winner="v6"))
    assert both["checks"]["inter_family"]["match"] is True
    assert both["checks"]["inter_family"]["note"] == "not observed in either"
    one = W.compare_cell(rows(inter=None, winner="v6"), rows(winner="v6"))
    assert one["checks"]["inter_family"]["match"] is False and "only in wifi" in one["checks"]["inter_family"]["note"]
    assert one["wifi"]["inter_family"]["not_observed"] == 0 and one["veth"]["inter_family"]["not_observed"] == 20


def test_compare_lists_mismatches_with_their_reference():
    ref = {("curl", "S1"): rows(), ("curl", "S2"): rows()}
    wifi = {("curl", "S1"): rows(inter=205.0), ("curl", "S2"): rows()}
    out = W.compare(ref, wifi, ref_name="core")
    assert [(m["scenario"], m["check"], m["reference"]) for m in out["mismatches"]] == [("S1", "inter_family", "core")]
    assert [c["scenario"] for c in out["cells"]] == ["S1", "S2"]


def test_same_kernel_cells_are_taken_from_the_first_dataset_that_has_them():
    wifi = {("curl", "S1"): rows(), ("curl", "C0"): rows()}
    a = W.compare({("curl", "S1"): rows()}, wifi, ref_name="veth-control-43")
    b = W.compare({("curl", "S1"): rows(setup=230.0), ("curl", "C0"): rows()}, wifi, ref_name="variant-control")
    picked = W.pick_same_kernel([a, b])
    assert [(c["scenario"], c["reference"]) for c in picked["cells"]] == [("C0", "variant-control"), ("S1", "veth-control-43")]
    assert picked["mismatches"] == []          # b's S1 mismatch belongs to a cell that was not picked


def test_kernel_confound():
    kc = W.kernel_confound({"veth": ["7.0.0-38-generic"], "wifi": ["7.0.0-43-generic"]})
    assert kc["differ"] and kc["known_shift"]["delta_median_ms"] == -0.618
    assert not W.kernel_confound({"veth": ["a"], "wifi": ["a"]})["differ"]


def test_limitations_name_what_the_variant_cannot_show():
    text = " ".join(W.LIMITATIONS)
    for needle in ("ideal medium", "wmediumd", "ctl veth", "power save", "share one link"):
        assert needle in text


def test_main_without_the_dataset_changes_nothing(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(W, "REPO", tmp_path)
    assert W.main(["--check"]) == 0
    assert "does not exist yet" in capsys.readouterr().out
