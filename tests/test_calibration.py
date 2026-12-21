"""Calibrating the probabilities against pentest or red-team results."""

import math
import random
import tomllib

import pytest

from goodhound_enterprise import calibration, cli
from goodhound_enterprise.calibration import (
    Observation,
    beta_quantile,
    betainc,
    calibrate,
    estimate,
    read_results,
    trigamma,
)
from goodhound_enterprise.config import Settings, load_settings

RESULTS = """kind,attempts,successes,target_kind
# Q3 internal pentest
HasSession,14,5,
CanRDP,6,4,
GenericAll,3,2,Domain
per_action_detection,40,6,

HasSession,2,1,
"""


def write(tmp_path, text, name="results.csv"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_beta_functions():
    assert betainc(2, 5, 0.3) == pytest.approx(0.579825, abs=1e-9)  # known closed form
    assert betainc(3, 4, 0.0) == 0.0 and betainc(3, 4, 1.0) == 1.0
    assert beta_quantile(0.3, 1, 1) == pytest.approx(0.3)
    assert beta_quantile(0.5, 7, 7) == pytest.approx(0.5)
    assert beta_quantile(0.05, 2, 9) == pytest.approx(1 - beta_quantile(0.95, 9, 2))
    rng = random.Random(3)
    draws = sorted(rng.betavariate(6.4, 7.6) for _ in range(100_000))
    assert beta_quantile(0.95, 6.4, 7.6) == pytest.approx(draws[95_000], abs=0.005)


def test_trigamma_and_the_log_odds_spread():
    assert trigamma(1.0) == pytest.approx(math.pi**2 / 6, abs=1e-9)
    assert trigamma(0.5) == pytest.approx(math.pi**2 / 2, abs=1e-9)
    assert trigamma(3.0) == pytest.approx(math.pi**2 / 6 - 1 - 1 / 4, abs=1e-9)  # psi1(n) = pi^2/6 - sum 1/k^2
    rng = random.Random(5)
    logits = [math.log(x / (1 - x)) for x in (rng.betavariate(12, 14) for _ in range(100_000))]
    mean = sum(logits) / len(logits)
    sd = math.sqrt(sum((v - mean) ** 2 for v in logits) / len(logits))
    e = estimate(Observation("HasSession", 16, 6), 0.6, 10)  # Beta(12, 14)
    assert e.spread == pytest.approx(sd, abs=0.005)
    # More attempts, less spread; no attempts at all would leave the prior's spread; never above 3.
    assert estimate(Observation("HasSession", 160, 60), 0.6, 10).spread < e.spread / 2
    assert estimate(Observation("HasSession", 1, 0), 0.01, 0.5).spread == 3.0


def test_posterior_mean_and_interval():
    # Prior 0.6 worth 10 attempts, then 6 of 16: (10 x 0.6 + 6) / (10 + 16).
    e = estimate(Observation("HasSession", 16, 6), 0.6, 10)
    assert e.value == pytest.approx(12 / 26) and e.low < e.value < e.high
    assert (e.key, e.table, e.observed) == ("HasSession", "edge_probability", 6 / 16)
    # More evidence: closer to what was observed, and a narrower interval.
    many = estimate(Observation("HasSession", 1600, 600), 0.6, 10)
    assert many.value == pytest.approx(0.375, abs=0.002) and many.high - many.low < (e.high - e.low) / 5
    # A lighter prior trusts the results more; a perfect record never claims certainty.
    assert estimate(Observation("HasSession", 16, 6), 0.6, 1).value < e.value
    perfect = estimate(Observation("GenericAll", 9, 9), 0.9, 10)
    assert 0.9 < perfect.value < 1 and perfect.high <= 1
    assert estimate(Observation("x", 5, 5), 1.0, 10).value < 1  # a prior of exactly 1 stays usable
    with pytest.raises(ValueError, match="prior weight"):
        calibrate([], Settings(), 0)


def test_reading_results(tmp_path):
    observations = {(o.kind, o.target_kind): (o.attempts, o.successes) for o in read_results(write(tmp_path, RESULTS))}
    assert observations == {
        ("HasSession", None): (16, 6),  # repeated rows add up
        ("CanRDP", None): (6, 4),
        ("GenericAll", "Domain"): (3, 2),
        ("per_action_detection", None): (40, 6),
    }
    bom = write(tmp_path, "﻿Kind, Attempts ,Successes\nAdminTo,4,3\n", "bom.csv")
    assert read_results(bom) == [Observation("AdminTo", 4, 3)]
    bad = [
        ("", "empty"),
        ("kind,attempts\nAdminTo,4\n", "needs successes"),
        ("kind,attempts,successes,owner\nAdminTo,4,3,x\n", "unknown column"),
        ("kind,attempts,successes\nAdminTo,4,5\n", "more successes"),
        ("kind,attempts,successes\nAdminTo,0,0\n", "at least 1"),
        ("kind,attempts,successes\nAdminTo,4,-1\n", "negative"),
        ("kind,attempts,successes\nAdminTo,four,3\n", "whole number"),
        ("kind,attempts,successes\n,4,3\n", "no kind"),
        ("kind,attempts,successes,target_kind\nper_action_detection,4,3,User\n", "no target kind"),
    ]
    for text, message in bad:
        with pytest.raises(ValueError, match=message):
            read_results(write(tmp_path, text, "bad.csv"))
    with pytest.raises(ValueError, match="Cannot read the results file"):
        read_results(tmp_path / "missing.csv")


def test_what_can_be_calibrated():
    settings = Settings(platforms=["AD"], targeted_probability={"GenericAll->Domain": 0.8})
    targeted = calibrate([Observation("GenericAll", 3, 2, "Domain")], settings)[0]
    assert targeted.prior == 0.8 and targeted.key == "GenericAll->Domain"
    assert calibrate([Observation("WriteDacl", 3, 2, "Domain")], settings)[0].prior == 0.9  # falls back to the kind
    for obs, message in (
        (Observation("MemberOf", 3, 3), "structural"),
        (Observation("GenricAll", 3, 3), "not a relationship kind"),
        (Observation("CyberArk_HasAccessTo", 3, 3), "add its platform"),
    ):
        with pytest.raises(ValueError, match=message):
            calibrate([obs], settings)
    cyberark = calibrate([Observation("CyberArk_HasAccessTo", 3, 3)], Settings(platforms=["CyberArk"]))[0]
    assert cyberark.prior == 0.9


def test_calibrated_values_must_fit_the_configuration():
    controlled = Settings(shared_controls={"cg": {"kinds": ["HasSession"], "probability": 0.6}})
    estimates = calibrate([Observation("HasSession", 20, 18)], controlled)
    with pytest.raises(ValueError, match="do not fit the rest of the configuration"):
        calibration.apply(controlled, estimates)
    applied = calibration.apply(Settings(), calibrate([Observation("HasSession", 20, 6)], Settings()))
    assert applied.edge_probability["HasSession"] == round((6 + 6) / 30, 3)
    assert 0 < applied.probability_spread["HasSession"] < 0.5


def test_cli_writes_a_file_to_layer_on_the_configuration(tmp_path, capsys):
    results = write(tmp_path, RESULTS)
    base = write(tmp_path, "per_action_detection = 0.1\n[edge_probability]\nCanRDP = 0.5\n", "base.toml")
    out = tmp_path / "calibrated.toml"
    assert cli.main(["calibrate", str(results), "-c", str(base), "-o", str(out)]) == 0
    err = capsys.readouterr().err
    assert "HasSession" in err and "90% interval" in err and f"Wrote {out}" in err
    doc = tomllib.loads(out.read_text())
    assert doc["edge_probability"]["HasSession"] == round((10 * 0.6 + 6) / 26, 3)
    assert doc["edge_probability"]["CanRDP"] == round((10 * 0.5 + 4) / 16, 3)  # prior from the given config
    assert doc["per_action_detection"] == round((10 * 0.1 + 6) / 50, 3)
    assert doc["targeted_edge_probability"]["GenericAll->Domain"] == round((10 * 0.9 + 2) / 13, 3)
    # How uncertain each value still is, for the Rank Held trials (targeted values have none).
    spreads = doc["probability_spread"]
    assert spreads["HasSession"] == round(math.sqrt(trigamma(12) + trigamma(14)), 3)
    assert set(spreads) == {"HasSession", "CanRDP", "per_action_detection"}
    assert "Spread" in err

    layered = load_settings([base, out])
    assert layered.edge_probability["CanRDP"] == doc["edge_probability"]["CanRDP"]
    assert layered.spread("HasSession") == spreads["HasSession"] and layered.spread("AdminTo") == 0.5
    assert layered.edge_probability["AdminTo"] == 0.9  # untouched defaults stay
    run = [
        "run",
        "--backend",
        "demo",
        "--db-skip",
        "-q",
        "--rate-limit",
        "0",
        "-d",
        str(tmp_path / "out"),
        "-o",
        "json",
    ]
    assert cli.main([*run, "-c", str(base), "-c", str(out)]) == 0

    # Without -o the TOML goes to stdout and the table to stderr, so it can be redirected.
    assert cli.main(["calibrate", str(results)]) == 0
    captured = capsys.readouterr()
    assert tomllib.loads(captured.out)["edge_probability"]["HasSession"] == round(12 / 26, 3)
    assert "Attempts" in captured.err and "Attempts" not in captured.out
    assert cli.main(["calibrate", str(write(tmp_path, "kind,attempts,successes\nNope,1,1\n", "x.csv"))]) == 2


def test_later_config_files_win(tmp_path):
    first = write(
        tmp_path,
        "max_hops = 8\nper_action_detection = 0.1\n[edge_probability]\nHasSession = 0.3\nCanRDP = 0.5\n"
        '[shared_controls.cg]\nkinds = ["HasSession"]\nprobability = 0.6\n',
        "first.toml",
    )
    second = write(
        tmp_path,
        "max_hops = 9\n[edge_probability]\nCanRDP = 0.2\n"
        '[shared_controls.pam]\nkinds = ["AdminTo"]\nprobability = 0.95\n',
        "second.toml",
    )
    settings = load_settings([first, second])
    assert settings.max_hops == 9 and settings.per_action_detection == 0.1
    assert settings.edge_probability["HasSession"] == 0.3 and settings.edge_probability["CanRDP"] == 0.2
    assert set(settings.shared_controls) == {"cg", "pam"}
    assert load_settings(first).max_hops == 8 and load_settings(None).max_hops == 10
