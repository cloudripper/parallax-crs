"""The finder's release configuration is set in crs.yaml itself. A run that
takes only crs.yaml's run-phase env (no compose additional_env) must get it,
not the code defaults (CRC_ORCHESTRATE off, no wide sweep); knobs meant only
for experiments stay out of it."""
from pathlib import Path

import yaml

CRS_YAML = Path(__file__).resolve().parents[3] / "oss-crs" / "crs.yaml"
RELEASE_DEFAULTS = {"CRC_ORCHESTRATE": "1", "CRC_ROUND_USD": "12", "CRC_WORKER_MODEL": "sonnet",
             "CRC_CARD_SWEEP_WIDE_N": "1000", "CRC_CARD_SWEEP_WIDE_JOBS": "4"}


def test_crs_yaml_sets_the_release_configuration():
    env = yaml.safe_load(CRS_YAML.read_text())["crs_run_phase"]["main"]["additional_env"]
    assert {k: str(env.get(k)) for k in RELEASE_DEFAULTS} == RELEASE_DEFAULTS


def test_no_experiment_only_knob_is_set():
    env = yaml.safe_load(CRS_YAML.read_text())["crs_run_phase"]["main"]["additional_env"]
    assert "CRC_EVAL_PIN" not in env and "CRC_CARD_POOL" not in env
