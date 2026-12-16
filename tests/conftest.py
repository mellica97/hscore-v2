import pytest

from hscore.config import load_config
from hscore.leak_guard import LeakGuard
from hscore.reference_sheet import load_reference
from hscore.rubric import load_rubric


@pytest.fixture(scope="session")
def cfg():
    return load_config()


@pytest.fixture(scope="session")
def rubric(cfg):
    return load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)


@pytest.fixture(scope="session")
def refs(cfg):
    return load_reference(cfg.path(cfg.inputs.reference_sheet), cfg.inputs.tuning_count, cfg.inputs.eval_count)


@pytest.fixture(scope="session")
def guard(cfg, rubric):
    return LeakGuard.from_sources(cfg.path(cfg.inputs.reference_sheet), rubric.text,
                                  cfg.inputs.tuning_count, cfg.inputs.eval_count)
