from __future__ import annotations

from collections.abc import Iterator

import pytest

from aic.config import Settings
from aic.container import Container, build_container


@pytest.fixture
def settings() -> Settings:
    return Settings(database_path=":memory:", llm_provider="fake", _env_file=None)  # type: ignore[call-arg]


@pytest.fixture
def container(settings: Settings) -> Iterator[Container]:
    c = build_container(settings)
    yield c
    c.close()
