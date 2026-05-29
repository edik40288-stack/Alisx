from __future__ import annotations

import pytest

import alisx.core.runtime_matrix as rm
from alisx.core.runtime_matrix import Matrix, MatrixActive, MatrixEvidence, MatrixScope
from alisx.cli import KNOWN_PROFILES, load_profile, validate_env_for_profile


def test_all_profiles_load():
    for name in KNOWN_PROFILES:
        profile = load_profile(name)
        assert profile.name == name
        assert profile.mode in {"full", "dry-run"}


def test_safe_profile_rejects_accidental_active_mode(monkeypatch):
    profile = load_profile("safe-authenticated")
    monkeypatch.setattr(rm, "RUNTIME_MATRIX", Matrix(active=MatrixActive(authorized_active_mode=True)))
    errors = validate_env_for_profile(profile)
    assert any("authorized active" in err for err in errors)


def test_full_authorized_profile_accepts_active_mode(monkeypatch):
    profile = load_profile("full-authorized-own-accounts")
    monkeypatch.setattr(
        rm,
        "RUNTIME_MATRIX",
        Matrix(active=MatrixActive(authorized_active_mode=True, allow_state_changing_tests=True)),
    )
    assert validate_env_for_profile(profile) == []


def test_non_benchmark_requires_scope(monkeypatch):
    profile = load_profile("safe-authenticated")
    monkeypatch.setattr(rm, "RUNTIME_MATRIX", Matrix(scope=MatrixScope(target_url="", allowed_domains=[])))
    assert any("scope missing" in err for err in validate_env_for_profile(profile))
