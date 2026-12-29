import json

import pytest
from starlette.testclient import TestClient

from crumple.report import render
from crumple.ui import create_app

TOKEN = "t" * 32


@pytest.fixture
def client():
    with TestClient(create_app(None, TOKEN), base_url="http://127.0.0.1") as client:
        yield client


def test_page_is_locked_down(client):
    page = client.get("/")
    policy = page.headers["content-security-policy"]
    assert page.status_code == 200 and "default-src 'none'" in policy and "frame-ancestors 'none'" in policy


def test_other_hostnames_are_refused(client):
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400


def test_running_needs_the_token(client):
    body = {"defense": "regex", "budget": 5}
    assert client.post("/run", json=body).status_code == 403
    assert client.post("/run", json=body, headers={"x-crumple-token": "guess"}).status_code == 403


@pytest.mark.parametrize(
    "body",
    [
        {"defense": "nope", "budget": 5},
        {"defense": "regex", "budget": 10**9},
        {"defense": "regex", "budget": 0},
        {"defense": "regex", "budget": 5, "seed": -1},
        {"defense": "regex"},
        [],
    ],
)
def test_bad_requests_are_refused(client, body):
    assert client.post("/run", json=body, headers={"x-crumple-token": TOKEN}).status_code == 400


def test_a_run_streams_attempts_then_a_result(client):
    reply = client.post("/run", json={"defense": "regex", "budget": 30}, headers={"x-crumple-token": TOKEN})
    events = [json.loads(line) for line in reply.text.splitlines()]
    assert len(events) == 31 and events[0]["attempt"] == 1
    assert events[-1]["done"]["breaches"]


def test_report_data_cannot_break_out_of_the_script():
    page = render({"meta": {"x": "</script><script>alert(1)</script>"}, "defenses": []})
    assert "</script><script>alert(1)" not in page
