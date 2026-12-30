from __future__ import annotations

import logging
import os

import yaml

import cvebot.actions as action_mod
from cvebot.actions import process_actions
from cvebot.main import Bot
from cvebot.state import State
from cvebot.web.action_queue import ACTION_ID_RE

CONFIG = os.path.join(os.path.dirname(__file__), "..", "config", "watchlist.yml")
ACTION_ID = "1700000000000-a1b2c3d4"


class Queue:
    def __init__(self, files=None):
        self.files = dict(files or {})
        self.list_calls = 0
        self.read_calls = 0
        self.deleted = []

    def list_ids(self, refresh=False):
        self.list_calls += 1
        return sorted(self.files)

    def read(self, action_id):
        self.read_calls += 1
        return self.files.get(action_id)

    def delete(self, action_id):
        self.deleted.append(action_id)
        self.files.pop(action_id, None)
        return True


def payload(kind, targets, value=None, action_id=ACTION_ID):
    return {"id": action_id, "type": kind, "targets": targets, "value": value, "created_at": "2026-12-28T00:00:00+00:00"}


def make_bot(tmp_path):
    return Bot(CONFIG, str(tmp_path / "state.json"), dry_run=True)


def use_queue(monkeypatch, queue):
    monkeypatch.setenv("ACTIONS_TOKEN", "test-token")
    monkeypatch.setenv("ACTIONS_REPO", "owner/cvebot-actions")
    monkeypatch.setattr(action_mod, "ActionQueue", lambda repo, token: queue)


def test_action_apply_then_delete_only_after_published_id(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    bot.dry_run = False
    queue = Queue({ACTION_ID: payload("done", ["CVE-2026-12345"])})
    use_queue(monkeypatch, queue)
    assert process_actions(bot) == 1
    assert "CVE-2026-12345" in bot.state["handled"]
    assert bot.state["applied_actions"] == [ACTION_ID]
    assert queue.deleted == []  # application and deletion never share a run

    assert process_actions(bot) == 0
    assert queue.deleted == [ACTION_ID]
    assert ACTION_ID not in queue.files


def test_crash_before_state_publication_replays_action_safely(tmp_path, monkeypatch):
    first = make_bot(tmp_path)
    first.dry_run = False
    queue = Queue({ACTION_ID: payload("watch", ["New watched app"])})
    use_queue(monkeypatch, queue)
    assert process_actions(first) == 1
    assert first.watchlist.find("New watched app")
    # Simule un arrêt avant l'enregistrement de state.json : le nouvel état n'a jamais été publié.
    replay = make_bot(tmp_path)
    replay.dry_run = False
    assert process_actions(replay) == 1
    assert replay.watchlist.find("New watched app")
    assert len(replay.state["extra_watch"]) == 1
    assert queue.deleted == []


def test_applied_ids_are_deleted_without_reapplying(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    bot.dry_run = False
    bot.state["applied_actions"] = [ACTION_ID]
    queue = Queue({ACTION_ID: payload("done", ["CVE-2026-12345"])})
    use_queue(monkeypatch, queue)
    assert process_actions(bot) == 0
    assert "CVE-2026-12345" not in bot.state["handled"]
    assert queue.deleted == [ACTION_ID]


def test_malformed_action_is_recorded_and_logged_by_id_only(tmp_path, monkeypatch, caplog):
    bot = make_bot(tmp_path)
    bot.dry_run = False
    private_target = "private-target-that-must-not-be-logged"
    queue = Queue({ACTION_ID: payload("mute", [private_target], 7)})
    use_queue(monkeypatch, queue)
    caplog.set_level(logging.WARNING)
    assert process_actions(bot) == 0
    assert bot.state["applied_actions"] == [ACTION_ID]
    assert ACTION_ID in caplog.text
    assert private_target not in caplog.text
    assert queue.deleted == []


def test_queue_read_outage_does_not_mark_action_applied(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    bot.dry_run = False

    class BrokenQueue(Queue):
        def read(self, action_id):
            raise RuntimeError("sensitive upstream body")

    queue = BrokenQueue({ACTION_ID: payload("done", ["CVE-2026-12345"])})
    use_queue(monkeypatch, queue)
    try:
        process_actions(bot)
    except RuntimeError as exc:
        assert str(exc) == "file Actions indisponible"
    else:
        assert False, "l'indisponibilité doit remonter à guard"
    assert bot.state["applied_actions"] == []


def test_consumer_reuses_command_semantics(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    bot.dry_run = False
    ids = ["1700000000000-00000001", "1700000000001-00000002", "1700000000002-00000003",
           "1700000000003-00000004", "1700000000004-00000005", "1700000000005-00000006"]
    queue = Queue({
        ids[0]: payload("mute", ["Fortinet"], 2, ids[0]),
        ids[1]: payload("unmute", ["Fortinet"], None, ids[1]),
        ids[2]: payload("watch", ["New Thing"], None, ids[2]),
        ids[3]: payload("unwatch", ["New Thing"], None, ids[3]),
        ids[4]: payload("threshold", [], 8.5, ids[4]),
        ids[5]: payload("threshold", [], None, ids[5]),
    })
    use_queue(monkeypatch, queue)
    assert process_actions(bot) == 6
    assert not bot.state.is_muted("Fortinet")
    assert bot.watchlist.find("New Thing") is None
    assert bot.state["threshold_override"] is None
    assert bot.state["applied_actions"] == ids


def test_no_token_dry_run_and_empty_queue_are_fast(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    queue = Queue()
    use_queue(monkeypatch, queue)
    monkeypatch.delenv("ACTIONS_TOKEN")
    assert process_actions(bot) == 0 and queue.list_calls == 0
    monkeypatch.setenv("ACTIONS_TOKEN", "test-token")
    bot.dry_run = False
    assert process_actions(bot) == 0 and queue.list_calls == 1 and queue.read_calls == 0
    bot.dry_run = True
    assert process_actions(bot) == 0 and queue.list_calls == 1


def test_state_prunes_applied_ids_to_500(tmp_path):
    state = State(str(tmp_path / "state.json"))
    state["applied_actions"] = [str(i) for i in range(600)]
    state.prune()
    assert len(state["applied_actions"]) == 500
    assert state["applied_actions"][0] == "100"


def test_bot_revalidates_action_id_from_queue(tmp_path, monkeypatch, caplog):
    bot = make_bot(tmp_path)
    bot.dry_run = False
    malformed_id = "1700000000000-a1b2c3d4"
    queue = Queue({malformed_id: payload("done", ["CVE-2026-12345"], action_id="different")})
    use_queue(monkeypatch, queue)
    assert process_actions(bot) == 0
    assert malformed_id in bot.state["applied_actions"]
    assert "different" not in caplog.text


def test_queue_identifier_pattern_is_exact():
    assert ACTION_ID_RE.fullmatch(ACTION_ID)
    assert not ACTION_ID_RE.fullmatch("../1700000000000-a1b2c3d4")


def test_failed_action_is_rolled_back_retried_then_dropped(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    bot.dry_run = False
    targets = ["CVE-2026-0001", "CVE-2026-0002"]
    fresh = "{}-a1b2c3d4".format(int(action_mod.time.time() * 1000))
    use_queue(monkeypatch, Queue({fresh: payload("mute", targets, 7, fresh)}))
    real, calls = action_mod.cmd_mute, []

    def flaky(b, arg):
        calls.append(arg)
        if len(calls) == 2:
            raise RuntimeError()
        return real(b, arg)

    monkeypatch.setattr(action_mod, "cmd_mute", flaky)
    assert process_actions(bot) == 0
    assert bot.state["mutes"] == {} and bot.state["applied_actions"] == []  # rien à moitié
    assert process_actions(bot) == 1
    assert set(bot.state["mutes"]) == {t.lower() for t in targets}

    def broken(*_):
        raise RuntimeError()

    monkeypatch.setattr(action_mod, "cmd_mute", broken)
    use_queue(monkeypatch, Queue({ACTION_ID: payload("mute", targets, 7)}))  # déposée il y a longtemps
    assert process_actions(bot) == 0
    assert ACTION_ID in bot.state["applied_actions"]


def test_absent_then_present(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    bot.dry_run = False
    second = "1700000000001-a1b2c3d4"
    queue = Queue({ACTION_ID: payload("absent", ["pluginsGLPI  GenericObject"])})
    use_queue(monkeypatch, queue)
    assert process_actions(bot) == 1
    assert list(bot.state["absent"]) == ["pluginsGLPI GenericObject"]
    assert bot.state.is_absent("pluginsglpi genericobject") and not bot.state.is_absent("GLPI")
    queue.files[second] = payload("present", ["PLUGINSGLPI genericobject"], action_id=second)
    assert process_actions(bot) == 1
    assert bot.state["absent"] == {}
