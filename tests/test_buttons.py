"""Boutons ✅ Traité / 🔕 Sourdine sous les alertes."""
from datetime import timedelta

from cvebot.commands import process_updates
from cvebot.formatter import cve_keyboard, replace_action_row, status_row
from cvebot.models import CVE
from cvebot.state import State, iso, now_utc

from test_run import bot  # noqa: F401  (fixture)

URL_ROW = [{"text": "🔍 Détails", "url": "https://www.cve.org/CVERecord?id=CVE-2026-1234"}]


def tap(bot, data, chat="42", markup=None):
    bot.tg.updates = [{"update_id": 7, "callback_query": {
        "id": "cb1", "data": data,
        "message": {"message_id": 99, "chat": {"id": chat},
                    "reply_markup": {"inline_keyboard": markup or [URL_ROW, status_row("todo", "CVE-2026-1234")]}},
    }}]
    return process_updates(bot)


def test_keyboard_has_action_row():
    kb = cve_keyboard(CVE(id="CVE-2026-1234"))
    assert [b["callback_data"] for b in kb[-1]] == ["done:CVE-2026-1234", "mute:CVE-2026-1234"]
    assert all(len(b["callback_data"].encode()) <= 64 for b in kb[-1])  # limite Telegram


def test_done_then_undo(bot):  # noqa: F811
    assert tap(bot, "done:CVE-2026-1234") == 1
    assert "CVE-2026-1234" in bot.state["handled"]
    kb = bot.tg.edits[-1]
    assert kb[0] == URL_ROW  # les liens restent
    assert kb[-1][0]["callback_data"] == "undo:CVE-2026-1234"
    assert "traitée" in bot.tg.toasts[-1]
    assert bot.state["tg_offset"] == 8

    tap(bot, "undo:CVE-2026-1234", markup=kb)
    assert "CVE-2026-1234" not in bot.state["handled"]
    assert [b["callback_data"] for b in bot.tg.edits[-1][-1]] == ["done:CVE-2026-1234", "mute:CVE-2026-1234"]


def test_mute_then_unmute(bot):  # noqa: F811
    tap(bot, "mute:CVE-2026-1234")
    assert bot.state.is_muted("CVE-2026-1234")
    assert not bot.state.is_muted("CVE-2026-1234", now_utc() + timedelta(days=8))
    assert "En sourdine" in bot.tg.edits[-1][-1][0]["text"]
    tap(bot, "unmute:CVE-2026-1234")
    assert not bot.state.is_muted("CVE-2026-1234")


def test_foreign_chat_and_bad_data_ignored(bot):  # noqa: F811
    assert tap(bot, "done:CVE-2026-1234", chat="666") == 0
    assert tap(bot, "done:../etc", chat="42") == 0
    assert tap(bot, "rm:CVE-2026-1234") == 0
    assert not bot.state["handled"]
    assert not getattr(bot.tg, "edits", [])


def test_handled_leaves_top3(bot):  # noqa: F811
    now = now_utc()
    for cid in ("CVE-2026-1", "CVE-2026-2"):
        bot.state["seen"][cid] = {"ts": iso(now), "level": 2, "cvss": 8.0, "kev": False, "products": ["Zabbix"]}
        bot.state.record_alert(cid, 2, now)
    bot.state["handled"]["CVE-2026-1"] = iso(now)
    top = bot.top_items(now - timedelta(hours=24))
    assert [t["id"] for t in top] == ["CVE-2026-2"]


def test_old_state_without_handled(tmp_path):
    p = tmp_path / "s.json"
    p.write_text('{"seen": {}}')
    st = State(str(p))
    assert st["handled"] == {}
    st.prune()


def test_replace_action_row_keeps_links():
    kb = replace_action_row([URL_ROW, status_row("todo", "CVE-1")], status_row("done", "CVE-1"))
    assert kb[0] == URL_ROW and len(kb) == 2


def test_unwatch_button_then_undo(bot):  # noqa: F811
    from cvebot.formatter import unwatch_row
    markup = [URL_ROW, status_row("todo", "CVE-2026-1234"), unwatch_row("Zabbix")]
    assert tap(bot, "unw:Zabbix", markup=markup) == 1
    assert bot.watchlist.find("Zabbix") is None
    assert "Zabbix" in bot.state["removed_watch"]
    kb = bot.tg.edits[-1]
    assert kb[1] == markup[1]  # ✅ Traité / 🔕 Sourdine intacts
    assert kb[2][0]["callback_data"] == "rew:Zabbix"
    assert "retiré" in bot.tg.toasts[-1]

    tap(bot, "rew:Zabbix", markup=kb)
    assert bot.watchlist.find("Zabbix") is not None
    assert bot.tg.edits[-1][2] == unwatch_row("Zabbix")

    # ✅ Traité ne fait pas disparaître le bouton « Ne plus suivre »
    tap(bot, "done:CVE-2026-1234", markup=markup)
    assert bot.tg.edits[-1][2] == unwatch_row("Zabbix")
    assert bot.tg.edits[-1][1][0]["callback_data"] == "undo:CVE-2026-1234"


def test_unwatch_row_respects_telegram_limit():
    from cvebot.formatter import unwatch_rows
    assert unwatch_rows(["x" * 70, "Zabbix", "Zabbix"]) == [[{"text": "🗑 Ne plus suivre Zabbix", "callback_data": "unw:Zabbix"}]]


def test_old_message_gets_unwatch_button_on_tap(bot):  # noqa: F811
    bot.state["seen"]["CVE-2026-1234"] = {"ts": iso(now_utc()), "level": 2, "products": ["Zabbix"]}
    tap(bot, "done:CVE-2026-1234")  # ancien message : liens + ✅/🔕, pas de 🗑
    kb = bot.tg.edits[-1]
    assert kb[-1][0]["callback_data"] == "unw:Zabbix"
    tap(bot, "undo:CVE-2026-1234", markup=kb)
    assert sum(1 for r in bot.tg.edits[-1] for b in r if b.get("callback_data") == "unw:Zabbix") == 1


def reply(bot, text, replied):
    bot.tg.updates = [{"update_id": 8, "message": {"chat": {"id": "42"}, "text": text,
                                                   "reply_to_message": {"text": replied}}}]
    bot.tg.messages.clear()
    return process_updates(bot)


def test_unwatch_in_reply_to_old_alert(bot):  # noqa: F811
    bot.state["seen"]["CVE-2026-1234"] = {"ts": iso(now_utc()), "level": 2, "products": ["Zabbix"]}
    reply(bot, "/unwatch", "🟠 Zabbix — injection SQL\nCVE-2026-1234 …")
    assert bot.watchlist.find("Zabbix") is None
    assert "retiré" in bot.tg.messages[-1]["text"]
    # message récapitulatif sans CVE connue : le texte suffit
    reply(bot, "/unwatch", "🟠 3 failles importantes · Veeam")
    assert bot.watchlist.find("Veeam") is None
    reply(bot, "/unwatch", "bonjour")
    assert "Je ne retrouve pas" in bot.tg.messages[-1]["text"]


def test_details_link_is_cve_org():
    kb = cve_keyboard(CVE(id="CVE-2026-1234"))
    assert {"text": "🔍 Détails", "url": "https://www.cve.org/CVERecord?id=CVE-2026-1234"} in kb[0]
