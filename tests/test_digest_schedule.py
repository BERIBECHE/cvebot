"""Digest du matin envoyé par la veille (premier passage après 7 h, heure de Paris)."""
from datetime import datetime, timezone

import cvebot.main as main_mod

from test_run import FakeNVD, bot  # noqa: F401  (fixture)


def utc(y, m, d, h, mi=0):
    return datetime(y, m, d, h, mi, tzinfo=timezone.utc)


def due(bot, now):  # noqa: F811
    if bot.state["last_digest"] is None:
        bot.state["last_digest"] = "2026-01-01"
    return main_mod.Bot.digest_due(bot, now)


def test_first_activation_skips_today(bot):  # noqa: F811
    assert main_mod.Bot.digest_due(bot, utc(2026, 12, 8, 11, 0)) is None
    assert bot.state["last_digest"] == "2026-12-08"
    assert main_mod.Bot.digest_due(bot, utc(2026, 12, 9, 6, 0)) == "2026-12-09"


def test_due_after_seven_paris(bot):  # noqa: F811
    # mardi 8 décembre 2026 : Paris = UTC+1
    assert due(bot, utc(2026, 12, 8, 5, 59)) is None          # 06:59 à Paris
    assert due(bot, utc(2026, 12, 8, 6, 0)) == "2026-12-08"   # 07:00 à Paris
    bot.state["last_digest"] = "2026-12-08"
    assert due(bot, utc(2026, 12, 8, 15, 0)) is None          # déjà envoyé aujourd'hui
    assert due(bot, utc(2026, 12, 9, 6, 5)) == "2026-12-09"   # le lendemain


def test_summer_time(bot):  # noqa: F811
    # 1er juillet 2026 : Paris = UTC+2, 07:00 Paris = 05:00 UTC
    assert due(bot, utc(2026, 7, 1, 4, 59)) is None
    assert due(bot, utc(2026, 7, 1, 5, 0)) == "2026-07-01"


def test_weekend(bot):  # noqa: F811
    assert due(bot, utc(2026, 12, 12, 9, 0)) == "2026-12-12"  # samedi : 7 j / 7 (watchlist)
    bot.config["digest"] = {"weekdays_only": True}
    bot.state["last_digest"] = "2026-12-11"
    assert due(bot, utc(2026, 12, 12, 9, 0)) is None          # samedi, lun–ven seulement


def test_custom_time(bot):  # noqa: F811
    bot.config["digest"] = {"time": "08:30", "timezone": "Europe/Paris"}
    assert due(bot, utc(2026, 12, 8, 7, 29)) is None
    assert due(bot, utc(2026, 12, 8, 7, 30)) == "2026-12-08"


def test_run_sends_digest_once(bot):  # noqa: F811
    bot.digest_due = lambda now: "2026-12-08" if bot.state["last_digest"] != "2026-12-08" else None
    bot.nvd = FakeNVD([])
    bot.run()
    digests = [m for m in bot.tg.messages if "Ta veille du" in m["text"]]
    assert len(digests) == 1 and digests[0]["silent"]
    assert bot.state["last_digest"] == "2026-12-08"
    bot.tg.messages.clear()
    bot.run()
    assert not [m for m in bot.tg.messages if "Ta veille du" in m["text"]]


def test_failed_digest_retried(bot, monkeypatch):  # noqa: F811
    bot.digest_due = lambda now: "2026-12-08"

    def boom():
        raise RuntimeError("Telegram KO")
    monkeypatch.setattr(bot, "send_digest", boom)
    bot.nvd = FakeNVD([])
    bot.run()
    assert bot.state["last_digest"] is None   # sera retenté au passage suivant


def test_forced_digest_counts_for_today(bot):  # noqa: F811
    bot.digest()
    assert bot.state["last_digest"] is not None
