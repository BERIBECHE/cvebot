"""Consommation des actions déposées dans le dépôt privé."""
from __future__ import annotations

import copy
import logging
import os
import time
from typing import Any, Dict, List

from .commands import cmd_mute, cmd_threshold, cmd_unmute, cmd_unwatch, cmd_watch
from .state import iso, now_utc
from .web.action_queue import ACTION_ID_RE, ActionQueue
from .web.validation import valid_created_at, validate_action

log = logging.getLogger(__name__)
TOUCHED = ("handled", "mutes", "extra_watch", "removed_watch", "threshold_override", "absent")
GIVE_UP_AFTER = 3600  # secondes : une action qui échoue encore après ce délai est abandonnée


def process_actions(bot) -> int:
    """Applique les actions dans l'ordre publié, avec rejeu après interruption."""
    token = os.environ.get("ACTIONS_TOKEN", "").strip()
    if not token or bot.dry_run:
        return 0
    queue = ActionQueue(os.environ.get("ACTIONS_REPO", ""), token)
    try:
        ids = queue.list_ids(refresh=True)
    except Exception:
        raise RuntimeError("file Actions indisponible")
    if not ids:
        return 0

    applied_at_load = set(x for x in bot.state["applied_actions"] if isinstance(x, str))
    count = 0
    for action_id in sorted(ids):
        if not isinstance(action_id, str) or not ACTION_ID_RE.fullmatch(action_id):
            continue
        if action_id in applied_at_load:
            try:
                queue.delete(action_id)
            except Exception:
                raise RuntimeError("file Actions indisponible")
            continue
        try:
            raw = queue.read(action_id)
        except Exception:
            raise RuntimeError("file Actions indisponible")
        try:
            if (
                not isinstance(raw, dict)
                or set(raw) != {"id", "type", "targets", "value", "created_at"}
                or raw.get("id") != action_id
                or not valid_created_at(raw.get("created_at"))
            ):
                raise ValueError()
        except (ValueError, TypeError):
            _record(bot, action_id)
            log.warning("Action %s ignorée (format invalide)", action_id)
            continue
        action = validate_action(raw, bot.watchlist)[0] if isinstance(raw, dict) else None
        if action is None:
            _record(bot, action_id)
            log.warning("Action %s ignorée (format invalide)", action_id)
            continue
        before = {k: copy.deepcopy(bot.state[k]) for k in TOUCHED}
        try:
            _apply(bot, action)
            _record(bot, action_id)
            count += 1
        except Exception:
            # Tout ou rien : on revient en arrière et on retente au passage suivant.
            # Les journaux Actions sont publics : aucune cible ni contenu n'y apparaît.
            for k, v in before.items():
                bot.state[k] = v
            bot.reload_watchlist()
            bot.reload_thresholds()
            if time.time() - int(action_id[:13]) / 1000 > GIVE_UP_AFTER:
                _record(bot, action_id)
            log.warning("Action %s en échec", action_id)
    return count


def _record(bot, action_id: str) -> None:
    applied = bot.state["applied_actions"]
    if action_id not in applied:
        applied.append(action_id)
    bot.state["applied_actions"] = applied[-500:]


def _apply(bot, action: Dict[str, Any]) -> None:
    kind, targets, value = action["type"], action["targets"], action["value"]
    if kind == "done":
        for target in targets:
            bot.state["handled"][target] = iso(now_utc())
    elif kind == "undo":
        for target in targets:
            bot.state["handled"].pop(target, None)
    elif kind == "mute":
        for target in targets:
            cmd_mute(bot, "{} {}d".format(target, value))
    elif kind == "unmute":
        for target in targets:
            cmd_unmute(bot, target)
    elif kind == "absent":
        bot.state.set_absent(targets[0])
    elif kind == "present":
        bot.state.set_present(targets[0])
    elif kind == "watch":
        cmd_watch(bot, targets[0])
    elif kind == "unwatch":
        cmd_unwatch(bot, targets[0])
    elif kind == "threshold":
        cmd_threshold(bot, "reset" if value is None else str(value))
