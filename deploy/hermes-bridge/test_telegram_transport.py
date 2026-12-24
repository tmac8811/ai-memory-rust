import ast
import asyncio
import pathlib
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from telegram_transport import patch_sender, patch_adapter


SENDER = '''async def _send_to_platform(pconfig):
    return await _send_telegram(
            pconfig.token,
            disable_link_previews=disable_link_previews,
            force_document=force_document,
        )

async def _send_telegram(token, force_document=False):
    try:
        from telegram import Bot
        from telegram.constants import ParseMode
        if proxy:
            bot = Bot(
                    token=token,
                    request=request,
                )
        elif fallback:
            bot = Bot(token=token)
        else:
            bot = Bot(token=token)
    except Exception:
        pass
'''
ADAPTER = '''async def _standalone_send(pconfig):
    return await _send_telegram(
        pconfig.token,
        force_document=force_document,
    )
'''


class TelegramTransportTests(unittest.TestCase):
    def test_all_bot_constructors_and_both_senders_forward_urls(self):
        sender = patch_sender(SENDER)
        adapter = patch_adapter(ADAPTER)
        tree = ast.parse(sender)
        bots = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name) and node.func.id == "Bot"]
        self.assertEqual(len(bots), 3)
        self.assertTrue(all(any(k.arg is None and isinstance(k.value, ast.Name)
                                and k.value.id == "_bridge_bot_kwargs" for k in b.keywords) for b in bots))
        self.assertIn("pconfig, 'extra'", sender)
        self.assertIn("pconfig, 'extra'", adapter)
        self.assertEqual(patch_sender(sender), sender)
        self.assertEqual(patch_adapter(adapter), adapter)

    def test_unknown_version_stops_before_mutation(self):
        with self.assertRaisesRegex(RuntimeError, "unsupported"):
            patch_sender(SENDER.replace("Bot(token=token)", "ChangedBot(token)"))

    def test_bot_uses_public_bridge_urls_on_direct_proxy_and_fallback_paths(self):
        calls = []
        telegram = types.ModuleType("telegram")
        constants = types.ModuleType("telegram.constants")
        constants.ParseMode = object()
        telegram.Bot = lambda **kwargs: calls.append(kwargs)
        namespace = {"request": object()}
        with patch.dict(sys.modules, {"telegram": telegram, "telegram.constants": constants}):
            exec(patch_sender(SENDER), namespace)
            for proxy, fallback in ((False, False), (False, True), (True, False)):
                namespace.update(proxy=proxy, fallback=fallback)
                asyncio.run(namespace["_send_telegram"]("dummy", base_url="http://localhost/bot",
                                                       base_file_url="http://localhost/file/bot"))
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(call["base_url"] == "http://localhost/bot" and
                            call["base_file_url"] == "http://localhost/file/bot" for call in calls))


if __name__ == "__main__":
    unittest.main()
