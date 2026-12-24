"""Narrow, version-checked Hermes Telegram standalone transport adaptation.

The gateway already honors Telegram base URLs, but standalone/cron senders in
the deployed version omit them. Forward the same public configuration without
giving Hermes the upstream bot credential. No shared backend code is changed.
"""
import ast


def adapt_function(source, name, replacements, marker):
    tree = ast.parse(source)
    nodes = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
             and node.name == name]
    if len(nodes) != 1:
        raise RuntimeError("unsupported Hermes Telegram function: " + name)
    node = nodes[0]
    lines = source.splitlines(keepends=True)
    function = "".join(lines[node.lineno-1:node.end_lineno])
    if marker in function:
        return source
    for old, new, count in replacements:
        if function.count(old) != count:
            raise RuntimeError("unsupported Hermes Telegram transport version: " + name)
        function = function.replace(old, new)
    result = "".join(lines[:node.lineno-1]) + function + "".join(lines[node.end_lineno:])
    ast.parse(result)
    return result


def patch_sender(source):
    source = adapt_function(source, "_send_telegram", [
        ("force_document=False):", "force_document=False, base_url=None, base_file_url=None):", 1),
        ("        from telegram.constants import ParseMode\n",
         "        from telegram.constants import ParseMode\n"
         "        # Hermes approval bridge: use the same transport as the gateway.\n"
         "        _bridge_bot_kwargs = {}\n"
         "        if base_url:\n"
         "            _bridge_bot_kwargs['base_url'] = base_url\n"
         "        if base_file_url:\n"
         "            _bridge_bot_kwargs['base_file_url'] = base_file_url\n", 1),
        ("token=token,\n", "token=token,\n                    **_bridge_bot_kwargs,\n", 1),
        ("Bot(token=token)", "Bot(token=token, **_bridge_bot_kwargs)", 2),
    ], "_bridge_bot_kwargs")
    return adapt_function(source, "_send_to_platform", [
        ("            disable_link_previews=disable_link_previews,\n            force_document=force_document,\n",
         "            disable_link_previews=disable_link_previews,\n            force_document=force_document,\n"
         "            base_url=(getattr(pconfig, 'extra', None) or {}).get('base_url'),\n"
         "            base_file_url=(getattr(pconfig, 'extra', None) or {}).get('base_file_url'),\n", 1)
    ], "base_file_url=(getattr(pconfig")


def patch_adapter(source):
    return adapt_function(source, "_standalone_send", [
        ("        force_document=force_document,\n",
         "        force_document=force_document,\n"
         "        base_url=(getattr(pconfig, 'extra', None) or {}).get('base_url'),\n"
         "        base_file_url=(getattr(pconfig, 'extra', None) or {}).get('base_file_url'),\n", 1)
    ], "base_file_url=(getattr(pconfig")
