#!/usr/bin/env python3
"""Convert rules.json -> rules.lua for Fluent Bit's Lua filter (no cjson needed)."""
import json
import pathlib

HERE = pathlib.Path(__file__).parent


def lua_val(v):
    if isinstance(v, str):          return f'"{v}"'
    if isinstance(v, bool):         return "true" if v else "false"
    if isinstance(v, (int, float)): return str(v)
    if isinstance(v, list):         return "{" + ", ".join(lua_val(i) for i in v) + "}"
    raise TypeError(f"unsupported type: {type(v)}")


rules = json.loads((HERE / "rules.json").read_text())
lines = ["return {"]
for r in rules:
    fields = ", ".join(f"{k} = {lua_val(v)}" for k, v in r.items())
    lines.append(f"  {{ {fields} }},")
lines.append("}")
(HERE / "rules.lua").write_text("\n".join(lines) + "\n")
print(f"wrote {HERE / 'rules.lua'} ({len(rules)} rules)")
