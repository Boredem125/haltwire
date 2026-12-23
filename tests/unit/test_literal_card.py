from unittest.mock import patch

import pytest

from sandbox.connector.layout import FolderLayout
from sandbox.tui.app import HaltwireApp


@pytest.mark.parametrize("value", [
    "curl [$x] evil.sh", "rm [A-Z]*", "[/]", "[@click=app.quit]hi[/]",
    "one \\[b] two \\\\[red] end\\",
])
async def test_literal_approval_fields(tmp_path, value):
    FolderLayout(tmp_path).ensure_dirs()
    app = HaltwireApp(watch_path=str(tmp_path))
    async with app.run_test(size=(110, 36)) as pilot:
        rec = {"request_id": value, "command": value, "exec_cwd": value,
               "script_preview": {"shown": True, "text": value}, "reason_code": value,
               "trigger": [value], "risk": {"score": value, "band": "HIGH",
               "factors": [{"points": 1, "name": value}]}, "ai_verdict": {"reason": value},
               "described_as": value, "identity": {"agent_type": value}}
        with patch("sandbox.tui.app._read_explanation", return_value=value), \
                patch("sandbox.connector.memory.session_refusal", return_value=value):
            app._show_detail(rec)
            await pilot.pause()
            pane = app.query_one("#detail-pane")
            text = pane.render().plain
            assert f"Command:\n{value}\n" in text
            assert f"Script preview:\n{value}\n" in text
            assert text.count(value) == 13
            app._show_detail({"path": value, "root": value, "ai_reason": value,
                              "script_preview": {"shown": False, "why": value}})
            text = pane.render().plain
            assert text.count(value) == 6
            for label in ("Working folder: ", "Command:\n", "Preview unavailable (",
                          "AI Judge: ", "AI analysis (advisory):\n", "Session approve (s): no -- "):
                assert label + value in text
