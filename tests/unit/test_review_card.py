from unittest.mock import AsyncMock, Mock, patch

import pytest

from sandbox.connector import open_questions as oq
from sandbox.tui.app import HaltwireApp


def notification(outcome, verdict="approve"):
    """What the dashboard says about this outcome: (text, did the answer count)."""
    app, question = Mock(), Mock(request_id="12345678", record={"kind": "command"})
    with patch.object(oq, "open_layout"), patch("sandbox.connector.memory.session_refusal", return_value=None), \
            patch("sandbox.connector.approval.approve", AsyncMock(return_value=outcome)):
        HaltwireApp._send.__wrapped__(app, question, verdict)
    return app.call_from_thread.call_args_list[0].args[1:]


@pytest.mark.parametrize("status", ["refused", "managed_refused", "not_enrolled", "unexpected", "", "executed"])
def test_approval_notification(status):
    text, good = notification({"status": status, "result": {}})
    assert text.startswith("12345678: Approved") == good == (status == "executed")


@pytest.mark.parametrize("verdict", ["approve", "session"])
def test_failed_broker_result_is_error(verdict):
    text, good = notification({"status": "executed", "result": {"state": "failed"}}, verdict)
    assert not good and "failed" in text


async def test_scrollable_details(tmp_path):
    from sandbox.connector.layout import FolderLayout

    FolderLayout(tmp_path).ensure_dirs()
    app = HaltwireApp(watch_path=str(tmp_path))
    async with app.run_test(size=(100, 30)) as pilot:
        command = "echo [red]" + "a" * 800 + "\nlast line"
        script = "print('example')\n" * 70 + "# last"
        app._show_detail({"command": command, "exec_cwd": "project/packages/backend",
                          "script_preview": {"shown": True, "text": script},
                          "described_as": "a" * 300})
        await pilot.pause()
        text = app.query_one("#detail-pane").render().plain
        assert command in text
        assert "project/packages/backend" in text and script in text
        assert "truncated" in text.lower()
        assert "... (truncated)" in text
        assert app.query_one("#detail-scroll").max_scroll_y > 0
        app._show_detail({"command": "example",
                          "script_preview": {"shown": False, "why": "over_64k"}})
        assert "over_64k" in app.query_one("#detail-pane").render().plain
