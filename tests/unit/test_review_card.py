from unittest.mock import AsyncMock, Mock, patch

import pytest

from sandbox.tui.app import HaltwireApp


@pytest.mark.parametrize("status", ["refused", "managed_refused", "not_enrolled", "unexpected", "",
                                    "approved", "executed"])
def test_approval_notification(status):
    app = Mock()
    with patch("sandbox.connector.approval.approve", AsyncMock(return_value={"status": status})):
        HaltwireApp._do_approve.__wrapped__(app, "12345678")
    notification = app.app.call_from_thread.call_args_list[0]
    success = status in ("approved", "executed")
    assert notification.args[1].startswith("Approved ") == success
    assert notification.kwargs["severity"] == ("information" if success else "error")


@pytest.mark.parametrize("method", ["_do_approve", "_do_session_approve"])
def test_failed_broker_result_is_error(method):
    app = Mock()
    response = {"status": "executed", "result": {"state": "failed"}}
    with patch("sandbox.connector.approval.approve", AsyncMock(return_value=response)):
        args = [{}] if method == "_do_session_approve" else []
        getattr(HaltwireApp, method).__wrapped__(app, "12345678", *args)
    assert app.app.call_from_thread.call_args_list[0].kwargs["severity"] == "error"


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
