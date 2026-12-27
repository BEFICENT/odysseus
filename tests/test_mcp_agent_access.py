"""MCP settings show whether the agent can call each tool (#6631).

A server added under Settings > MCP connects and lists its tools, but request
authority only admits tools the operator declares in
ODYSSEUS_LOCAL_MCP_READ_TOOLS / ODYSSEUS_LOCAL_MCP_WRITE_TOOLS. The settings
view reports that from the same check request authority uses
(local_mcp_tool_access), so the two cannot drift apart.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from src.agent_runtime.authority import (
    SemanticIntent,
    _trusted_local_mcp_request_tools,
    local_mcp_tool_access,
)
from src.tool_capabilities import LOCAL_MCP_READ_TOOLS_ENV, LOCAL_MCP_WRITE_TOOLS_ENV
from src.tool_utils import set_mcp_manager
from tests.helpers.database import disposable_database
from tests.test_local_mcp_capabilities import mock_mcp_manager

_REPO = Path(__file__).resolve().parent.parent
_FORM = (_REPO / "static" / "js" / "settings" / "integrations" / "forms" / "mcp.js").as_uri()

SERVER = "d40e072b"
# tag_items is annotated read-only without a read verb; search_writes has a
# read verb but is annotated as not read-only. Only the annotations, read
# through the process-wide manager, tell them apart from the name.
TOOLS = ("search_notes", "jev_classify", "tag_items", "search_writes",
         "create_note", "delete_note", "list_items")
HINTS = {"search_notes": True, "tag_items": True, "search_writes": False}


def _name(tool):
    return f"mcp__{SERVER}__{tool}"


@pytest.fixture
def install():
    """Install a mock manager as the process-wide one, as app.py does."""
    def apply(transport="stdio"):
        manager, _ = mock_mcp_manager(server=SERVER, tools=TOOLS, transport=transport)
        manager._tools[SERVER] = [
            {"name": tool, **({"annotations": {"readOnlyHint": HINTS[tool]}} if tool in HINTS else {})}
            for tool in TOOLS
        ]
        set_mcp_manager(manager)
        return manager
    yield apply
    set_mcp_manager(None)


@pytest.fixture
def declare(monkeypatch):
    def apply(read=(), write=()):
        monkeypatch.setenv(LOCAL_MCP_READ_TOOLS_ENV, ",".join(_name(t) for t in read))
        monkeypatch.setenv(LOCAL_MCP_WRITE_TOOLS_ENV, ",".join(_name(t) for t in write))
    apply()
    return apply


def test_undeclared_stdio_tools_are_reported_as_undeclared(declare, install):
    install()
    assert {local_mcp_tool_access(_name(t)) for t in TOOLS} == {"undeclared"}


def test_declared_tools_report_what_request_authority_admits(declare, install):
    declare(read=("search_notes", "jev_classify", "tag_items", "search_writes"),
            write=("create_note", "delete_note"))
    install()
    assert local_mcp_tool_access(_name("search_notes")) == "read"
    # Annotated read-only, so the name needs no read verb.
    assert local_mcp_tool_access(_name("tag_items")) == "read"
    # No annotation and no read verb.
    assert local_mcp_tool_access(_name("jev_classify")) == "ineligible"
    # A read verb does not override an explicit readOnlyHint of False.
    assert local_mcp_tool_access(_name("search_writes")) == "ineligible"
    assert local_mcp_tool_access(_name("create_note")) == "write"
    # Delete verbs are never admitted as declared writes.
    assert local_mcp_tool_access(_name("delete_note")) == "ineligible"
    assert local_mcp_tool_access(_name("list_items")) == "undeclared"


def test_a_tool_declared_as_both_read_and_write_is_ineligible(declare, install):
    declare(read=("search_notes",), write=("search_notes",))
    install()
    assert local_mcp_tool_access(_name("search_notes")) == "ineligible"


def test_remote_builtin_and_unavailable_servers(declare, install):
    declare(read=("search_notes",))
    install(transport="http")
    assert local_mcp_tool_access(_name("search_notes")) == "remote"
    assert local_mcp_tool_access(_name("list_items")) == "remote"

    stdio = install()
    assert local_mcp_tool_access("mcp__email__list_emails") == "builtin"
    assert local_mcp_tool_access("not_an_mcp_tool") == "ineligible"
    del stdio._connections[SERVER]["transport"]
    assert local_mcp_tool_access(_name("search_notes")) == "unavailable"
    stdio._connections[SERVER].update(transport="stdio", status="disconnected")
    assert local_mcp_tool_access(_name("search_notes")) == "unavailable"
    set_mcp_manager(None)
    assert local_mcp_tool_access(_name("search_notes")) == "unavailable"


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_request_authority_admits_exactly_the_tools_settings_report_as_usable(declare, install, transport):
    declare(read=("search_notes", "jev_classify", "tag_items", "search_writes"),
            write=("create_note", "delete_note"))
    install(transport=transport)
    request = "Use " + " and ".join(_name(t) for t in TOOLS)
    admitted = _trusted_local_mcp_request_tools(
        request, SemanticIntent(frozenset(), None, None), include_declared_reads=True)
    usable = {_name(t) for t in TOOLS if local_mcp_tool_access(_name(t)) in {"read", "write"}}
    assert admitted == usable
    expected = {_name("search_notes"), _name("tag_items"), _name("create_note")}
    assert admitted == (expected if transport == "stdio" else set())


def test_server_tool_listing_includes_agent_access(tmp_path, monkeypatch, declare, install):
    from core.database import McpServer
    from routes.mcp import mcp_routes

    declare(read=("search_notes",))
    manager = install()
    app = FastAPI()
    with disposable_database(tmp_path) as factory:
        with factory() as db:
            db.add(McpServer(id=SERVER, name="local", transport="stdio", command="fixture-only",
                             args="[]", env="{}", disabled_tools=json.dumps(["list_items"])))
            db.commit()
        # setup_mcp_routes otherwise appends to a shared process-global router.
        monkeypatch.setattr(mcp_routes, "router", APIRouter(prefix="/api/mcp"))
        monkeypatch.setattr(mcp_routes, "SessionLocal", factory)
        monkeypatch.setattr(mcp_routes, "require_admin", lambda request: None)
        app.include_router(mcp_routes.setup_mcp_routes(manager))
        with TestClient(app) as client:
            response = client.get(f"/api/mcp/servers/{SERVER}/tools")
    assert response.status_code == 200
    rows = {row["name"]: row for row in response.json()}
    assert rows["search_notes"]["agent_access"] == "read"
    assert rows["jev_classify"]["agent_access"] == "undeclared"
    assert rows["list_items"]["agent_access"] == "undeclared"
    assert rows["list_items"]["is_disabled"] is True


def test_agent_access_hint_failure_does_not_break_the_listing():
    from routes.mcp.mcp_routes import _mcp_agent_access

    class Broken:
        def is_builtin(self, server_id):
            return False

        def get_server_status(self, server_id):
            raise RuntimeError("manager unavailable")

    set_mcp_manager(Broken())
    try:
        assert _mcp_agent_access({"server_id": SERVER, "name": "search_notes"}) is None
    finally:
        set_mcp_manager(None)


def _run_form(script):
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    source = f"""
      import {{ agentAccessBadge, agentAccessNotice }} from {json.dumps(_FORM)};
      const tool = (name, agent_access, extra = {{}}) => ({{
        server_id: 'srv', name, qualified_name: 'mcp__srv__' + name, agent_access, ...extra,
      }});
      const out = {{}};
      {script}
      console.log(JSON.stringify(out));
    """
    result = subprocess.run(["node", "--input-type=module"], input=source, capture_output=True,
                            text=True, encoding="utf-8", timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_notice_explains_how_to_declare_undeclared_tools():
    out = _run_form("""
      out.all = agentAccessNotice([tool('search', 'undeclared'), tool('write', 'undeclared', { is_disabled: true })]);
      out.some = agentAccessNotice([tool('search', 'read'), tool('write', 'undeclared')]);
      out.none = agentAccessNotice([tool('search', 'read'), tool('write', 'write'), tool('x', null)]);
      out.unknown = agentAccessNotice([tool('search', undefined)]);
    """)
    assert "can't use any of these tools yet" in out["all"]
    assert "ODYSSEUS_LOCAL_MCP_READ_TOOLS" in out["all"]
    assert "ODYSSEUS_LOCAL_MCP_WRITE_TOOLS" in out["all"]
    assert "restart Odysseus" in out["all"]
    assert "mcp__srv__search,mcp__srv__write" in out["all"]
    assert "configuration-reference.md" in out["all"]
    assert "can't use 1 of these tools yet" in out["some"]
    assert "mcp__srv__search" not in out["some"]
    assert out["none"] == ""
    assert out["unknown"] == ""


def test_notice_for_remote_and_ineligible_tools():
    out = _run_form("""
      out.remote = agentAccessNotice([tool('search', 'remote')]);
      out.ineligible = agentAccessNotice([tool('classify', 'ineligible')]);
      out.mixed = agentAccessNotice([tool('a', 'undeclared'), tool('b', 'ineligible'), tool('c', 'read')]);
      out.unavailable = agentAccessNotice([tool('a', 'unavailable'), tool('b', 'builtin')]);
    """)
    assert "SSE or HTTP" in out["remote"]
    assert "ODYSSEUS_LOCAL_MCP_READ_TOOLS" not in out["remote"]
    assert "can't use any of these tools.</strong>" in out["ineligible"]
    assert "1 declared tool still can't be used" in out["ineligible"]
    assert "when unmarked, start with a read verb" in out["ineligible"]
    assert "Undeclared:" not in out["ineligible"]
    assert "configuration-reference.md" in out["ineligible"]
    assert "can't use 2 of these tools yet" in out["mixed"]
    assert "mcp__srv__a" in out["mixed"] and "mcp__srv__b" not in out["mixed"]
    assert out["unavailable"] == ""


def test_badges_and_escaping():
    out = _run_form("""
      out.read = agentAccessBadge(tool('search', 'read'));
      out.write = agentAccessBadge(tool('create', 'write'));
      out.off = agentAccessBadge(tool('classify', 'undeclared'));
      out.none = agentAccessBadge(tool('x', null));
      out.inherited = ['toString', 'constructor', '__proto__', 'unavailable'].map(v => agentAccessBadge(tool('x', v)));
      out.hostile = agentAccessNotice([tool('<img src=x onerror=alert(1)>', 'undeclared')]);
      out.hostileBadge = agentAccessBadge({ name: 'w', qualified_name: '"><img src=x>', agent_access: 'write' });
    """)
    assert "Agent: read" in out["read"] and "admin-badge-off" not in out["read"]
    assert "Agent: when named" in out["write"] and "mcp__srv__create" in out["write"]
    assert "Agent: no" in out["off"] and "admin-badge-off" in out["off"]
    assert out["none"] == ""
    assert out["inherited"] == ["", "", "", ""]
    assert "<img" not in out["hostile"] and "&lt;img" in out["hostile"]
    assert "<img" not in out["hostileBadge"] and "&quot;&gt;&lt;img" in out["hostileBadge"]
