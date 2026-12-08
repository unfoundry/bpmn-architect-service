"""
Phase 1 Integration & Unit Tests for BPMN Architect Service:
- SQLAlchemy SQLite persistence & disk-to-DB sync
- Audit log creation & AUDIT_LOGS_RETENTION pruning
- Hybrid IIS-LDAPS authentication & GET /api/identity
- Public/Private diagram visibility & Admin override
- Final locking governance (author_or_admin / admin_only)
- Feature flags (ALLOW_PRIVATE_DIAGRAMS, ALLOW_USER_DELETE, ENABLE_SVG_ENDPOINT)
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

SERVICE_DIR = Path(__file__).resolve().parent.parent
if str(SERVICE_DIR) not in sys.path:
    sys.path.insert(0, str(SERVICE_DIR))

import config
from components import auth as auth_mod
from components.database import AuditLogRecord, db
from components.models import AuthUser
from components.storage import storage
import main


SAMPLE_BPMN = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" '
    'id="Definitions_1" targetNamespace="http://bpmn.io/schema/bpmn">'
    '<bpmn:process id="Process_1" isExecutable="false">'
    '<bpmn:startEvent id="StartEvent_1"/>'
    '</bpmn:process>'
    '</bpmn:definitions>'
)


@pytest.fixture()
def isolated_env(tmp_path, monkeypatch):
    """Provides an isolated storage directory, SQLite DB, and reset config flags."""
    storage_dir = tmp_path / "diagram_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "test_bpmn.db"

    monkeypatch.setattr(config, "STORAGE_PATH", storage_dir)
    monkeypatch.setattr(storage, "storage_path", storage_dir)

    monkeypatch.setattr(config, "BUILD_SYS_TABLES", True)
    monkeypatch.setattr(config, "ENABLE_AUDIT_LOG", True)
    monkeypatch.setattr(config, "AUDIT_LOGS_RETENTION", "30d")
    monkeypatch.setattr(config, "AUDIT_LOGS_RETENTION_DELTA", timedelta(days=30))

    monkeypatch.setattr(config, "AUTH_METHOD", "iis-header")
    monkeypatch.setattr(config, "IIS_HEADER_NAME", "X-Forwarded-User")
    monkeypatch.setattr(config, "STRIP_USERNAME_DOMAIN", False)
    monkeypatch.setattr(config, "IIS_ADMIN_USERS", ["nhs\\admin1", "admin1"])

    monkeypatch.setattr(config, "ALLOW_PRIVATE_DIAGRAMS", True)
    monkeypatch.setattr(config, "DEFAULT_DIAGRAM_VISIBILITY", "public")
    monkeypatch.setattr(config, "ALLOW_FINAL_LOCKING", True)
    monkeypatch.setattr(config, "FINAL_EDIT_POLICY", "author_or_admin")
    monkeypatch.setattr(config, "ALLOW_USER_DELETE", False)
    monkeypatch.setattr(config, "ALLOW_PUBLIC_LIBRARY_SEARCH", True)
    monkeypatch.setattr(config, "ENABLE_SVG_ENDPOINT", True)
    monkeypatch.setattr(config, "ENABLE_SOFT_LOCKS", True)

    auth_mod.clear_ldap_cache()
    db.reconfigure(f"sqlite:///{db_path.as_posix()}")
    db.init_tables()

    test_app = main.build_app("")
    test_app.include_router(main.router, prefix="")

    with TestClient(test_app) as client:
        yield client, storage_dir


def test_identity_endpoint_and_capabilities(isolated_env):
    client, _ = isolated_env
    res = client.get("/api/identity", headers={"X-Forwarded-User": "NHS\\alice"})
    assert res.status_code == 200
    body = res.json()
    assert body["username"] == "NHS\\alice"
    assert body["display_name"] == "alice"
    assert body["role"] == "editor"
    assert body["is_admin"] is False
    assert body["capabilities"]["allow_private_diagrams"] is True
    assert body["capabilities"]["final_edit_policy"] == "author_or_admin"

    admin_res = client.get("/api/identity", headers={"X-Forwarded-User": "NHS\\admin1"})
    assert admin_res.status_code == 200
    assert admin_res.json()["is_admin"] is True


def test_iis_ldap_hybrid_resolution_and_cache(isolated_env, monkeypatch):
    client, _ = isolated_env
    monkeypatch.setattr(config, "AUTH_METHOD", "iis-ldap")
    monkeypatch.setattr(config, "LDAP_SERVER_URL", "ldaps://ad.nhs.local:636")
    monkeypatch.setattr(config, "LDAP_BASE_DN", "DC=nhs,DC=local")
    monkeypatch.setattr(config, "LDAP_BIND_DN", "CN=svc,DC=nhs,DC=local")
    monkeypatch.setattr(config, "LDAP_CACHE_TTL_SEC", 300)

    calls = {"count": 0}

    def fake_lookup(raw_username, password=None, verify_password=True, auth_method="ldap"):
        calls["count"] += 1
        return AuthUser(
            username=raw_username,
            role="admin",
            auth_method=auth_method,
            display_name="Dr. Jane Doe",
            email="jane.doe@nhs.net",
            groups=["cn=bpmn_admins,dc=nhs,dc=local"],
        )

    monkeypatch.setattr(auth_mod, "_lookup_ldap_user", fake_lookup)

    r1 = client.get("/api/identity", headers={"X-Forwarded-User": "NHS\\jdoe"})
    r2 = client.get("/api/identity", headers={"X-Forwarded-User": "NHS\\jdoe"})
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["display_name"] == "Dr. Jane Doe"
    assert r1.json()["is_admin"] is True
    assert calls["count"] == 1  # Cached on second request


def test_visibility_public_private_and_admin_override(isolated_env):
    client, _ = isolated_env
    alice = {"X-Forwarded-User": "NHS\\alice"}
    bob = {"X-Forwarded-User": "NHS\\bob"}
    admin = {"X-Forwarded-User": "NHS\\admin1"}

    # Alice creates one public and one private diagram
    pub = client.post("/api/diagram/new", json={"friendly_name": "Public Flow", "visibility": "public"}, headers=alice)
    priv = client.post("/api/diagram/new", json={"friendly_name": "Private Draft", "visibility": "private"}, headers=alice)
    assert pub.status_code == 200
    assert priv.status_code == 200
    priv_id = priv.json()["id"]

    # Bob searches all diagrams: sees Public Flow, NOT Private Draft
    bob_list = client.get("/api/diagrams", headers=bob).json()
    assert [d["friendly_name"] for d in bob_list] == ["Public Flow"]
    assert client.get(f"/api/diagram/{priv_id}", headers=bob).status_code == 403

    # Admin sees both and can make Alice's private diagram public
    admin_list = client.get("/api/diagrams", headers=admin).json()
    assert len(admin_list) == 2
    toggle = client.post(f"/api/diagram/{priv_id}/metadata", json={"visibility": "public"}, headers=admin)
    assert toggle.status_code == 200

    # Now Bob can see it via global search
    bob_search = client.get("/api/diagrams?q=Private", headers=bob).json()
    assert len(bob_search) == 1


def test_final_locking_and_feature_flags(isolated_env, monkeypatch):
    client, _ = isolated_env
    alice = {"X-Forwarded-User": "NHS\\alice"}
    bob = {"X-Forwarded-User": "NHS\\bob"}
    admin = {"X-Forwarded-User": "NHS\\admin1"}

    created = client.post("/api/diagram/new", json={"friendly_name": "Clinical SOP"}, headers=alice).json()
    did = created["id"]

    # Alice marks diagram as Final
    res_final = client.post(f"/api/diagram/{did}/metadata", json={"is_final": True}, headers=alice)
    assert res_final.status_code == 200
    assert res_final.json()["metadata"]["is_final"] is True

    # Bob cannot save or acquire lock on a Final diagram
    assert client.post(f"/api/diagram/{did}/save", json={"bpmn_xml": SAMPLE_BPMN}, headers=bob).status_code == 403
    assert client.post(f"/api/diagram/{did}/lock", json={"action": "acquire"}, headers=bob).status_code == 403

    # Alice (author) and Admin CAN save (once lock is released)
    assert client.post(f"/api/diagram/{did}/save", json={"bpmn_xml": SAMPLE_BPMN}, headers=alice).status_code == 200
    assert client.post(f"/api/diagram/{did}/lock", json={"action": "release"}, headers=alice).status_code == 200
    assert client.post(f"/api/diagram/{did}/save", json={"bpmn_xml": SAMPLE_BPMN}, headers=admin).status_code == 200

    # Non-admin cannot delete when ALLOW_USER_DELETE=false
    assert client.post(f"/api/diagram/{did}/delete", headers=alice).status_code == 403
    assert client.post(f"/api/diagram/{did}/delete", headers=admin).status_code == 200

    # SVG endpoint toggle
    monkeypatch.setattr(config, "ENABLE_SVG_ENDPOINT", False)
    assert client.get(f"/api/diagram/{did}/svg").status_code == 404


def test_audit_log_and_retention_pruning(isolated_env):
    client, _ = isolated_env
    alice = {"X-Forwarded-User": "NHS\\alice"}
    admin = {"X-Forwarded-User": "NHS\\admin1"}

    client.post("/api/diagram/new", json={"friendly_name": "Audit Test"}, headers=alice)

    # Insert an expired audit row (45 days old)
    old_ts = datetime.now(timezone.utc) - timedelta(days=45)
    with db.session_factory() as session:
        session.add(AuditLogRecord(timestamp=old_ts, actor="old_user", action="OLD_ACTION", details="expired"))
        session.commit()

    pruned = db.prune_audit_logs()
    assert pruned == 1

    logs = client.get("/api/admin/audit-logs", headers=admin).json()
    assert any(entry["action"] == "CREATE_DIAGRAM" for entry in logs)
    assert not any(entry["action"] == "OLD_ACTION" for entry in logs)

    # Verify /admin HTML renders the Audit Logs table
    admin_html = client.get("/admin", headers=admin)
    assert admin_html.status_code == 200
    assert "Governance &amp; Activity Audit Logs" in admin_html.text
    assert "CREATE_DIAGRAM" in admin_html.text


def test_virtual_folders_and_visibility(isolated_env):
    client, _ = isolated_env
    alice = {"X-Forwarded-User": "NHS\\alice"}
    bob = {"X-Forwarded-User": "NHS\\bob"}
    admin = {"X-Forwarded-User": "NHS\\admin1"}

    client.post("/api/diagram/new", json={"friendly_name": "Triage", "folder_path": "/Clinical/Emergency/"}, headers=alice)
    client.post("/api/diagram/new", json={"friendly_name": "Ward Flow", "folder_path": "Clinical\\Inpatient"}, headers=alice)
    client.post("/api/diagram/new", json={"friendly_name": "HR Secret", "folder_path": "/HR/Confidential", "visibility": "private"}, headers=alice)

    # Bob sees /Clinical/* folders, NOT /HR/Confidential
    bob_folders = client.get("/api/folders", headers=bob).json()
    assert [f["path"] for f in bob_folders] == ["/Clinical/Emergency", "/Clinical/Inpatient"]

    # Recursive query on /Clinical returns 2 diagrams
    rec = client.get("/api/diagrams?folder=/Clinical&recursive=true", headers=bob).json()
    assert len(rec) == 2

    # Exact query on /Clinical returns 0 diagrams
    exact = client.get("/api/diagrams?folder=/Clinical&recursive=false", headers=bob).json()
    assert len(exact) == 0

    # Admin renames /Clinical -> /TrustClinical
    ren = client.post("/api/folders/rename", json={"old_path": "/Clinical", "new_path": "/TrustClinical"}, headers=admin)
    assert ren.status_code == 200
    assert ren.json()["updated_count"] == 2

    rec_after = client.get("/api/diagrams?folder=/TrustClinical&recursive=true", headers=bob).json()
    assert len(rec_after) == 2

    # Test VIRTUAL_FOLDERS=scope default behavior when recursive is omitted
    from pytest import MonkeyPatch
    mp = MonkeyPatch()
    mp.setattr(config, "VIRTUAL_FOLDERS", "scope")
    try:
        scope_parent = client.get("/api/diagrams?folder=/TrustClinical", headers=bob).json()
        assert len(scope_parent) == 0
        scope_exact = client.get("/api/diagrams?folder=/TrustClinical/Emergency", headers=bob).json()
        assert len(scope_exact) == 1
    finally:
        mp.undo()


def test_hidden_bang_folders(isolated_env):
    client, _ = isolated_env
    alice = {"X-Forwarded-User": "NHS\\alice"}
    bob = {"X-Forwarded-User": "NHS\\bob"}

    client.post("/api/diagram/new", json={"friendly_name": "Normal Flow", "folder_path": "/Clinical"}, headers=alice)
    client.post("/api/diagram/new", json={"friendly_name": "Hidden Flow", "folder_path": "/!sandbox"}, headers=alice)
    client.post("/api/diagram/new", json={"friendly_name": "Nested Hidden", "folder_path": "/Clinical/!internal"}, headers=alice)

    # Hidden folders do not appear in /api/folders or normal /api/diagrams listings
    folders = client.get("/api/folders", headers=bob).json()
    assert [f["path"] for f in folders] == ["/Clinical"]

    normal_list = client.get("/api/diagrams", headers=bob).json()
    assert [d["friendly_name"] for d in normal_list] == ["Normal Flow"]

    clinical_list = client.get("/api/diagrams?folder=/Clinical&recursive=true", headers=bob).json()
    assert [d["friendly_name"] for d in clinical_list] == ["Normal Flow"]

    # Direct URL access to /!sandbox or /Clinical/!internal returns the hidden diagrams
    hidden_root = client.get("/api/diagrams?folder=/!sandbox", headers=bob).json()
    assert [d["friendly_name"] for d in hidden_root] == ["Hidden Flow"]

    hidden_nested = client.get("/api/diagrams?folder=/Clinical/!internal", headers=bob).json()
    assert [d["friendly_name"] for d in hidden_nested] == ["Nested Hidden"]


def test_diagram_versioning_and_master_key_fallback(isolated_env, monkeypatch):
    client, storage_dir = isolated_env
    alice = {"X-Forwarded-User": "NHS\\alice"}
    bob = {"X-Forwarded-User": "NHS\\bob"}

    created = client.post("/api/diagram/new", json={"friendly_name": "Versioned SOP"}, headers=alice).json()
    did = created["id"]

    # Verify per-ID folder layout on disk
    assert (storage_dir / did / "diagram.bpmn").exists()
    assert (storage_dir / did / "metadata.json").exists()

    # Non-author cannot publish a version
    assert client.post(f"/api/diagram/{did}/publish", json={"version": "1.0"}, headers=bob).status_code == 403

    # Author publishes v1.0
    pub = client.post(f"/api/diagram/{did}/publish", json={"version": "1.0", "notes": "Initial clinical release"}, headers=alice)
    assert pub.status_code == 200
    assert pub.json()["version"] == "1.0"
    assert (storage_dir / did / "versions" / "1.0.bpmn").exists()

    # Retrieve frozen @1.0 and @latest metadata + XML
    snap = client.get(f"/api/diagram/{did}@1.0", headers=bob)
    assert snap.status_code == 200
    assert snap.json()["active_version"] == "1.0"
    assert snap.json()["latest_version"] == "1.0"
    assert len(snap.json()["versions"]) == 1

    xml_v1 = client.get(f"/api/diagram/{did}@1.0/xml")
    assert xml_v1.status_code == 200
    assert "StartEvent_1" in xml_v1.text

    # ALLOW_MASTER_KEY_FALLBACK=false rejects master key in iis-header/iis-ldap mode
    monkeypatch.setattr(config, "MASTER_KEY", "secret-fallback")
    monkeypatch.setattr(config, "ALLOW_MASTER_KEY_FALLBACK", False)
    assert client.get("/api/identity", headers={"X-Master-Key": "secret-fallback"}).status_code == 401

    monkeypatch.setattr(config, "ALLOW_MASTER_KEY_FALLBACK", True)
    ok = client.get("/api/identity", headers={"X-Master-Key": "secret-fallback"})
    assert ok.status_code == 200
    assert ok.json()["is_admin"] is True


def test_service_root_path_prefix_exclusivity(isolated_env):
    prefixed_app = main.build_app("/bpmn")
    prefixed_app.include_router(main.router, prefix="/bpmn")

    with TestClient(prefixed_app) as pclient:
        # Root paths must 404 when SERVICE_ROOT_PATH=/bpmn
        assert pclient.get("/admin").status_code == 404
        assert pclient.get("/health").status_code == 404

        # Prefixed paths must succeed
        assert pclient.get("/bpmn/health").status_code == 200
        assert pclient.get("/bpmn/admin", headers={"X-Forwarded-User": "NHS\\admin1"}).status_code == 200
        assert pclient.get("/bpmn/api/identity", headers={"X-Forwarded-User": "NHS\\alice"}).status_code == 200


def test_strip_username_domain_flag(isolated_env, monkeypatch):
    client, _ = isolated_env
    monkeypatch.setattr(config, "STRIP_USERNAME_DOMAIN", True)
    res = client.get("/api/identity", headers={"X-Forwarded-User": "CHRISTIE\\elvis.tony"})
    assert res.status_code == 200
    assert res.json()["username"] == "elvis.tony"
