"""Scenarios C, D, E, F: VIEW vs DOWNLOAD, Immediate Revocation, and Owner-Only Control."""

from tests.conftest import login_api, register_and_login_api

SAMPLE_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF\n"


def _setup_owner_and_doc(client):
    owner = register_and_login_api(client, "Alice Owner", "alice@example.com")
    up = client.post(
        "/api/documents",
        data={"title": "M&A Term Sheet", "csrf_token": owner["csrf_token"]},
        files={"file": ("term_sheet.pdf", SAMPLE_PDF, "application/pdf")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]
    return owner, doc_id


def test_view_vs_download_and_immediate_revocation(client):
    owner, doc_id = _setup_owner_and_doc(client)
    register_and_login_api(client, "Bob Viewer", "bob@example.com")
    register_and_login_api(client, "Carol Downloader", "carol@example.com")

    # Owner shares VIEW with Bob and DOWNLOAD with Carol
    owner_login = login_api(client, "alice@example.com")
    owner_csrf = owner_login["csrf_token"]

    s_bob = client.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "bob@example.com", "permission": "VIEW"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert s_bob.status_code == 201
    bob_share_id = s_bob.json()["id"]

    s_carol = client.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "carol@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert s_carol.status_code == 201
    carol_share_id = s_carol.json()["id"]

    # Scenario C: Bob (VIEW) can view, CANNOT download (G3)
    login_api(client, "bob@example.com")
    assert client.get(f"/api/documents/{doc_id}").status_code == 200
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/documents/{doc_id}/content").status_code == 200
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert client.get(f"/documents/{doc_id}/download").status_code == 403

    # Scenario D: Carol (DOWNLOAD) can view AND download (G3)
    login_api(client, "carol@example.com")
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 200

    # Downgrading Carol from DOWNLOAD to VIEW takes effect immediately
    owner_login = login_api(client, "alice@example.com")
    downgrade = client.patch(
        f"/api/documents/{doc_id}/shares/{carol_share_id}",
        json={"permission": "VIEW"},
        headers={"X-CSRF-Token": owner_login["csrf_token"]},
    )
    assert downgrade.status_code == 200
    login_api(client, "carol@example.com")
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Scenario E: Owner revokes Bob; old document ID & links immediately fail (G2)
    owner_login = login_api(client, "alice@example.com")
    revoke = client.post(
        f"/api/documents/{doc_id}/shares/{bob_share_id}/revoke",
        headers={"X-CSRF-Token": owner_login["csrf_token"]},
    )
    assert revoke.status_code == 200

    login_api(client, "bob@example.com")
    assert client.get(f"/api/documents/{doc_id}").status_code == 403
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert client.get(f"/documents/{doc_id}/content").status_code == 403
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 403


def test_non_owner_cannot_share_modify_revoke_or_delete(client):
    owner, doc_id = _setup_owner_and_doc(client)
    register_and_login_api(client, "Shared User", "shared@example.com")
    register_and_login_api(client, "Third User", "third@example.com")

    owner_login = login_api(client, "alice@example.com")
    share = client.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "shared@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRF-Token": owner_login["csrf_token"]},
    )
    assert share.status_code == 201
    share_id = share.json()["id"]

    # Scenario F: Even a DOWNLOAD recipient cannot share, change permissions, revoke, or delete (G4)
    shared_login = login_api(client, "shared@example.com")
    shared_csrf = shared_login["csrf_token"]

    assert (
        client.post(
            f"/api/documents/{doc_id}/shares",
            json={"recipient_email": "third@example.com", "permission": "VIEW"},
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/documents/{doc_id}/shares/{share_id}",
            json={"permission": "VIEW"},
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/documents/{doc_id}/shares/{share_id}/revoke",
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/documents/{doc_id}",
            headers={"X-CSRF-Token": shared_csrf},
        ).status_code
        == 403
    )

    # Third party also blocked from all management operations
    third_login = login_api(client, "third@example.com")
    third_csrf = third_login["csrf_token"]
    assert (
        client.delete(
            f"/api/documents/{doc_id}",
            headers={"X-CSRF-Token": third_csrf},
        ).status_code
        == 403
    )

    # Owner CAN delete their document
    owner_login2 = login_api(client, "alice@example.com")
    deleted = client.delete(
        f"/api/documents/{doc_id}",
        headers={"X-CSRF-Token": owner_login2["csrf_token"]},
    )
    assert deleted.status_code == 200
    assert client.get(f"/api/documents/{doc_id}").status_code == 404
