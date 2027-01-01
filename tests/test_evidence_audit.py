"""证据体检：记录、明文、密文三者对齐。

线上踩过的坑：开了「上传后删明文」之后，`row.path` 指向的文件本来就不存在，
密文在 `data/vault/blobs/xx/<sha>.ssv`。只按 path 判断，会把 1.7 万条正常
证据全报成丢失——排查时一度以为 2.3 万条只剩 142 个文件。
"""

from __future__ import annotations

import base64
import os

import pytest
from sqlalchemy import func, select


@pytest.fixture
def vaulted(fresh_db, monkeypatch):
    """启用密文仓：dir 后端 + 上传后删明文。"""
    import silver_sentinel.vault as vault_mod
    from silver_sentinel.config import settings

    monkeypatch.setattr(vault_mod, "_vault", None)
    monkeypatch.setattr(settings, "vault_enabled", True)
    monkeypatch.setattr(settings, "vault_backend", "dir")
    monkeypatch.setattr(settings, "vault_key", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setattr(settings, "vault_node_id", "node-test")
    monkeypatch.setattr(settings, "vault_remove_plaintext", True)
    monkeypatch.setattr(settings, "vault_target", str(fresh_db / "remote"))
    yield settings
    monkeypatch.setattr(vault_mod, "_vault", None)


def _asset(session, value="demo-huimin.cc"):
    from silver_sentinel.models import Asset

    asset = Asset(kind="domain", value=value, normalized=value, tier="candidate")
    session.add(asset)
    session.flush()
    return asset


def test_same_content_is_stored_once(fresh_db):
    """同一资产、同一类证据、内容一样：文件只存一份，行也只有一行。

    周期性取证时，一个挂 Cloudflare 的站每轮都落一份一模一样的拦截页截图。
    线上 2.3 万条证据里有 4100 条是这种重复。重新取证是常态，重复记账不是。
    """
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append
    from silver_sentinel.models import Evidence

    with session_scope() as session:
        asset = _asset(session)
        first = append(session, asset.id, "page_html", b"<html>same</html>", extension=".html")
        second = append(session, asset.id, "page_html", b"<html>same</html>", extension=".html")
        assert first.id == second.id

    with session_scope() as session:
        assert session.scalar(select(func.count(Evidence.id))) == 1


def test_changed_content_adds_a_row(fresh_db):
    """内容变了必须新记一条——否则变更历史就断了。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append
    from silver_sentinel.models import Evidence

    with session_scope() as session:
        asset = _asset(session)
        append(session, asset.id, "page_html", b"<html>v1</html>", extension=".html")
        append(session, asset.id, "page_html", b"<html>v2</html>", extension=".html")

    with session_scope() as session:
        assert session.scalar(select(func.count(Evidence.id))) == 2


def test_dedupe_is_per_asset(fresh_db):
    """两个站共用同一张 WAF 拦截图：文件一份，但每条资产都要有记录。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append
    from silver_sentinel.models import Evidence

    with session_scope() as session:
        a = _asset(session, "a.cn")
        b = _asset(session, "b.cn")
        append(session, a.id, "screenshot", b"PNG-SAME", extension=".png")
        append(session, b.id, "screenshot", b"PNG-SAME", extension=".png")

    with session_scope() as session:
        assert session.scalar(select(func.count(Evidence.id))) == 2


def test_redaction_marks_vault_and_stays_readable(fresh_db, vaulted):
    """删明文之后：storage 变 vault，文件不在证据目录，但内容仍读得出。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, path_of, read_bytes, read_status
    from silver_sentinel.models import Evidence
    from silver_sentinel.vault import Vault

    with session_scope() as session:
        asset = _asset(session)
        row = append(session, asset.id, "page_html", b"<html>secret</html>", extension=".html")
        ev_id, plain_path = row.id, path_of(row)

    assert plain_path.is_file()
    assert Vault().push()["pushed"] == 1

    with session_scope() as session:
        row = session.get(Evidence, ev_id)
        assert row.storage == "vault"
        assert not path_of(row).exists()
        assert read_bytes(row) == b"<html>secret</html>"
        assert read_status(row) == "vault"


def test_audit_reports_no_loss_after_redaction(fresh_db, vaulted):
    """这正是线上误判的场景：明文全被删了，但一条都没丢。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, audit
    from silver_sentinel.vault import Vault

    with session_scope() as session:
        asset = _asset(session)
        for i in range(5):
            append(session, asset.id, "page_text", f"text {i}".encode(), extension=".txt")
    Vault().push()

    out = audit()
    assert out["total"] == 5
    assert out["vault"] == 5
    assert out["plain"] == 0
    assert out["missing"] == 0
    assert out["missing_ids"] == []
    assert out["orphan_blobs"] == 0


def test_audit_finds_real_loss(fresh_db, vaulted):
    """密文被外力删掉才算真丢失，要报出来，不能静默。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, audit
    from silver_sentinel.vault import Vault, blob_path

    with session_scope() as session:
        asset = _asset(session)
        row = append(session, asset.id, "page_text", b"gone", extension=".txt")
        sha = row.sha256
    Vault().push()
    blob_path(sha).unlink()

    out = audit()
    assert out["missing"] == 1
    assert out["missing_ids"]


def test_repair_backfills_storage_column(fresh_db, vaulted):
    """老库的 storage 是空串：修复后要能正确归类，且不动文件。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, repair
    from silver_sentinel.models import Evidence
    from silver_sentinel.vault import Vault

    with session_scope() as session:
        asset = _asset(session)
        keep = append(session, asset.id, "page_html", b"<html>a</html>", extension=".html")
        sealed = append(session, asset.id, "page_text", b"plain text", extension=".txt")
        keep_id, sealed_id = keep.id, sealed.id
    Vault().push()

    with session_scope() as session:
        for row in session.scalars(select(Evidence)).all():
            row.storage = ""  # 模拟迁移前的空值

    out = repair(fix=True)
    assert out["fixed"]["to_vault"] >= 1

    with session_scope() as session:
        assert session.get(Evidence, sealed_id).storage == "vault"
        assert session.get(Evidence, keep_id).storage == "vault"


def test_gc_removes_orphan_blobs(fresh_db, vaulted):
    """没有记录引用的密文只是占盘，删掉不影响任何可读性。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, gc_orphans
    from silver_sentinel.vault import Vault, blob_path

    with session_scope() as session:
        asset = _asset(session)
        row = append(session, asset.id, "page_text", b"kept", extension=".txt")
        kept = row.sha256
    Vault().push()

    orphan = blob_path("f" * 64)
    orphan.parent.mkdir(parents=True, exist_ok=True)
    orphan.write_bytes(b"junk")

    dry = gc_orphans(dry_run=True)
    assert dry["removed"] == 1
    assert orphan.exists(), "dry-run 不能删东西"

    real = gc_orphans(dry_run=False)
    assert real["removed"] == 1
    assert not orphan.exists()
    assert blob_path(kept).exists()


def test_push_skips_copy_when_target_is_same_disk(fresh_db, vaulted, monkeypatch):
    """「远端」和本地同盘时，push 不该再写一份。

    线上就是这种配置：data/ 与 vault-store/ 都在 /dev/vda1，1.6G 密文
    被完整复制成 3.3G，磁盘长期 92%。同盘双份不是备份。
    """
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append
    from silver_sentinel.vault import Vault, blob_path

    monkeypatch.setattr(vaulted, "vault_skip_same_device_copy", True)
    with session_scope() as session:
        asset = _asset(session)
        row = append(session, asset.id, "page_text", b"only-once", extension=".txt")
        sha = row.sha256

    out = Vault().push()
    assert out["pushed"] == 1
    assert out["bytes"] == 0, "同盘复制不该产生任何上传字节"
    assert blob_path(sha).is_file()
    remote = vaulted.data_dir / "remote" / "blobs" / sha[:2] / f"{sha}.ssv"
    assert not remote.exists()


def test_dedupe_remote_removes_duplicate_copy(fresh_db, vaulted):
    """重复副本可回收，但本地那份必须还在。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append
    from silver_sentinel.vault import Vault, blob_path

    with session_scope() as session:
        asset = _asset(session)
        row = append(session, asset.id, "page_text", b"duplicated", extension=".txt")
        sha = row.sha256

    vault = Vault()
    vault.push()  # 默认配置：写一份到「远端」
    remote = vaulted.data_dir / "remote" / "blobs" / sha[:2] / f"{sha}.ssv"
    assert remote.is_file()

    dry = vault.dedupe_remote(dry_run=True)
    assert dry["removed"] == 1
    assert remote.is_file(), "dry-run 不能删"

    real = vault.dedupe_remote(dry_run=False)
    assert real["removed"] == 1
    assert not remote.exists()
    assert blob_path(sha).is_file(), "本地那份不能被顺手删掉"


def test_shared_file_survives_soft_delete_of_one_asset(fresh_db):
    """跨资产共享同一内容文件时，删其一不能把另一家的证据文件移走。"""
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, audit, path_of, read_bytes, soft_delete
    from silver_sentinel.models import Evidence

    with session_scope() as s:
        a = _asset(s, "a.cn")
        b = _asset(s, "b.cn")
        ra = append(s, a.id, "screenshot", b"SHARED-WAF", extension=".png")
        rb = append(s, b.id, "screenshot", b"SHARED-WAF", extension=".png")
        aa, ab, shared = ra.id, rb.id, path_of(ra)
    assert shared == path_of(rb)

    with session_scope() as s:
        out = soft_delete(s, aa, by="test", reason="a 失效")
        assert out["shared"] is True
        assert out["remaining_refs"] == 1
    assert shared.is_file(), "仍有活跃引用，文件不能移走"
    with session_scope() as s:
        assert read_bytes(s.get(Evidence, ab)) == b"SHARED-WAF"
    assert audit(with_blobs=False)["missing"] == 0

    with session_scope() as s:
        out = soft_delete(s, ab, by="test", reason="b 失效")
        assert out["shared"] is False
    assert not shared.exists(), "最后一个引用删除后，文件才进回收站"
    assert (settings_trash(fresh_db) / shared.name).is_file()


def settings_trash(data_dir):
    return data_dir / "trash"


def test_file_move_only_after_successful_commit(fresh_db, monkeypatch):
    """事务回滚时不能先把文件移走，否则数据库与文件脱节。"""
    import silver_sentinel.db as db_mod
    from silver_sentinel.db import session_scope
    from silver_sentinel.evidence import append, path_of, soft_delete

    with session_scope() as s:
        asset = _asset(s, "rollback.cn")
        row = append(s, asset.id, "page_text", b"keep-me", extension=".txt")
        eid, path = row.id, path_of(row)

    orig_commit = db_mod.session_scope
    from contextlib import contextmanager

    @contextmanager
    def failing_scope():
        with orig_commit() as s:
            yield s
            raise RuntimeError("模拟提交失败")

    monkeypatch.setattr("silver_sentinel.evidence.session_scope", failing_scope)
    try:
        with failing_scope() as s:
            soft_delete(s, eid, by="test")
    except RuntimeError:
        pass
    assert path.is_file(), "事务失败回滚后文件必须原样保留"


def test_purge_trash_uses_moved_at_not_mtime(fresh_db):
    """老文件的原始 mtime 不能决定回收站保留期，按移入时间算。"""
    import time as _time

    from silver_sentinel.evidence import _mark_trash_moved, purge_trash, trash_dir

    d = trash_dir()
    fresh = d / "fresh.png"
    fresh.write_bytes(b"new")
    old = d / "old.png"
    old.write_bytes(b"old")
    old_mtime = _time.time() - 30 * 86400
    os.utime(old, (old_mtime, old_mtime))
    _mark_trash_moved(fresh)
    (d / ".old.png.moved").write_text(str(_time.time() - 30 * 86400), encoding="ascii")

    out = purge_trash(older_than_days=7)
    assert out["removed"] == 1
    assert fresh.is_file(), "刚移入回收站的老文件不能被立刻物理删除"
    assert not old.exists()
    assert not (d / ".old.png.moved").exists()
    assert (d / ".fresh.png.moved").is_file(), "未清理的文件应保留移入时间标记"
    fresh.unlink()


def test_reconcile_missing_restores_trash_and_tombstones_lost(fresh_db):
    """存量缺失证据：trash 里有原文件的还原，彻底丢失的补 tombstone。"""
    from silver_sentinel.db import session_scope, verify_chain
    from silver_sentinel.evidence import append, audit, path_of, reconcile_missing, trash_dir
    from silver_sentinel.models import Evidence

    with session_scope() as s:
        a = _asset(s, "restore.cn")
        b = _asset(s, "lost.cn")
        ra = append(s, a.id, "screenshot", b"IN-TRASH", extension=".png")
        rb = append(s, b.id, "screenshot", b"GONE-FOREVER", extension=".png")
        pa, pb = path_of(ra), path_of(rb)

    import shutil

    shutil.move(str(pa), str(trash_dir() / pa.name))
    pb.unlink()

    dry = reconcile_missing(apply=False)
    assert dry["missing_rows"] == 2
    assert dry["restorable_rows"] == 1
    assert dry["tombstone_candidates"] == 1

    out = reconcile_missing(apply=True)
    assert out["restored_rows"] == 1
    assert out["tombstoned_rows"] == 1
    assert pa.is_file(), "回收站里的真实文件应被还原"
    assert audit(with_blobs=False)["missing"] == 0
    with session_scope() as s:
        assert s.get(Evidence, rb.id).deleted_at is not None
        assert "历史共享证据文件" in (s.get(Evidence, rb.id).delete_reason or "")
        assert verify_chain(s)["ok"]
