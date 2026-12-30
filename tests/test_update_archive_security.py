"""自更新 ZIP 安全解压回归测试。

运行：python -m unittest discover -s tests -v
只从 aiproxy.py 的 AST 取出纯函数，避免导入主程序时初始化代理服务或修改用户配置。
"""
import ast
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1] / "aiproxy.py"
_TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
_FUNCTIONS = [n for n in _TREE.body if isinstance(n, ast.FunctionDef)
              and n.name in ("_safe_extract_zip", "_rollback_update")]
_MODULE = ast.Module(body=_FUNCTIONS, type_ignores=[])
ast.fix_missing_locations(_MODULE)
_NAMESPACE = {"os": os, "shutil": shutil, "UPDATE_FILES": ("app.py",),
              "UPDATE_DIRS": (), "ROOT": ""}
exec(compile(_MODULE, str(SOURCE), "exec"), _NAMESPACE)
safe_extract = _NAMESPACE["_safe_extract_zip"]
rollback_update = _NAMESPACE["_rollback_update"]


class FakeZipInfo:
    def __init__(self, filename, file_size):
        self.filename = filename
        self.file_size = file_size
        self.external_attr = 0

    def is_dir(self):
        return False


class FakeZip:
    def __init__(self, infos):
        self.infos = infos

    def infolist(self):
        return self.infos

    def open(self, *_args):
        raise AssertionError("资源限制应在读取文件内容前触发")


class FakeZipWithPayload(FakeZip):
    def __init__(self, info, payload):
        super().__init__([info])
        self.payload = payload

    def open(self, *_args):
        return io.BytesIO(self.payload)


class SafeExtractZipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "out"
        self.root.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def make_zip(self, entries):
        archive = Path(self.temp.name) / "test.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            for name, data in entries:
                zf.writestr(name, data)
        return zipfile.ZipFile(archive)

    def test_extracts_valid_nested_files(self):
        with self.make_zip([("web/index.html", "中文界面"), ("tools/check.py", "pass")]) as zf:
            safe_extract(zf, str(self.root))
        self.assertEqual((self.root / "web/index.html").read_text(encoding="utf-8"), "中文界面")
        self.assertTrue((self.root / "tools/check.py").is_file())

    def test_rejects_parent_traversal(self):
        outside = Path(self.temp.name) / "escape.txt"
        with self.make_zip([("../escape.txt", "bad")]) as zf:
            with self.assertRaises(ValueError):
                safe_extract(zf, str(self.root))
        self.assertFalse(outside.exists())

    def test_rejects_windows_backslash_traversal(self):
        with self.make_zip([("..\\escape.txt", "bad")]) as zf:
            with self.assertRaises(ValueError):
                safe_extract(zf, str(self.root))

    def test_rejects_absolute_and_drive_paths(self):
        for name in ("/tmp/escape.txt", "C:/Windows/escape.txt", "C:escape.txt"):
            with self.subTest(name=name):
                with self.make_zip([(name, "bad")]) as zf:
                    with self.assertRaises(ValueError):
                        safe_extract(zf, str(self.root))

    def test_rejects_alternate_data_stream_paths(self):
        with self.make_zip([("file.txt:payload", "bad")]) as zf:
            with self.assertRaises(ValueError):
                safe_extract(zf, str(self.root))

    def test_rejects_symlinks(self):
        archive = Path(self.temp.name) / "symlink.zip"
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (0o120777 << 16)
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr(info, "../outside")
        with zipfile.ZipFile(archive) as zf:
            with self.assertRaises(ValueError):
                safe_extract(zf, str(self.root))


    def test_rejects_too_many_entries(self):
        zf = FakeZip([FakeZipInfo("a", 0), FakeZipInfo("b", 0)])
        with self.assertRaises(ValueError):
            safe_extract(zf, str(self.root), max_files=1)

    def test_rejects_single_file_size_limit(self):
        zf = FakeZip([FakeZipInfo("large.bin", 11)])
        with self.assertRaises(ValueError):
            safe_extract(zf, str(self.root), max_file_size=10)

    def test_rejects_total_uncompressed_size_limit(self):
        zf = FakeZip([FakeZipInfo("a.bin", 6), FakeZipInfo("b.bin", 6)])
        with self.assertRaises(ValueError):
            safe_extract(zf, str(self.root), max_total_size=10)


    def test_enforces_limit_against_actual_stream_not_only_zip_metadata(self):
        info = FakeZipInfo("lying-size.bin", 1)
        zf = FakeZipWithPayload(info, b"x" * 32)
        with self.assertRaises(ValueError):
            safe_extract(zf, str(self.root), max_file_size=10)

    def test_rollback_restores_previous_file(self):
        backup = Path(self.temp.name) / "backup"
        backup.mkdir()
        (backup / "app.py").write_text("old", encoding="utf-8")
        (self.root / "app.py").write_text("new", encoding="utf-8")
        _NAMESPACE["ROOT"] = str(self.root)
        self.assertTrue(rollback_update(str(backup)))
        self.assertEqual((self.root / "app.py").read_text(encoding="utf-8"), "old")

    def test_rollback_reports_restore_failure(self):
        backup = Path(self.temp.name) / "backup"
        backup.mkdir()
        (backup / "app.py").write_text("old", encoding="utf-8")
        _NAMESPACE["ROOT"] = str(self.root)
        with mock.patch("shutil.copy2", side_effect=PermissionError("locked")):
            self.assertFalse(rollback_update(str(backup)))



if __name__ == "__main__":
    unittest.main()
