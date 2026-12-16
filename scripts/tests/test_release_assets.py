import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "release-assets.py"
SPEC = importlib.util.spec_from_file_location("release_assets", SCRIPT)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)
TAG = "v0.3.22"


class ReleaseAssetsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.artifacts = self.root / "artifacts"
        self.staged = self.root / "staged"
        self.builds = release.expected_builds(TAG)
        for platform, (payloads, portable) in self.builds.items():
            directory = self.artifacts / f"release-{platform}"
            directory.mkdir(parents=True)
            for name in payloads:
                data = name.encode("ascii")
                (directory / name).write_bytes(data)
                if name in portable:
                    checksum = hashlib.sha256(data).hexdigest()
                    (directory / f"{name}.sha256").write_text(f"{checksum}  {name}\n", encoding="ascii")

    def test_complete_matrix_includes_armv7_and_preserves_desktop_names(self):
        self.assertEqual(len(self.builds), 8)
        release.assemble(TAG, self.artifacts, self.staged)
        self.assertIn("MyOwnMesh_0.3.22_x64_en-US.msi", {item.name for item in self.staged.iterdir()})
        self.assertTrue((self.staged / "myownmesh-linux-armv7-musl.tar.gz.sha256").is_file())
        self.assertEqual(len(list(self.staged.iterdir())), 38)

    def test_real_release_still_requires_matching_remote_commit(self):
        with patch.object(release, "verify_version") as version, \
                patch.dict("os.environ", {"GITHUB_SHA": "checkout"}), \
                patch("subprocess.check_output", side_effect=["checkout", f"other refs/tags/{TAG}"]):
            with self.assertRaisesRegex(ValueError, "remote tag"):
                release.verify_tag(TAG)
            version.assert_called_once_with(TAG)

    def test_local_windows_stage_requires_nsis_and_final_release_requires_msi(self):
        platform = "windows-x86_64"
        root = self.root / "bundle"
        root.mkdir()
        exe = root / "MyOwnMesh_0.3.22_x64-setup.exe"
        exe.write_bytes(b"installer")
        with patch.dict("os.environ", {"TAURI_ARTIFACT_PATHS": json.dumps([str(exe)])}):
            with self.assertRaisesRegex(ValueError, "missing.*msi"):
                release.collect_bundles(TAG, platform, root, self.staged)
            release.collect_bundles(TAG, platform, root, self.staged, nsis_only=True)
            self.assertEqual((self.staged / exe.name).read_bytes(), b"installer")
        with patch.dict("os.environ", {"TAURI_ARTIFACT_PATHS": "[]"}):
            with self.assertRaisesRegex(ValueError, "missing.*setup.exe"):
                release.collect_bundles(TAG, platform, root, self.staged, nsis_only=True)
        (self.artifacts / f"release-{platform}" / "MyOwnMesh_0.3.22_x64_en-US.msi").unlink()
        with self.assertRaisesRegex(ValueError, "missing.*msi"):
            release.assemble(TAG, self.artifacts, self.root / "incomplete")

    def test_missing_armv7_build_refuses_release(self):
        directory = self.artifacts / "release-linux-armv7-musl"
        for file in directory.iterdir():
            file.unlink()
        directory.rmdir()
        with self.assertRaisesRegex(ValueError, "missing.*linux-armv7-musl"):
            release.assemble(TAG, self.artifacts, self.staged)

    def test_corrupt_payload_refuses_release(self):
        directory = self.artifacts / "release-linux-armv7-musl"
        (directory / "myownmesh-linux-armv7-musl.tar.gz").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "invalid SHA-256 sidecar"):
            release.assemble(TAG, self.artifacts, self.staged)

    def test_unexpected_installer_refuses_release(self):
        (self.artifacts / "release-windows-x86_64" / "other.msi").write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "unexpected.*other.msi"):
            release.assemble(TAG, self.artifacts, self.staged)

    def test_mac_bundle_retains_published_architecture_suffix(self):
        directory = self.root / "bundle"
        directory.mkdir()
        app = directory / "MyOwnMesh.app"
        app.mkdir()
        dmg = directory / "MyOwnMesh_0.3.22_x64.dmg"
        for file in (dmg, directory / "MyOwnMesh.app.tar.gz"):
            file.write_bytes(b"fixture")
        with patch.dict("os.environ", {"TAURI_ARTIFACT_PATHS": json.dumps(list(map(str, (dmg, app))))}):
            release.collect_bundles(TAG, "macos-x86_64", directory, self.staged)
        payloads, portable = self.builds["macos-x86_64"]
        self.assertEqual({item.name for item in self.staged.iterdir()}, payloads - portable)

    def test_remote_draft_must_match_every_verified_file(self):
        release.assemble(TAG, self.artifacts, self.staged)
        remote = self.root / "remote"
        shutil.copytree(self.staged, remote)
        release.verify_draft(TAG, self.staged, remote)
        installer = remote / "MyOwnMesh_0.3.22_x64_en-US.msi"
        installer.write_bytes(b"changed draft")
        with self.assertRaisesRegex(ValueError, "GitHub draft differs"):
            release.verify_draft(TAG, self.staged, remote)
        installer.unlink()
        with self.assertRaisesRegex(ValueError, "GitHub draft: missing.*msi"):
            release.verify_draft(TAG, self.staged, remote)

    def test_release_tag_must_be_canonical_and_stable(self):
        self.assertEqual(release.release_version(TAG), "0.3.22")
        for tag in ("0.3.22", "v0.03.22", "v0.3.22-rc.1"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.release_version(tag)


if __name__ == "__main__":
    unittest.main()
