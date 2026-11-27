"""Regressions for the combined ARM/container and SSH changes."""

import io
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch
from zipfile import ZIP_DEFLATED, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "credential-retrieval"))

import core
import decrypt
import retrieve


def thin(cpu, subtype=0, cryptid=1, is64=None):
    if is64 is None:
        is64 = cpu != core.ARM32
    header = struct.pack(
        "<IiiIIII",
        0xFEEDFACF if is64 else 0xFEEDFACE,
        cpu,
        subtype,
        2,
        1,
        24 if is64 else 20,
        0,
    )
    if is64:
        header += bytes(4)
    command = struct.pack(
        "<IIIII",
        0x2C if is64 else 0x21,
        24 if is64 else 20,
        4096,
        4096,
        cryptid,
    ) + (bytes(4) if is64 else b"")
    return (header + command).ljust(8192, b"\0")


class MachoTests(unittest.TestCase):
    def test_arm64_32_with_32_bit_macho_header(self):
        (info,) = core.arm_encryption_infos(thin(core.ARM64_32, is64=False))
        self.assertEqual(info.cpu, core.ARM64_32)

    def test_thin_architectures_and_decrypted_slices(self):
        for cpu in (core.ARM32, core.ARM64, core.ARM64_32):
            with self.subTest(cpu=cpu):
                (info,) = core.arm_encryption_infos(thin(cpu))
                self.assertEqual(
                    (info.cpu, info.cryptoff, info.cryptsize), (cpu, 4096, 4096)
                )
                self.assertEqual(core.arm_encryption_infos(thin(cpu, cryptid=0)), [])

    def test_fat32_and_fat64_with_two_encrypted_slices(self):
        for fat64 in (False, True):
            with self.subTest(fat64=fat64):
                table = struct.pack(">II", 0xCAFEBABF if fat64 else 0xCAFEBABE, 2)
                for cpu, subtype, offset in (
                    (core.ARM32, 9, 4096),
                    (core.ARM64, 0, 12288),
                ):
                    table += (
                        struct.pack(">iiQQII", cpu, subtype, offset, 8192, 12, 0)
                        if fat64
                        else struct.pack(">iiIII", cpu, subtype, offset, 8192, 12)
                    )
                source = (
                    table.ljust(4096, b"\0") + thin(core.ARM32, 9) + thin(core.ARM64)
                )
                infos = core.arm_encryption_infos(source)
                self.assertEqual(
                    [(i.cpu, i.base) for i in infos],
                    [(core.ARM32, 4096), (core.ARM64, 12288)],
                )

    def test_slice_bounds_do_not_read_into_adjacent_data(self):
        for size in (20, 28):
            with self.subTest(size=size), self.assertRaises(ValueError):
                core._arm_slice_info(thin(core.ARM64), 0, size)

    def test_short_64_bit_encryption_command_is_rejected(self):
        source = bytearray(thin(core.ARM64))
        struct.pack_into("<I", source, 20, 20)
        struct.pack_into("<I", source, 36, 20)
        with self.assertRaisesRegex(ValueError, "short encryption"):
            core.arm_encryption_infos(source)


class ContainerTests(unittest.TestCase):
    def test_all_supf_format_tags_for_both_versions(self):
        for version in (3, 5):
            header_size = 32 if version == 3 else 12
            for tag in (
                b"319",
                b"322",
                b"325",
                b"328",
                b"405",
                b"500",
                b"502",
                b"504",
                b"507",
                b"510",
                b"611",
                b"612",
            ):
                with self.subTest(version=version, tag=tag):
                    container = bytes([version]) + tag + bytes(4) + struct.pack(">I", 1)
                    container += struct.pack(">Iii", header_size + 32, core.ARM32, 9)
                    container += (
                        bytes(header_size - 12) + struct.pack(">I", 1) + bytes(32)
                    )
                    self.assertEqual(
                        core.arm_supf_record_offset(container, 1, core.ARM32, 9),
                        16 + header_size,
                    )
                    with self.assertRaises(ValueError):
                        core.arm_supf_record_offset(container, 1, core.ARM64, 0)

    def test_supp_keys_use_absolute_file_pages(self):
        for version, header_end in ((1, 28), (4, 8)):
            with self.subTest(version=version):
                supp = (
                    bytes([version])
                    + bytes(header_end - 5)
                    + struct.pack(">I", 3)
                    + bytes(96)
                )
                self.assertEqual(core.pclass_page_key_offset(supp, 2), header_end + 64)
                with self.assertRaises(ValueError):
                    core.pclass_page_key_offset(supp, 3)

    def test_truncated_supp_is_a_format_error(self):
        for supp in (b"", b"\x01", b"\x04" + bytes(6), b"\x01" + bytes(7)):
            with self.subTest(supp=supp), self.assertRaises(ValueError):
                core.pclass_page_key_offset(supp, 0)

    def test_versioned_container_precedence(self):
        prefix = "Payload/Test.app/SC_Info/Test"
        names = {
            prefix + suffix for suffix in (".supp", ".supf", ".v4.supp", ".v5.supf")
        }
        self.assertEqual(decrypt.supf_paths(names), [prefix + ".v5.supf"])
        names.remove(prefix + ".v5.supf")
        self.assertEqual(decrypt.supf_paths(names), [prefix + ".v4.supp"])


class MetadataTests(unittest.TestCase):
    def test_metadata_is_preserved_by_default_and_stripped_only_with_flag(self):
        binary = "Payload/Test.app/Test"
        encrypted = thin(core.ARM64)
        plaintext = thin(core.ARM64, cryptid=0)
        metadata = {
            "iTunesMetadata.plist": b"store metadata",
            "iTunesArtwork": b"artwork",
            "iTunesArtwork@2x": b"artwork retina",
            "META-INF/com.apple.ZipMetadata.plist": b"zip metadata",
            "Payload/Test.app/SC_Info/": b"",
            "Payload/Test.app/SC_Info/Test.sinf": b"license",
            "Payload/Test.app/SC_Info/Test.supf": b"page keys",
            "Payload/Test.app/Watch/Watch.app/SC_Info/Watch.sinf": b"watch license",
            "SC_Info/root.sinf": b"root license",
        }
        resources = {
            binary: encrypted,
            "Payload/Test.app/Info.plist": b"app info",
            "Payload/Test.app/Resources/SC_Information/file": b"resource",
            "Payload/Test.app/SC_Info.txt": b"resource",
            "Payload/Test.app/iTunesArtwork": b"bundled resource",
            "META-INF/other.plist": b"other metadata",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input.ipa"
            credential = root / "credential.bin"
            credential.write_bytes(bytes(16))
            with ZipFile(source, "w", compression=ZIP_DEFLATED) as archive:
                for name, data in (metadata | resources).items():
                    archive.writestr(name, data)
            for strip in (False, True):
                with self.subTest(strip=strip):
                    output = root / ("stripped.ipa" if strip else "kept.ipa")
                    argv = [
                        "decrypt.py",
                        str(source),
                        str(output),
                        "--credential",
                        str(credential),
                    ]
                    if strip:
                        argv.append("--strip-metadata")
                    with patch.object(sys, "argv", argv), patch.object(
                        decrypt, "decrypt_binary", return_value=(plaintext, 1)
                    ) as decrypt_binary, redirect_stdout(io.StringIO()):
                        decrypt.main()
                    decrypt_binary.assert_called_once_with(
                        encrypted, b"license", b"page keys", bytes(16)
                    )
                    expected = resources if strip else metadata | resources
                    with ZipFile(output) as archive:
                        self.assertEqual(set(archive.namelist()), set(expected))
                        for name, data in expected.items():
                            self.assertEqual(
                                archive.read(name),
                                plaintext if name == binary else data,
                            )
                            if not name.endswith("/"):
                                self.assertEqual(
                                    archive.getinfo(name).compress_type, ZIP_DEFLATED
                                )


class SSHMergeTests(unittest.TestCase):
    def test_arcade_fallback_preserves_password_environment(self):
        device = Mock(command=["ssh", "device"], env={"FP_SSH_PASSWORD": "test-only"})
        observer = Mock(stderr=io.BytesIO(b"observing FairPlay test\n"), returncode=0)
        observer.communicate.return_value = (b"", b"")
        trigger = Mock(returncode=3)
        trigger.communicate.return_value = (b"", b"")
        direct = Mock()
        with patch.object(
            retrieve.subprocess, "Popen", side_effect=[observer, trigger, direct]
        ) as popen, patch.object(
            retrieve.select, "select", return_value=([observer.stderr], [], [])
        ), patch.object(
            retrieve, "stop_remote"
        ):
            retrieve.observe_uid_layer(
                device,
                "/arcade-capture.ios",
                123,
                "/output",
                "/trigger.ios",
                "/app",
                sido_path="/IC-Info.sido",
            )
        self.assertEqual(len(popen.call_args_list), 3)
        for call in popen.call_args_list:
            self.assertIs(call.kwargs["env"], device.env)
        self.assertIn("/IC-Info.sido", popen.call_args_list[0].args[0][-1])


if __name__ == "__main__":
    unittest.main()
