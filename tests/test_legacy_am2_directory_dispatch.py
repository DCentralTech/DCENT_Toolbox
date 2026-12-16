"""Genuine stdlib unittest regression for five exact legacy AM2 SD folders."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from dcent_toolbox.core.am2_external_media import AM2_MEDIA_SPECS
from dcent_toolbox.core import current_sd_install as current
from dcent_toolbox.core.sd_first_install import plan_sd_first_install

def stage_legacy(directory,target):
    # Same independently specified64KiB two-partition shape as the existing
    # real native-validator tests; no fake package, validator or writer.
    spec=AM2_MEDIA_SPECS[target];image=directory/Path(spec.image_relative).name
    payload=bytearray(65536);payload[510:512]=bytes.fromhex("55aa")
    payload[446]=0x80;payload[450]=0x0C;struct.pack_into("<II",payload,454,1,31)
    payload[466]=0x83;struct.pack_into("<II",payload,470,32,96);payload[16384:16388]=b"hsqs"
    image.write_bytes(payload)
    manifest=dict(schema=spec.manifest_schema,target=spec.manifest_target,board_target=target,
        control_board_family="zynq-bm3-am2",image=image.name,image_size_bytes=65536,
        image_sha256=hashlib.sha256(payload).hexdigest(),boot_artifacts_complete=True,
        allow_incomplete=False,install_scope="external_media_boot",requires_sd_present=True,
        persistent_install_authorized=False,nand_mutation_authorized=False,
        artifacts={key:True for key in ("BOOT.bin","uImage","devicetree.dtb","uEnv.txt","bitstream","rootfs")})
    Path(str(image)+".manifest.json").write_text(json.dumps(manifest))
    return image



def plan(target,path,version=None):
    return plan_sd_first_install(target,path,device=None,dry_run=True,release_version=version)



class LegacyAM2DirectoryDispatchTests(unittest.TestCase):
    def _invalid(self,result):
        self.assertEqual(result["sd_first_state"],"payload_invalid",result)
        self.assertEqual(result["write_outcome"],"not_attempted",result)
        self.assertEqual(result["device_contact"],"none",result)

    def _run(self,kind,target):
        with tempfile.TemporaryDirectory(prefix="dcent-sd-dispatch-") as temporary:
            root=Path(temporary)
            if kind=="absent":
                self._invalid(plan(target,root));return
            image=stage_legacy(root,target)
            if kind in ("directory","file"):
                result=plan(target,root if kind=="directory" else image)
                self.assertEqual(result["sd_first_state"],"dry_run_ready",result)
                self.assertEqual(result["output_image_path"],str(image))
                self.assertEqual(result["build_plan"]["image_sha256"],hashlib.sha256(image.read_bytes()).hexdigest())
                self.assertIs(result["build_plan"]["release_authentication_verified"],False)
                self.assertEqual(result["write_outcome"],"not_attempted")
                self.assertEqual(result["device_contact"],"none");return
            if kind=="wrong_target":
                self._invalid(plan("am2-t17plus" if target!="am2-t17plus" else "am2-s17p",root));return
            if kind=="explicit_version":
                self._invalid(plan(target,root,"0.9.0"));return
            generic=root/"dcentos-sd.img";sidecar=Path(str(generic)+".manifest.json")
            if kind in ("image_only","invalid_current"):generic.write_bytes(b"not a signed current card")
            if kind in ("sidecar_only","invalid_current"):sidecar.write_text(json.dumps({"schema":current.current_native_release.SCHEMA}))
            if kind=="malformed_sidecar":sidecar.write_bytes(b"{")
            if kind in ("dangling_image","dangling_sidecar"):
                (generic if kind=="dangling_image" else sidecar).symlink_to(root/"known-absent-target")
            self._invalid(plan(target,root,"0.9.0" if kind=="invalid_current" else None))

    def test_directory_am2_s17p(self):
        self._run('directory','am2-s17p')

    def test_directory_am2_s17plus(self):
        self._run('directory','am2-s17plus')

    def test_directory_am2_t17(self):
        self._run('directory','am2-t17')

    def test_directory_am2_t17plus(self):
        self._run('directory','am2-t17plus')

    def test_directory_am2_s19pro(self):
        self._run('directory','am2-s19pro')

    def test_file_am2_s17p(self):
        self._run('file','am2-s17p')

    def test_file_am2_s17plus(self):
        self._run('file','am2-s17plus')

    def test_file_am2_t17(self):
        self._run('file','am2-t17')

    def test_file_am2_t17plus(self):
        self._run('file','am2-t17plus')

    def test_file_am2_s19pro(self):
        self._run('file','am2-s19pro')

    def test_wrong_target_am2_s17p(self):
        self._run('wrong_target','am2-s17p')

    def test_wrong_target_am2_s17plus(self):
        self._run('wrong_target','am2-s17plus')

    def test_wrong_target_am2_t17(self):
        self._run('wrong_target','am2-t17')

    def test_wrong_target_am2_t17plus(self):
        self._run('wrong_target','am2-t17plus')

    def test_wrong_target_am2_s19pro(self):
        self._run('wrong_target','am2-s19pro')

    def test_explicit_version_am2_s17p(self):
        self._run('explicit_version','am2-s17p')

    def test_explicit_version_am2_s17plus(self):
        self._run('explicit_version','am2-s17plus')

    def test_explicit_version_am2_t17(self):
        self._run('explicit_version','am2-t17')

    def test_explicit_version_am2_t17plus(self):
        self._run('explicit_version','am2-t17plus')

    def test_explicit_version_am2_s19pro(self):
        self._run('explicit_version','am2-s19pro')

    def test_absent_am2_s17p(self):
        self._run('absent','am2-s17p')

    def test_absent_am2_s17plus(self):
        self._run('absent','am2-s17plus')

    def test_absent_am2_t17(self):
        self._run('absent','am2-t17')

    def test_absent_am2_t17plus(self):
        self._run('absent','am2-t17plus')

    def test_absent_am2_s19pro(self):
        self._run('absent','am2-s19pro')

    def test_image_only(self):
        self._run('image_only','am2-s17p')

    def test_sidecar_only(self):
        self._run('sidecar_only','am2-s17p')

    def test_invalid_current(self):
        self._run('invalid_current','am2-s17p')

    def test_malformed_sidecar(self):
        self._run('malformed_sidecar','am2-s17p')

    def test_dangling_image(self):
        self._run('dangling_image','am2-s17p')

    def test_dangling_sidecar(self):
        self._run('dangling_sidecar','am2-s17p')


if __name__=="__main__":unittest.main()
