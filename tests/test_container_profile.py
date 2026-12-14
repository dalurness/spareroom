import gzip
from io import BytesIO
import unittest
from unittest.mock import patch
import container_profile


class ImageProcess:
    def __enter__(self):
        self.stdout = BytesIO(b"synthetic archive" * 200)
        return self

    def __exit__(self, *_):
        return False

    def wait(self):
        return 0


class ProfileFixture(unittest.TestCase):
    def test_proc_fields_handles_comm_and_converts_pages_reported_as_kib(self):
        fields = ["0"] * 20
        fields[11:13] = ["20", "7"]
        fields[0] = "S"
        stat = "1 (sample ) process) " + " ".join(fields)
        status = "Name:\tsample\nVmHWM:\t 25160 kB\nVmRSS:\t 12042 kB\n"
        self.assertEqual(container_profile.proc_fields(stat,status),
                         (27,12042*1024,25160*1024))

    def test_tar_gzip_count_does_not_write_an_archive(self):
        with patch.object(container_profile.subprocess,"Popen",return_value=ImageProcess()):
            actual = container_profile.compressed_image_size("synthetic")
        self.assertEqual(actual,len(gzip.compress(b"synthetic archive"*200,mtime=0)))


if __name__ == "__main__":
    unittest.main()
