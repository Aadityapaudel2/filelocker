import unittest
from unittest.mock import patch
from pathlib import Path
import vault


class StreamErrors(unittest.TestCase):
    def test_unsupported_volume(self):
        for supported in (None, True, False):
            with patch.object(vault, 'supports_streams', return_value=supported):
                for code in (1, 50, 87):
                    if supported is False:
                        vault.stream_error(Path.cwd(), code)
                    else:
                        with self.assertRaisesRegex(OSError, 'streams'):
                            vault.stream_error(Path.cwd(), code)
    def test_real_check(self):
        if vault.os.name == 'nt':
            self.assertIsInstance(vault.supports_streams(Path.cwd()), bool)
