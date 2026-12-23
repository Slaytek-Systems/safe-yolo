import json
from pathlib import Path
import tempfile
import unittest

from adapters.cursor_v3 import build_kernel


def chain(folder: Path, length: int) -> None:
    """link1 leads to `real`, and each later link to the one before it."""
    target = 'real'
    for number in range(1, length + 1):
        (folder / f'link{number}').symlink_to(target)
        target = f'link{number}'


class CustomizationTests(unittest.TestCase):
    def test_custom_rules_apply_without_changing_release_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            settings = home / 'customizations.json'
            settings.write_text(json.dumps({'deny_tools': ['dangerous_tool'],
                                            'private_paths': [str(home / 'private')]}))
            kernel = build_kernel(safe_yolo_home=home, cursor_home=home / '.cursor', user_home=home)
            self.assertEqual('deny', kernel.evaluate({'tool_name': 'dangerous_tool'}).outcome)
            self.assertEqual('deny', kernel.evaluate({'tool_name': 'read_file',
                'tool_input': {'path': str(home / 'private/file')}}).outcome)
            self.assertEqual('allow', kernel.evaluate({'tool_name': 'read_file',
                'tool_input': {'path': str(home / 'ordinary')}}).outcome)

    def test_invalid_customization_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            (home / 'customizations.json').write_text('{"unknown": true}')
            kernel = build_kernel(safe_yolo_home=home, cursor_home=home / '.cursor', user_home=home)
            self.assertEqual('deny', kernel.evaluate({'tool_name': 'ordinary'}).outcome)

    def test_a_private_path_that_cannot_be_resolved_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            (home / 'loop').symlink_to('loop')
            chain(home, 1_100)
            for path in (f'{home}/loop', f'{home}/link1100', '/a\0b'):
                with self.subTest(path=path):
                    (home / 'customizations.json').write_text(json.dumps({'private_paths': [path]}))
                    kernel = build_kernel(safe_yolo_home=home, cursor_home=home / '.cursor', user_home=home)
                    self.assertEqual('customization.invalid', kernel.evaluate({'tool_name': 'ordinary'}).consequence)

    def test_a_private_path_is_judged_by_where_it_leads(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            (home / 'real').mkdir()
            (home / 'loop').symlink_to('loop')
            chain(home, 41)  # one more than Linux follows
            for path in ('link41', 'loop/../real', 'missing'):
                with self.subTest(path=path):
                    (home / 'customizations.json').write_text(json.dumps({'private_paths': [f'{home}/{path}']}))
                    kernel = build_kernel(safe_yolo_home=home, cursor_home=home / '.cursor', user_home=home)
                    self.assertEqual('allow', kernel.evaluate({'tool_name': 'ordinary'}).outcome)
                    private = home / ('missing' if path == 'missing' else 'real') / 'file'
                    self.assertEqual('credentials.access', kernel.evaluate({'tool_name': 'read_file',
                        'tool_input': {'path': str(private)}}).consequence)
