# Build and publish Safe YOLO

Use this repository for source changes, reviews, and releases. The
[distribution terms](DISTRIBUTION-LICENSE.txt) apply to the source and downloads.

## Verify a change

Work on a branch. For a new release, update [VERSION](VERSION) and
[the release notes](RELEASE.md) together. Run the unit tests with Python 3.12.

```sh
python3 -m unittest discover -s tests/unit
```

Commit your changes. From the clean checkout, run the package check.

```sh
python3 scripts/publish.py --check
```

This builds a ZIP and tests installation, diagnostics, update, and removal
in a temporary home for Codex, Claude Code, Cursor, OpenCode, and Antigravity.
It leaves your own integrations alone. A fresh Codex installation should
report that hook approval is missing.

To keep a local ZIP and checksum, choose an output directory and run
`python3 scripts/package.py --output /path/to/downloads`. The archive includes
the runtime, management scripts, user guides, and distribution notice.
It excludes Git history, tests, and host snapshots.

## Publish a release

1. Open a pull request. Complete review and CI before merging into `main`.
2. Run [Publish Safe YOLO](https://github.com/Slaytek-Systems/safe-yolo/actions/workflows/publish.yml)
   on `main`. The workflow builds from that commit and grants write access
   to the publish job only after validation.
3. Check the tag, ZIP, and checksum on [GitHub Releases](https://github.com/Slaytek-Systems/safe-yolo/releases).
   Verify a [fresh install and an update](docs/download-install.md) in isolated environments.

The workflow marks versions with a suffix such as `-beta.1` as prereleases.
Versions without a suffix publish as regular releases. The workflow refuses to
overwrite assets or move tags. If a tag points to another commit, stop and
investigate. Use a new version for corrections. Restrict write access to
trusted maintainers because the workflow can't prevent later tag changes.

## Keep older downloads available

The former `Slaytek-Systems/safe-yolo-releases` repository holds the beta.7
bridge release. Older installations use that update to switch to this
repository. Preserve the existing URLs. Later releases need no mirror.
