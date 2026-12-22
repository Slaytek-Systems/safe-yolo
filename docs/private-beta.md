# Install from a source checkout

For a published version, use the [download guide](download-install.md).
Use a checkout to test a specific source revision. Read the
[requirements](download-install.md#before-you-install) first.
The installer requires a clean Git checkout and changes your user settings
across projects.

```sh
git clone https://github.com/Slaytek-Systems/safe-yolo.git
cd safe-yolo
python3 safe-yolo harnesses
```

Choose a [supported integration](harness-support.md). This example uses Cursor.

```sh
python3 safe-yolo install --harness cursor
```

The installer records the source commit, installs a versioned runtime under
`~/.safe-yolo/releases/`, and backs up the previous configuration. It pins
the hook to the release, tests an allowed and a blocked call, and writes
a receipt under `~/.safe-yolo/state/installations/`.

Follow the agent's activation instructions, then check the installation.

```sh
python3 safe-yolo doctor --harness cursor
```

To test another build, use a clean checkout with a distinct version.
For recovery, see [rollback and removal](download-install.md#roll-back-or-uninstall)
and [troubleshooting](operational-handoff.md).
