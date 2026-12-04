# PushCheck

PushCheck is a Python CLI that helps developers and coding agents catch possible
secrets, large files and generated artifacts before they reach a Git remote.
Run it once to review a repository, check exactly what you staged, or install
a local Git hook that blocks pushes with warnings.

**[Quick start](#quick-start) · [Pre-push hook](#pre-push-hook) · [Agent guide](llms.txt) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)**

## Quick start

You need Git on your PATH and Python 3.9+ for manual scans. Use Python 3.10+
for hook management. The installer uses the `newline` argument to
`Path.write_text`. No pip install or third-party packages are needed.

Run these commands from the directory that contains your project. Replace
`my-project` with its folder name. Use `python3` if that is your Python command.

```sh
git clone https://github.com/YoussTech-Gn/PushCheck.git
python PushCheck/pushcheck.py --version
python PushCheck/pushcheck.py my-project
```

To try it on PushCheck itself, run `python PushCheck/pushcheck.py PushCheck`.
Manual scans leave your files and staging area untouched.

## Which scan should I use?

| Goal | Command from the parent directory | What gets checked |
| --- | --- | --- |
| Find a local `.env` before sharing a project | `python PushCheck/pushcheck.py my-project` | Files on disk, including ignored and untracked files |
| Review the next commit after editing a staged file | `python PushCheck/pushcheck.py --staged my-project` | Added, copied, modified and renamed files as stored in Git’s index |
| Check outgoing history on every push | `python PushCheck/pushcheck.py --install-hook my-project` | Changed file versions in outgoing commits when Git runs the hook |

For example, if you stage a file containing a token and then remove the token
in your editor, the staged copy can still contain it. Run the staged scan,
review the flagged line, then stage the corrected file and scan again.

## Pre-push hook

Check where Git will run the hook first. A custom `core.hooksPath` can point
to a directory shared by multiple repositories.

```sh
git -C my-project rev-parse --git-path hooks/pre-push
python PushCheck/pushcheck.py --install-hook my-project
```

Push as usual. A warning blocks the push. For example, if one outgoing commit
adds a token and the next deletes it, the hook can still flag the first commit.
Rotate any exposed credential and review the affected history before retrying.

The installer copies the scanner into Git’s metadata directory and records
absolute paths to Python and the copy. Run the installer again after updating
PushCheck or moving the target checkout. It refuses to replace an unrelated
hook. To remove the managed hook and scanner copy, run

```sh
python PushCheck/pushcheck.py --uninstall-hook my-project
```

## Scripts and coding agents

For a pre-commit review, ask your agent to run this command and summarize
warning codes, paths and line numbers without quoting source lines.

```sh
python PushCheck/pushcheck.py --staged --json my-project
```

| Exit | Meaning | Next step |
| --- | --- | --- |
| `0` | No warnings | Check `stats.files_seen`. An empty index diff can mean zero files checked. |
| `1` | Warnings | Review `findings` and `gitignore_found`. |
| `2` | Argument or execution error | Read stderr. JSON may be absent. |

Use `warning_count` for the total. A missing root `.gitignore` adds a warning
outside the `findings` array. Both manual modes check for it on disk. The hook
checks the pushed tip. Reports hide matched values but include paths, so redact
private details before sharing.

## Coverage and limits

- The scanner looks for patterns such as private-key headers, AWS access key IDs,
  GitHub, Google and Slack tokens, credentials in URLs and hard-coded passwords.
  It can miss secrets and flag harmless examples. Binary-looking content is skipped.
- Names such as `.env`, `.npmrc` and `.pem` files trigger warnings. Files such as
  `.env.example` still get content checks within the size limit.
- By default, files **over 5 MiB** skip content checks. Files **over 10 MiB**
  trigger a size warning. A 7 MiB file can therefore pass without a content scan.
- Working-tree scans warn once for directories such as `node_modules` and
  `__pycache__` and skip their contents. Each extra `--exclude-dir` name also
  produces a warning when found. Staged scans check individual files. The hook
  additionally flags tracked generated directories.
- Local hooks can be bypassed. Keep reviewing changes and use independent
  server-side checks where available.

Adjust a manual scan with positive limits in MiB. These options do not change
the installed hook’s defaults. Omit the path to scan the current repository.

```sh
python PushCheck/pushcheck.py --max-size-mb 25 --max-scan-mb 8 --exclude-dir data my-project
python PushCheck/pushcheck.py --help
```

## Project resources

Read the [source](pushcheck.py), explore the [CLI tests](tests/test_cli.py),
[report a problem or contribute](CONTRIBUTING.md), or see the [MIT license](LICENSE).
