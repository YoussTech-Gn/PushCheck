# Contributing to PushCheck

## Report a problem

Search [existing issues](https://github.com/YoussTech-Gn/PushCheck/issues)
before [opening an issue](https://github.com/YoussTech-Gn/PushCheck/issues/new).
Include your OS, Python and Git versions, PushCheck version, scan mode, exact
command, expected result, actual exit code and a minimal reproduction.
For a hook issue, mention whether the push creates a branch or updates one.

Use synthetic data. Remove personal paths, remote URLs, credentials and private
source from reports. If you find a vulnerability, use GitHub’s private
**Report a vulnerability** action if available. Otherwise request a private
contact in an issue without posting exploit details. Revoke exposed credentials
with the provider immediately.

## Set up a checkout

Fork [PushCheck](https://github.com/YoussTech-Gn/PushCheck/fork) for a pull
request. Replace the owner in the clone URL with your fork’s owner. For a
local review you can clone the upstream project directly.

```sh
git clone https://github.com/YoussTech-Gn/PushCheck.git
cd PushCheck
git switch -c improve-checks
python --version
git --version
python pushcheck.py --version
```

Choose a fresh branch name for your change. Use Python 3.10+ for the full
suite and Git with shell hook support. There are no packages to install.
The CLI, checks and hook installer live in [pushcheck.py](pushcheck.py).

## Run checks

From the checkout root, run

```sh
python -B -m unittest discover -s tests -v
python pushcheck.py
git diff --check
```

The [tests](tests/test_cli.py) create temporary repositories, set a test
identity and push only to a local bare repository. No GitHub credentials or
hook installation in your checkout are needed. The `-B` flag avoids creating
bytecode caches that a working-tree scan would flag.

After staging the intended changes, run

```sh
git diff --cached --check
python pushcheck.py --staged --json
```

Expect the tests to pass and Git’s whitespace checks to print nothing.
Review any scan warnings, including ignored files on disk. Confirm the staged
report actually covered your changes. See [exit codes](README.md#scripts-and-coding-agents).

## Open a pull request

1. Keep one change per branch. For a detection rule, add a synthetic match
   and a harmless near miss. Assert that reports never print the matched value.
2. Update the README and [agent guide](llms.txt) if commands, limits or output change.
3. Commit the reviewed files and push your branch to your fork. Open a pull
   request against `YoussTech-Gn/PushCheck` on `main`.
4. Explain the problem, link any issue, show the behavior before and after,
   and list the commands, results and platforms tested. Call out skipped checks.
