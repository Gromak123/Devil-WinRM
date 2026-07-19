# Releasing a new version on PyPI

Read More: https://packaging.python.org/en/latest/guides/distributing-packages-using-setuptools/

## Setup

```bash
python3 -m pip install --upgrade build
python3 -m pip install --upgrade twine
```

## Bump version

```bash
# File: devil_winrm/__init__.py
__edition_version__ = "X.Y"   # the fork's own version (drives the banner / --version / dist)
# __version__ tracks the upstream core version and only changes when rebasing on it.
```

## Pre-release checks

Run the local (unpublished) test suite before tagging: the offline unit
tests, then the jailbreak-technique capability matrix against a live JEA lab.

## Build

```bash
python3 -m build
```

## Upload

```bash
python3 -m twine upload dist/devil_winrm-$VERSION*
# example: python3 -m twine upload dist/devil_winrm-0.0.2*
```
