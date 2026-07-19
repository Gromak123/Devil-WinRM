# Installation Guide

`devil-winrm` (JEAilbreak Edition) is installed from source. It registers its own
`devil-winrm` (and short `dwr`) command, so it lives alongside any existing
upstream install without overwriting it.

> Requires Python 3.9+.

## Installation of Kerberos Dependencies on Linux

Kerberos support is optional. If you need it, install the build prerequisites first:

```bash
sudo apt install gcc python3-dev libkrb5-dev krb5-pkinit
# Optional: krb5-user
```

> [!NOTE]
> `[kerberos]` is an optional dependency that includes the necessary packages for
> Kerberos authentication support. If you do not require Kerberos authentication,
> install without this extra.

## Using `pip`

```bash
git clone https://github.com/Gromak123/devil-winrm
cd devil-winrm
pip install .
pip install ".[kerberos]"   # with Kerberos support (Linux)
```

## Using `pipx`

For a more isolated installation:

```bash
git clone https://github.com/Gromak123/devil-winrm
cd devil-winrm
pipx install .
pipx install ".[kerberos]"  # with Kerberos support (Linux)
```

## Using `uv`

```bash
git clone https://github.com/Gromak123/devil-winrm
cd devil-winrm
uv tool install .
uv tool install ".[kerberos]"  # with Kerberos support (Linux)
```

## Uninstall

```bash
pip uninstall devil-winrm
```
