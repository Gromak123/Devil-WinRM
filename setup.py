import io
from os import path

from setuptools import find_packages, setup

pwd = path.abspath(path.dirname(__file__))
with io.open(path.join(pwd, "README.md"), encoding="utf-8") as readme:
    desc = readme.read()

# devil-winrm is a distinct distribution/command so it installs alongside any
# existing upstream tool without overwriting its scripts.
setup(
    name="devil-winrm",
    version="{}.0".format(__import__("devil_winrm").__edition_version__),
    description="devil-winrm (JEAilbreak Edition) — a JEA-aware WinRM shell",
    long_description=desc,
    long_description_content_type="text/markdown",
    author="Gromak123",
    license="MIT",
    url="https://github.com/Gromak123/devil-winrm",
    # tests/ is intentionally not published (dev/validation only, not part of
    # the release) -- excluded here too so a local build never bundles it.
    packages=find_packages(exclude=["tests", "tests.*"]),
    classifiers=[
        "Topic :: Security",
        "Operating System :: OS Independent",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
    ],
    install_requires=[
        "pypsrp>=0.8.1,<0.10",
        "prompt_toolkit==3.0.52",
        "rich>=13.7,<14",
    ],
    extras_require={
        "kerberos": [
            "pypsrp[kerberos]>=0.8.1,<0.10",
        ]
    },
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "devil-winrm = devil_winrm.devil_winrm:main",
            "dwr = devil_winrm.devil_winrm:main",
        ]
    },
    package_data={
        "devil_winrm": ["_ps/*.ps1"],
    },
)
