# Development Environment Setup

## Setup

Download the repository.

```bash
git clone https://github.com/Gromak123/devil-winrm
cd devil-winrm
```

Create a virtual environment (optional but recommended):

```bash
python3 -m venv venv
source venv/bin/activate
```

Install the required packages:

```bash
pip install "pypsrp[kerberos]>=0.8.1,<0.10" prompt_toolkit==3.0.52 "rich>=13.7,<14"
```

## Create a test file

```python
# File: test.py
from devil_winrm.devil_winrm import main

if __name__ == "__main__":
    main()
```

## Run the test file

```bash
python test.py -h
```
