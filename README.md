# PySandboxing

PySandboxing is a Python module for sandboxing code with restricted imports and timeout enforcement.
It restricts importing high-risk modules and stops long-running execution after a timeout.


## Installation

### From PyPI

```sh
pip install pysandboxing
```

### From Source

To install PySandboxing, clone the repository and install it:

```sh
git clone https://github.com/libardoram/pysandboxing.git
cd pysandboxing
python -m pip install .
```

## Example Usage

To use `pysandboxing` in your Python code, import the sandbox module at the beginning of your script:

```python
import pysandboxing.sandbox  

while True:
    print("This will be stopped after the timeout!")
```


```python
import pysandboxing.sandbox as sandbox

import subprocess

subprocess.run(["ls", "-l"])

```

You can set `PYSANDBOX_TIMEOUT` to specify the timeout duration in seconds.
Default timeout is **6 seconds**.

For example:

```sh
export PYSANDBOX_TIMEOUT=6
```

By default, sandbox violations terminate the process with exit code `1`.
If you prefer exceptions instead of process exit, set:

```sh
export PYSANDBOX_STRICT_EXIT=0
```

## Features

1. Restricts the import of certain modules to prevent security risks.
2. Enforces a timeout to stop possible infinite loops.
3. Supports strict exit mode (default) or exception mode.

## License
This project is licensed under the MIT License. See the LICENSE file for details.

## Author
Libardo Ramirez Tirado - libar@libardoramirez.com


