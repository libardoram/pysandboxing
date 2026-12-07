# Local release commands (macOS/Linux shell)

# 1) Activate virtualenv
source .venv/bin/activate

# 2) Run tests
python -m pytest -q

# 3) Build package (uses pyproject.toml)
python -m build

# 4) Validate artifacts
python -m twine check dist/*

# 5) Upload (replace VERSION first)
# export TWINE_USERNAME=__token__
# export TWINE_PASSWORD=pypi-xxxxxxxxxxxxxxxx
# python -m twine upload dist/pysandboxing-VERSION*
