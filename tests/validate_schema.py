"""Validate a CBOM against the official CycloneDX 1.6 schema.

    pip install jsonschema
    python3 tests/validate_schema.py SCHEMA_DIR CBOM [CBOM ...]

SCHEMA_DIR holds bom-1.6.schema.json, spdx.schema.json and jsf-0.82.schema.json from
https://github.com/CycloneDX/specification/tree/1.6/schema
"""

import json
import os
import sys

from jsonschema import Draft7Validator
from referencing import Registry, Resource

directory, *boms = sys.argv[1:]
schemas = {}
for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
    with open(os.path.join(directory, name), encoding="utf-8") as fh:
        schemas[name] = json.load(fh)
registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
validator = Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry)
failed = False
for path in boms:
    with open(path, encoding="utf-8") as fh:
        errors = list(validator.iter_errors(json.load(fh)))
    print(f"{path}: {'valid' if not errors else f'{len(errors)} errors'}")
    for e in errors[:10]:
        print(f"  {'/'.join(map(str, e.absolute_path))}: {e.message[:200]}")
    failed |= bool(errors)
sys.exit(failed or not boms)
