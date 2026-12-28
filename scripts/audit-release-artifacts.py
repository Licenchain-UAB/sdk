"""Check actual archive contents, exact names/version and MIT license without executing packages."""
import json
import pathlib
import sys
import tarfile
import zipfile
from email.parser import BytesParser

root = pathlib.Path(__file__).resolve().parent.parent
artifact = pathlib.Path(sys.argv[1])
licence = (root / "LICENSE").read_bytes()
version = json.loads((root / "sdk/typescript/package.json").read_text())["version"]
py_version = version.replace("-rc.", "rc")
npm_names = ["sdk", "cloudflare", "node", "aws-lambda", "mcp"]
python_modules = {"licenchain-sdk": "licenchain", "licenchain-aws-lambda": "licenchain_aws_lambda",
                  "licenchain-mcp": "licenchain_mcp"}
expected = {f"licenchain-{name}-{version}.tgz" for name in npm_names}
assert {p.name for p in (artifact / "npm").glob("*.tgz")} == expected, "wrong npm artifact set"
for name in npm_names:
    path = artifact / "npm" / f"licenchain-{name}-{version}.tgz"
    with tarfile.open(path, "r:gz") as t:
        assert all(m.isfile() and m.name.startswith("package/") for m in t.getmembers())
        assert t.extractfile("package/LICENSE").read() == licence
        pkg = json.load(t.extractfile("package/package.json"))
        assert pkg["name"] == f"@licenchain/{name}" and pkg["version"] == version and pkg["license"] == "MIT"
        assert all(m.name in {"package/LICENSE", "package/README.md", "package/CHANGELOG.md", "package/package.json"}
                   or (m.name.startswith("package/dist/") and m.name.endswith((".js", ".d.ts"))
                       and not any(part in {"test", "tests", "__tests__"} for part in m.name.split("/")))
                   for m in t.getmembers()), "unexpected tarball content"
        print(path.name, "MIT + metadata + contents verified")
wheels = list((artifact / "python").glob("*.whl"))
assert len(wheels) == len(python_modules)
seen = set()
for wheel in wheels:
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        metadata = [n for n in names if n.endswith(".dist-info/METADATA")]
        assert len(metadata) == 1
        meta = BytesParser().parsebytes(z.read(metadata[0]))
        name = meta["Name"]
        assert name in python_modules and name not in seen and meta["Version"] == py_version
        seen.add(name)
        prefix = metadata[0].removesuffix("METADATA")
        license_entries = [n for n in names if n.startswith(prefix) and n.endswith("/LICENSE")]
        assert len(license_entries) == 1 and z.read(license_entries[0]) == licence
        assert all((n.startswith(prefix) or n.startswith(python_modules[name] + "/"))
                   and ".." not in n.split("/")
                   and not any(p in {"test", "tests", "__pycache__"} for p in n.split("/")) for n in names)
        print(wheel.name, "MIT + metadata + contents verified")
assert seen == set(python_modules)
