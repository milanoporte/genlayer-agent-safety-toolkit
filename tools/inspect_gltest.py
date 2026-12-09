import inspect
import os

import gltest
import gltest.direct as d

print("gltest at", os.path.dirname(gltest.__file__))
print("direct exports:", [n for n in dir(d) if not n.startswith("_")])
print("contract_path type:", inspect.signature(d.deploy_contract) if hasattr(d, "deploy_contract") else "n/a")
